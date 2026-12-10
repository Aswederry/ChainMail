using ChainMail.App.Resources;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using ChainMail.App.Services.Integration;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Protocol;
using ChainMail.Core.Updates;

namespace ChainMail.App.Services.Updates;

/// <summary>A newer, correctly signed release that's ready to download.</summary>
internal sealed record AvailableUpdate(ReleaseManifest Manifest, Version Version, Uri ExeUrl);

/// <summary>
/// Finds, verifies and installs updates from the project's GitHub releases. Trust comes from the
/// signed release.json (see <see cref="ReleaseManifest"/>), not from GitHub: the exe must match the
/// size and SHA-256 in it, and it must be newer than the running version.
/// </summary>
internal sealed class UpdateService : IDisposable
{
    /// <summary>Passed (with the old copy's process ID) to the copy started by an update or install.</summary>
    public const string UpdatedArgument = "--updated";

    internal const string Repository = "Aswederry/ChainMail";
    private static readonly Uri LatestRelease = new($"https://api.github.com/repos/{Repository}/releases/latest");
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromMinutes(1);
    private static readonly TimeSpan DownloadTimeout = TimeSpan.FromMinutes(15);
    private readonly HttpClient _http;

    public UpdateService()
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 5,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            AutomaticDecompression = DecompressionMethods.None,
        };

        // Overall limits come from per-operation cancellation; this one only covers response headers.
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("ChainMail-Updater", ProtocolInfo.AppVersion));
    }

    public static Version CurrentVersion { get; } = ReleaseManifest.ParseVersion(ProtocolInfo.AppVersion) ?? new Version(0, 0, 0);

    /// <summary>
    /// The exe that updates replace: the protected Program Files copy whenever this process may
    /// write there (so an elevated process never swaps files in a folder like Downloads), otherwise
    /// the running exe.
    /// </summary>
    private static string TargetExe =>
        AppInstall.CanInstall ? AppInstall.ExePath : Environment.ProcessPath ?? throw new UpdateException("Couldn't find ChainMail.exe.");

    /// <summary>The newest signed release if it's newer than this copy; null if up to date.</summary>
    public async Task<AvailableUpdate?> CheckAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(CheckTimeout);
        CancellationToken token = timeout.Token;

        using var request = new HttpRequestMessage(HttpMethod.Get, LatestRelease);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        using HttpResponseMessage response = await _http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            throw new UpdateException(Strings.Update_NoReleases);
        }

        response.EnsureSuccessStatusCode();
        EnsureHttps(response);
        byte[] body = await ReadLimitedAsync(response, 1024 * 1024, token).ConfigureAwait(false);

        var assets = new Dictionary<string, (Uri Url, long Size)>(StringComparer.OrdinalIgnoreCase);
        using (JsonDocument release = JsonDocument.Parse(body))
        {
            foreach (JsonElement asset in release.RootElement.GetProperty("assets").EnumerateArray())
            {
                string? name = asset.GetProperty("name").GetString();
                string? url = asset.GetProperty("browser_download_url").GetString();
                if (name is not null && asset.GetProperty("size").TryGetInt64(out long size) &&
                    Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && IsAllowedAssetUri(uri))
                {
                    assets[name] = (uri, size);
                }
            }
        }

        if (!assets.TryGetValue(ReleaseManifest.ManifestAssetName, out var manifestAsset) ||
            !assets.TryGetValue(ReleaseManifest.SignatureAssetName, out var signatureAsset))
        {
            throw new UpdateException(Strings.Update_Unsigned);
        }

        byte[] manifestJson = await DownloadSmallAsync(manifestAsset.Url, 16 * 1024, token).ConfigureAwait(false);
        byte[] signature = await DownloadSmallAsync(signatureAsset.Url, 1024, token).ConfigureAwait(false);
        ReleaseManifest manifest = ReleaseManifest.Verify(manifestJson, System.Text.Encoding.ASCII.GetString(signature), ReleaseKey.PublicKey);

        Version version = ReleaseManifest.ParseVersion(manifest.Version)!;
        if (version <= CurrentVersion)
        {
            return null;
        }

        if (!assets.TryGetValue(manifest.FileName, out var exeAsset) || exeAsset.Size != manifest.Size)
        {
            throw new UpdateException(Strings.Update_MissingExe);
        }

        return new AvailableUpdate(manifest, version, exeAsset.Url);
    }

    /// <summary>
    /// Downloads the update next to the exe it will replace and checks it against the signed
    /// description. Returns the downloaded file for <see cref="SwapAndStart"/>.
    /// </summary>
    public async Task<string> DownloadAsync(AvailableUpdate update, IProgress<double>? progress, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(DownloadTimeout);
        CancellationToken token = timeout.Token;

        string target = TargetExe;
        string targetDir = Path.GetDirectoryName(target) ?? throw new UpdateException("Invalid target path.");
        Win32Security.EnsureNoReparsePoints(targetDir, rejectUnc: true);
        string download = target + ".download";
        if (target == AppInstall.ExePath)
        {
            Directory.CreateDirectory(AppInstall.Directory);
        }

        TryDelete(download);
        bool verified = false;
        try
        {
            using HttpResponseMessage response = await _http.GetAsync(update.ExeUrl, HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            EnsureHttps(response);

            long expected = update.Manifest.Size;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            await using (Stream source = await response.Content.ReadAsStreamAsync(token).ConfigureAwait(false))
            await using (var file = new FileStream(download, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
            {
                byte[] buffer = new byte[81920];
                long total = 0;
                int read;
                while ((read = await source.ReadAsync(buffer, token).ConfigureAwait(false)) > 0)
                {
                    total += read;
                    if (total > expected)
                    {
                        break;
                    }

                    hash.AppendData(buffer, 0, read);
                    await file.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
                    progress?.Report((double)total / expected);
                }

                if (total != expected)
                {
                    throw new UpdateException(Strings.Update_WrongSize);
                }
            }

            if (Convert.ToHexString(hash.GetHashAndReset()) != update.Manifest.Sha256)
            {
                throw new UpdateException(Strings.Update_WrongHash);
            }

            verified = true;
            return download;
        }
        finally
        {
            if (!verified)
            {
                TryDelete(download);
            }
        }
    }

    /// <summary>
    /// Puts a downloaded update in place and starts it; the caller must exit right after. Runs to the
    /// end once started (no cancellation), so quitting can't leave ChainMail.exe missing.
    /// </summary>
    public static void SwapAndStart(AvailableUpdate update, string download, bool startHidden)
    {
        string target = TargetExe;
        string targetDir = Path.GetDirectoryName(target) ?? throw new UpdateException("Invalid target path.");
        Win32Security.EnsureNoReparsePoints(targetDir, rejectUnc: true);
        string old = target + ".old";
        string oldHashFile = target + ".old.sha256";
        bool hadTarget = File.Exists(target);

        try
        {
            TryDelete(old);
            TryDelete(oldHashFile);
            string? oldHash = null;
            if (hadTarget)
            {
                using (var existingStream = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    oldHash = ReleaseManifest.HashFile(existingStream);
                }

                File.Move(target, old); // Windows lets a running exe be renamed, just not overwritten.
                if (oldHash is not null)
                {
                    File.WriteAllText(oldHashFile, oldHash);
                }
            }

            try
            {
                File.Move(download, target);
            }
            catch (Exception ex)
            {
                Restore(target, old, hadTarget, ex);
                throw;
            }

            try
            {
                // Hold the file so nothing can swap it between this last check and starting it.
                using var locked = new FileStream(target, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (locked.Length != update.Manifest.Size || ReleaseManifest.HashFile(locked) != update.Manifest.Sha256)
                {
                    throw new UpdateException(Strings.Update_InstalledWrongHash);
                }

                Start(target, startHidden);
            }
            catch (Exception ex)
            {
                TryDelete(target);
                Restore(target, old, hadTarget, ex);
                throw;
            }
        }
        finally
        {
            TryDelete(download);
        }

        if (target == AppInstall.ExePath && AppInstall.CanInstall)
        {
            try
            {
                AppInstall.Register(); // the version shown in Windows' Apps list
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            {
                Log.Warn(Loc.F(Strings.Update_RegisterFailed, ex.Message));
            }
        }

        Log.Info(Loc.F(Strings.Update_Restarting, update.Manifest.Version));
    }

    /// <summary>
    /// Called when a copy started by an update fails during startup: puts the previous version back
    /// and starts it. Returns whether it did.
    /// </summary>
    public static bool TryRollBack(string[] args)
    {
        if (Array.IndexOf(args, UpdatedArgument) < 0 || OwnFolderExe() is not { } exePath)
        {
            return false;
        }

        string old = exePath + ".old";
        string oldHashFile = exePath + ".old.sha256";
        if (!File.Exists(old) || !File.Exists(oldHashFile))
        {
            return false;
        }

        try
        {
            string expectedHash = File.ReadAllText(oldHashFile).Trim().ToUpperInvariant();
            if (expectedHash.Length != 64)
            {
                return false;
            }

            // Verify .old matches the exact SHA-256 recorded during SwapAndStart before swapping or launching it.
            using (var oldLocked = new FileStream(old, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!string.Equals(ReleaseManifest.HashFile(oldLocked), expectedHash, StringComparison.Ordinal))
                {
                    Log.Error("Refusing rollback: previous binary failed SHA-256 verification.");
                    return false;
                }
            }

            string failed = exePath + ".failed";
            TryDelete(failed);
            File.Move(exePath, failed); // the running (broken) exe can be renamed
            File.Move(old, exePath);
            using (var verifiedTarget = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!string.Equals(ReleaseManifest.HashFile(verifiedTarget), expectedHash, StringComparison.Ordinal))
                {
                    throw new UpdateException("Rollback binary changed after move.");
                }

                Start(exePath, args.Contains(StartupTask.TrayArgument));
            }

            Log.Warn(Strings.Update_RolledBack);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or UpdateException)
        {
            Log.Error(Loc.F(Strings.Update_RollbackFailed, ex.Message));
            return false;
        }
    }

    /// <summary>
    /// The running exe, when its folder is safe to work in: the installed copy (in a folder only
    /// administrators can change), or any copy running without administrator rights. An elevated copy
    /// started from a folder like Downloads gets null: others could plant files next to it there.
    /// </summary>
    private static string? OwnFolderExe()
    {
        if (AppInstall.IsRunningInstalledCopy)
        {
            try
            {
                Win32Security.EnsureNoReparsePoints(AppInstall.Directory, rejectUnc: true);
                return AppInstall.ExePath;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Log.Warn(ex.Message);
                return null;
            }
        }

        return AppInstall.CanInstall ? null : Environment.ProcessPath;
    }

    /// <summary>
    /// Deletes what an earlier update left behind. Call once this copy has started properly: until
    /// then the previous version is kept for <see cref="TryRollBack"/>.
    /// </summary>
    public static void CleanUpLeftovers()
    {
        foreach (string? exePath in new[] { OwnFolderExe(), AppInstall.CanInstall ? AppInstall.ExePath : null })
        {
            if (exePath is not null)
            {
                TryDelete(exePath + ".old");
                TryDelete(exePath + ".old.sha256");
                TryDelete(exePath + ".download");
                TryDelete(exePath + ".failed");
            }
        }
    }

    public void Dispose() => _http.Dispose();

    /// <summary>Starts another copy, which waits for this one to exit before taking over.</summary>
    public static void Start(string exePath, bool hidden)
    {
        var start = new ProcessStartInfo(exePath) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exePath)! };
        start.ArgumentList.Add(UpdatedArgument);
        start.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        if (hidden)
        {
            start.ArgumentList.Add(StartupTask.TrayArgument);
        }

        using Process? started = Process.Start(start);
        if (started is null)
        {
            throw new UpdateException(Strings.Update_StartFailed);
        }
    }

    /// <summary>Puts the previous exe back after a failed swap, logging (not throwing) if that fails too.</summary>
    private static void Restore(string target, string old, bool hadTarget, Exception cause)
    {
        if (!hadTarget)
        {
            return;
        }

        try
        {
            File.Move(old, target, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Error(Loc.F(Strings.Update_RestoreFailed, cause.Message, ex.Message, old));
        }
    }

    private async Task<byte[]> DownloadSmallAsync(Uri url, int maxBytes, CancellationToken cancellationToken)
    {
        using HttpResponseMessage response = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        EnsureHttps(response);
        return await ReadLimitedAsync(response, maxBytes, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<byte[]> ReadLimitedAsync(HttpResponseMessage response, int maxBytes, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength > maxBytes)
        {
            throw new UpdateException(Strings.Update_TooLarge);
        }

        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new UpdateException(Strings.Update_TooLarge);
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static void EnsureHttps(HttpResponseMessage response)
    {
        Uri? uri = response.RequestMessage?.RequestUri;
        if (uri is null || uri.Scheme != Uri.UriSchemeHttps || !IsAllowedAssetUri(uri))
        {
            throw new UpdateException(Strings.Update_NotHttps);
        }
    }

    private static bool IsAllowedAssetUri(Uri uri)
    {
        if (uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        string host = uri.Host;
        return host.Equals("github.com", StringComparison.OrdinalIgnoreCase) ||
               host.Equals("api.github.com", StringComparison.OrdinalIgnoreCase) ||
               host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}

internal sealed class UpdateException(string message) : Exception(message);
