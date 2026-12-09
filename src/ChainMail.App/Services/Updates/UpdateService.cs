using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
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
    public const string UpdatedArgument = "--updated";
    private const string Repository = "Aswederry/ChainMail";
    private static readonly Uri LatestRelease = new($"https://api.github.com/repos/{Repository}/releases/latest");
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
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(5) };
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("ChainMail-Updater", ProtocolInfo.AppVersion));
    }

    public static Version CurrentVersion { get; } = ReleaseManifest.ParseVersion(ProtocolInfo.AppVersion) ?? new Version(0, 0, 0);

    /// <summary>The newest signed release if it's newer than this copy; null if up to date.</summary>
    public async Task<AvailableUpdate?> CheckAsync(CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, LatestRelease);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
        using HttpResponseMessage response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            throw new UpdateException("No published releases were found.");
        }

        response.EnsureSuccessStatusCode();
        byte[] body = await ReadLimitedAsync(response, 1024 * 1024, cancellationToken).ConfigureAwait(false);

        var assets = new Dictionary<string, (Uri Url, long Size)>(StringComparer.OrdinalIgnoreCase);
        using (JsonDocument release = JsonDocument.Parse(body))
        {
            foreach (JsonElement asset in release.RootElement.GetProperty("assets").EnumerateArray())
            {
                string? name = asset.GetProperty("name").GetString();
                string? url = asset.GetProperty("browser_download_url").GetString();
                if (name is not null && Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) && uri.Scheme == Uri.UriSchemeHttps)
                {
                    assets[name] = (uri, asset.GetProperty("size").GetInt64());
                }
            }
        }

        if (!assets.TryGetValue(ReleaseManifest.ManifestAssetName, out var manifestAsset) ||
            !assets.TryGetValue(ReleaseManifest.SignatureAssetName, out var signatureAsset))
        {
            throw new UpdateException("The latest release isn't signed, so it can't be installed automatically.");
        }

        byte[] manifestJson = await DownloadSmallAsync(manifestAsset.Url, 16 * 1024, cancellationToken).ConfigureAwait(false);
        byte[] signature = await DownloadSmallAsync(signatureAsset.Url, 1024, cancellationToken).ConfigureAwait(false);
        ReleaseManifest manifest = ReleaseManifest.Verify(manifestJson, System.Text.Encoding.ASCII.GetString(signature), ReleaseKey.PublicKey);

        Version version = ReleaseManifest.ParseVersion(manifest.Version)!;
        if (version <= CurrentVersion)
        {
            return null;
        }

        if (!assets.TryGetValue(manifest.FileName, out var exeAsset) || exeAsset.Size != manifest.Size)
        {
            throw new UpdateException("The latest release is missing its program file.");
        }

        return new AvailableUpdate(manifest, version, exeAsset.Url);
    }

    /// <summary>
    /// Downloads and verifies the update, puts it in place of the running exe, and starts it.
    /// The caller must exit right after this returns; the new copy waits for that.
    /// </summary>
    public async Task InstallAsync(AvailableUpdate update, IProgress<double>? progress, bool startHidden, CancellationToken cancellationToken)
    {
        string exePath = Environment.ProcessPath ?? throw new UpdateException("Couldn't find ChainMail.exe.");
        string download = exePath + ".download";
        string old = exePath + ".old";

        await DownloadExeAsync(update, download, progress, cancellationToken).ConfigureAwait(false);

        TryDelete(old);
        File.Move(exePath, old); // Windows lets a running exe be renamed, just not overwritten.
        try
        {
            File.Move(download, exePath);
        }
        catch
        {
            File.Move(old, exePath);
            throw;
        }

        try
        {
            // Hold the file so nothing can swap it between this last check and starting it.
            using var locked = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (locked.Length != update.Manifest.Size || ReleaseManifest.HashFile(locked) != update.Manifest.Sha256)
            {
                throw new UpdateException("The installed update didn't match its signature.");
            }

            var start = new ProcessStartInfo(exePath) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exePath)! };
            start.ArgumentList.Add(UpdatedArgument);
            if (startHidden)
            {
                start.ArgumentList.Add(Integration.StartupTask.TrayArgument);
            }

            using Process? started = Process.Start(start);
            if (started is null)
            {
                throw new UpdateException("Couldn't start the updated ChainMail.");
            }
        }
        catch
        {
            TryDelete(exePath);
            File.Move(old, exePath);
            throw;
        }

        Log.Info($"Updated to ChainMail {update.Manifest.Version}; restarting.");
    }

    /// <summary>Deletes what an earlier update left behind (the previous exe can't be deleted while it runs).</summary>
    public static void CleanUpLeftovers()
    {
        if (Environment.ProcessPath is { } exePath)
        {
            TryDelete(exePath + ".old");
            TryDelete(exePath + ".download");
        }
    }

    public void Dispose() => _http.Dispose();

    private async Task DownloadExeAsync(AvailableUpdate update, string target, IProgress<double>? progress, CancellationToken cancellationToken)
    {
        TryDelete(target);
        using HttpResponseMessage response = await _http.GetAsync(update.ExeUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        EnsureHttps(response);

        long expected = update.Manifest.Size;
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        await using (Stream source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
        await using (var file = new FileStream(target, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, useAsync: true))
        {
            byte[] buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                total += read;
                if (total > expected)
                {
                    break;
                }

                hash.AppendData(buffer, 0, read);
                await file.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                progress?.Report((double)total / expected);
            }

            if (total != expected)
            {
                file.Close();
                TryDelete(target);
                throw new UpdateException("The download didn't have the expected size.");
            }
        }

        if (Convert.ToHexString(hash.GetHashAndReset()) != update.Manifest.Sha256)
        {
            TryDelete(target);
            throw new UpdateException("The download doesn't match the signed release, so it wasn't installed.");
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
        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                throw new UpdateException("A release file was larger than expected.");
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    private static void EnsureHttps(HttpResponseMessage response)
    {
        if (response.RequestMessage?.RequestUri?.Scheme != Uri.UriSchemeHttps)
        {
            throw new UpdateException("A release download was redirected away from HTTPS.");
        }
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
