using System.Buffers;
using System.IO.Compression;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services;

/// <summary>
/// The published exe carries its native DLLs (Avalonia's renderer libraries and wintun.dll) as
/// Brotli-compressed embedded resources ("native/name.dll.br"; see ChainMail.App.csproj). When elevated they're extracted to an Admin-only content-hashed directory
/// under %ProgramData%\ChainMail\native and preloaded by verified full path with isolated search flags.
/// </summary>
internal static class NativeAssets
{
    private const string Prefix = "native/";
    private const string CompressedSuffix = ".br";

    public const string ExpectedWintunSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";

    public static string? WintunPath { get; private set; }

    public static nint WintunHandle { get; private set; }

    public static void ExtractAndPreload()
    {
        Assembly assembly = typeof(NativeAssets).Assembly;
        string[] resources = assembly.GetManifestResourceNames()
            .Where(n => n.StartsWith(Prefix, StringComparison.Ordinal))
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToArray();

        var payloads = new List<(string Resource, string FileName, long Length, byte[] Sha256)>(resources.Length);
        foreach (string resource in resources)
        {
            string fileName = Path.GetFileName(resource[Prefix.Length..]);
            if (fileName.EndsWith(CompressedSuffix, StringComparison.Ordinal))
            {
                fileName = fileName[..^CompressedSuffix.Length];
            }

            using Stream? stream = OpenPayload(assembly, resource);
            if (stream is null)
            {
                continue;
            }

            (long length, byte[] digest) = HashStream(stream);

            if (string.Equals(fileName, "wintun.dll", StringComparison.OrdinalIgnoreCase))
            {
                string actualHex = Convert.ToHexString(digest);
                if (!string.Equals(actualHex, ExpectedWintunSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException($"Embedded wintun.dll failed SHA-256 verification (got {actualHex}).");
                }
            }

            payloads.Add((resource, fileName, length, digest));
        }

        if (payloads.Count > 0)
        {
            string contentHash = ComputeBundleHash(payloads);
            string directory = AppPaths.EnsureNativeVersionDirectory(contentHash);
            var extracted = new List<(string FileName, string Path, byte[] Sha256)>(payloads.Count);

            foreach ((string resource, string fileName, long length, byte[] digest) in payloads)
            {
                string target = Path.Combine(directory, fileName);
                Win32Security.EnsureNoReparsePoints(target, rejectUnc: AppPaths.IsElevated);
                if (!IsSame(target, length, digest))
                {
                    using Stream stream = OpenPayload(assembly, resource)
                        ?? throw new IOException($"Embedded native library '{fileName}' could not be opened.");
                    WriteAtomic(target, stream);
                }

                Win32Security.EnsureNoReparsePoints(target, rejectUnc: AppPaths.IsElevated);
                if (!IsSame(target, length, digest))
                {
                    throw new IOException($"Extracted native library '{fileName}' failed integrity check.");
                }

                extracted.Add((fileName, target, digest));
            }

            foreach ((string fileName, string path, byte[] expectedDigest) in extracted)
            {
                bool isWintun = string.Equals(fileName, "wintun.dll", StringComparison.OrdinalIgnoreCase);
                try
                {
                    // Hold a FileShare.Read lock across SHA-256 verification and LoadLibraryExW to eliminate TOCTOU.
                    // wintun.dll uses LOAD_LIBRARY_SEARCH_SYSTEM32 only (no sibling DLL dir needed).
                    nint handle = VerifyAndLoadLocked(path, expectedDigest, allowDllDir: !isWintun);
                    if (isWintun)
                    {
                        WintunPath = path;
                        WintunHandle = handle;
                    }
                }
                catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException)
                {
                    if (isWintun && AppPaths.IsElevated)
                    {
                        throw;
                    }

                    Log.Warn($"Couldn't preload {fileName}: {ex.Message}");
                }
            }
        }

        // Running from a build output without embedded wintun.dll: require exact SHA-256 match under a held read lock.
        if (WintunPath is null)
        {
            string local = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
            if (File.Exists(local))
            {
                byte[] expectedBytes = Convert.FromHexString(ExpectedWintunSha256);
                WintunHandle = VerifyAndLoadLocked(local, expectedBytes, allowDllDir: false);
                WintunPath = local;
            }
        }
    }

    /// <summary>The library's bytes as a stream, decompressing it if it was embedded compressed.</summary>
    private static Stream? OpenPayload(Assembly assembly, string resource)
    {
        Stream? raw = assembly.GetManifestResourceStream(resource);
        return raw is not null && resource.EndsWith(CompressedSuffix, StringComparison.Ordinal)
            ? new BrotliStream(raw, CompressionMode.Decompress)
            : raw;
    }

    /// <summary>Length and SHA-256 of a stream that may not be seekable (a decompressing one isn't).</summary>
    private static (long Length, byte[] Sha256) HashStream(Stream stream)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(81920);
        long length = 0;
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
            {
                hash.AppendData(buffer, 0, read);
                length += read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }

        return (length, hash.GetHashAndReset());
    }

    private static nint VerifyAndLoadLocked(string path, byte[] expectedSha256, bool allowDllDir)
    {
        Win32Security.EnsureNoReparsePoints(path, rejectUnc: AppPaths.IsElevated);
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        byte[] actual = SHA256.HashData(fs);
        if (!actual.AsSpan().SequenceEqual(expectedSha256))
        {
            throw new InvalidOperationException($"Native library '{Path.GetFileName(path)}' failed SHA-256 verification.");
        }

        return Win32Security.LoadLibraryIsolated(path, allowDllDir);
    }

    private static string ComputeBundleHash(List<(string Resource, string FileName, long Length, byte[] Sha256)> payloads)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        foreach ((_, string fileName, _, byte[] digest) in payloads)
        {
            hash.AppendData(Encoding.UTF8.GetBytes(fileName.ToLowerInvariant()));
            hash.AppendData(digest);
        }

        return Convert.ToHexString(hash.GetHashAndReset())[..16];
    }

    private static void WriteAtomic(string target, Stream source)
    {
        string temp = $"{target}.{Guid.NewGuid():N}.new";
        try
        {
            using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 81920, FileOptions.WriteThrough))
            {
                source.CopyTo(fs, 81920);
                fs.Flush(flushToDisk: true);
            }

            Win32Security.EnsureNoReparsePoints(target, rejectUnc: AppPaths.IsElevated);
            File.Move(temp, target, overwrite: true);
        }
        catch
        {
            try
            {
                if (File.Exists(temp))
                {
                    File.Delete(temp);
                }
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }

            throw;
        }
    }

    private static bool IsSame(string path, long expectedLength, byte[] expectedSha256)
    {
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists || info.Length != expectedLength)
            {
                return false;
            }

            using FileStream fs = File.OpenRead(path);
            return SHA256.HashData(fs).AsSpan().SequenceEqual(expectedSha256);
        }
        catch (IOException)
        {
            return false;
        }
    }
}
