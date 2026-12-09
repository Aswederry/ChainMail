using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ChainMail.Core.Updates;

/// <summary>
/// Describes one release: which exe, its exact size and SHA-256. Each GitHub release carries this as
/// release.json plus release.json.sig, an ECDSA P-256 signature made with the maintainer's offline key.
/// The app installs an update only if the signature checks out against the public key built into it,
/// so a hijacked GitHub account or a tampered download can't push code to users.
/// </summary>
public sealed record ReleaseManifest(string Version, string FileName, long Size, string Sha256)
{
    public const string ManifestAssetName = "release.json";
    public const string SignatureAssetName = "release.json.sig";
    private const string Product = "ChainMail";
    private const int MaxManifestBytes = 16 * 1024;

    /// <summary>The exact bytes that get signed and published.</summary>
    public byte[] ToJson()
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("product", Product);
            writer.WriteString("version", Version);
            writer.WriteString("file", FileName);
            writer.WriteNumber("size", Size);
            writer.WriteString("sha256", Sha256);
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    /// <summary>Signs manifest bytes (release tool only). Returns the base64 text of release.json.sig.</summary>
    public static string Sign(ReadOnlySpan<byte> manifestJson, ECDsa privateKey) =>
        Convert.ToBase64String(privateKey.SignData(manifestJson, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    /// <summary>
    /// Checks the signature against <paramref name="publicKeySpki"/> and parses the manifest.
    /// Throws <see cref="CryptographicException"/> if anything doesn't match.
    /// </summary>
    public static ReleaseManifest Verify(ReadOnlySpan<byte> manifestJson, string signatureText, ReadOnlySpan<byte> publicKeySpki)
    {
        if (manifestJson.Length is 0 or > MaxManifestBytes)
        {
            throw new CryptographicException("The release description has an unexpected size.");
        }

        byte[] signature;
        try
        {
            signature = Convert.FromBase64String(signatureText.Trim());
        }
        catch (FormatException)
        {
            throw new CryptographicException("The release signature is malformed.");
        }

        using (ECDsa key = ECDsa.Create())
        {
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
            if (signature.Length != 64 ||
                !key.VerifyData(manifestJson, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                throw new CryptographicException("The release isn't signed by the ChainMail release key.");
            }
        }

        return Parse(manifestJson);
    }

    /// <summary>Parses "1.2.3" (optionally with a leading "v"). Returns null for anything else.</summary>
    public static Version? ParseVersion(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string trimmed = text.Trim().TrimStart('v', 'V');
        return System.Version.TryParse(trimmed, out Version? version) && version.Build >= 0 && version.Revision < 0 ? version : null;
    }

    private static ReleaseManifest Parse(ReadOnlySpan<byte> manifestJson)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(manifestJson.ToArray());
            JsonElement root = document.RootElement;
            string product = root.GetProperty("product").GetString() ?? "";
            string version = root.GetProperty("version").GetString() ?? "";
            string file = root.GetProperty("file").GetString() ?? "";
            long size = root.GetProperty("size").GetInt64();
            string sha256 = root.GetProperty("sha256").GetString() ?? "";
            if (product != Product || ParseVersion(version) is null || !IsSafeFileName(file) ||
                size <= 0 || size > 512L * 1024 * 1024 || sha256.Length != 64 || !IsHex(sha256))
            {
                throw new CryptographicException("The release description is invalid.");
            }

            return new ReleaseManifest(version, file, size, sha256.ToUpperInvariant());
        }
        catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException or FormatException)
        {
            throw new CryptographicException("The release description is invalid.", ex);
        }
    }

    private static bool IsSafeFileName(string name) =>
        name.Length is > 0 and <= 64 && name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
        name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0 && !name.Contains("..", StringComparison.Ordinal);

    private static bool IsHex(string text)
    {
        foreach (char c in text)
        {
            if (!char.IsAsciiHexDigit(c))
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Hex SHA-256 of a file, for the release tool and the installer.</summary>
    public static string HashFile(Stream stream) => Convert.ToHexString(SHA256.HashData(stream));

    public override string ToString() => Encoding.UTF8.GetString(ToJson());
}
