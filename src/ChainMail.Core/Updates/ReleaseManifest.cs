using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ChainMail.Core.Updates;

/// <summary>
/// Describes one release: which exe, its target RID, publish/expiry timestamps, exact size and SHA-256.
/// Each GitHub release carries this as release.json plus release.json.v2.sig, an ECDSA P-256 signature
/// made with the maintainer's offline key over a domain-separated encoding. The app installs an update
/// only if the signature checks out against the public key built into it, so a hijacked GitHub account
/// or a tampered download can't push code to users.
/// <para>
/// Releases also carry release.json.sig, the same key's signature over the JSON alone, because that's
/// what ChainMail 0.4 and earlier check; without it they would refuse every later update. This copy
/// never reads it.
/// </para>
/// </summary>
public sealed record ReleaseManifest(
    string Version,
    string FileName,
    long Size,
    string Sha256,
    string Rid = ReleaseManifest.DefaultRid,
    DateTimeOffset? PublishedAt = null,
    DateTimeOffset? ExpiresAt = null)
{
    public const string ManifestAssetName = "release.json";
    /// <summary>The domain-separated signature, the only one this version accepts.</summary>
    public const string SignatureAssetName = "release.json.v2.sig";

    /// <summary>The plain signature that copies up to 0.4 look for; written, never checked here.</summary>
    public const string LegacySignatureAssetName = "release.json.sig";
    public const string DefaultRid = "win-x64";
    public static readonly TimeSpan DefaultValidity = TimeSpan.FromDays(365);

    private const string Product = "ChainMail";
    private const int MaxManifestBytes = 16 * 1024;
    private static ReadOnlySpan<byte> SignatureDomain => "ChainMail-ReleaseManifest-v2\n"u8;

    /// <summary>The exact bytes that get signed and published.</summary>
    public byte[] ToJson()
    {
        DateTimeOffset published = PublishedAt ?? DateTimeOffset.UtcNow;
        DateTimeOffset expires = ExpiresAt ?? (published + DefaultValidity);

        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream, new JsonWriterOptions { Indented = true }))
        {
            writer.WriteStartObject();
            writer.WriteString("product", Product);
            writer.WriteString("rid", Rid);
            writer.WriteString("version", Version);
            writer.WriteString("file", FileName);
            writer.WriteNumber("size", Size);
            writer.WriteString("sha256", Sha256);
            writer.WriteString("publishedAt", published.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            writer.WriteString("expiresAt", expires.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
            writer.WriteEndObject();
        }

        return stream.ToArray();
    }

    /// <summary>Signs manifest bytes (release tool only) with domain separation. Returns the base64 text of release.json.sig.</summary>
    public static string Sign(ReadOnlySpan<byte> manifestJson, ECDsa privateKey)
    {
        byte[] payload = BuildSignedPayload(manifestJson);
        return Convert.ToBase64String(privateKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    /// <summary>
    /// Signs the manifest bytes alone, as ChainMail 0.4 and earlier expect in release.json.sig (release
    /// tool only). Those versions ignore the fields added since, which this version checks.
    /// </summary>
    public static string SignLegacy(ReadOnlySpan<byte> manifestJson, ECDsa privateKey) =>
        Convert.ToBase64String(privateKey.SignData(manifestJson, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

    /// <summary>Whether a release.json.sig would pass the check made by ChainMail 0.4 and earlier (release tool and tests).</summary>
    public static bool CheckLegacySignature(ReadOnlySpan<byte> manifestJson, string signatureText, ReadOnlySpan<byte> publicKeySpki)
    {
        try
        {
            using ECDsa key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
            return key.VerifyData(manifestJson, Convert.FromBase64String(signatureText.Trim()), HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    /// <summary>
    /// Checks the domain-separated signature against <paramref name="publicKeySpki"/> and parses the manifest.
    /// Throws <see cref="CryptographicException"/> if anything doesn't match or the manifest is expired.
    /// </summary>
    public static ReleaseManifest Verify(
        ReadOnlySpan<byte> manifestJson,
        string? signatureText,
        ReadOnlySpan<byte> publicKeySpki,
        DateTimeOffset? now = null)
    {
        if (manifestJson.Length is 0 or > MaxManifestBytes)
        {
            throw new CryptographicException("The release description has an unexpected size.");
        }

        if (string.IsNullOrWhiteSpace(signatureText))
        {
            throw new CryptographicException("The release signature is missing.");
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
            key.ImportSubjectPublicKeyInfo(publicKeySpki, out int bytesRead);
            if (bytesRead != publicKeySpki.Length || key.KeySize != 256)
            {
                throw new CryptographicException("The release verification key is invalid.");
            }

            byte[] payload = BuildSignedPayload(manifestJson);
            if (signature.Length != 64 ||
                !key.VerifyData(payload, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                throw new CryptographicException("The release isn't signed by the ChainMail release key.");
            }
        }

        return Parse(manifestJson, now ?? DateTimeOffset.UtcNow);
    }

    /// <summary>Parses "1.2.3" (optionally with a single leading "v"). Returns null for anything else.</summary>
    public static Version? ParseVersion(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        ReadOnlySpan<char> trimmed = text.AsSpan().Trim();
        if (trimmed.Length > 0 && trimmed[0] is 'v' or 'V')
        {
            trimmed = trimmed[1..];
        }

        return System.Version.TryParse(trimmed, out Version? version) && version.Build >= 0 && version.Revision < 0 ? version : null;
    }

    private static byte[] BuildSignedPayload(ReadOnlySpan<byte> manifestJson)
    {
        byte[] payload = new byte[SignatureDomain.Length + manifestJson.Length];
        SignatureDomain.CopyTo(payload);
        manifestJson.CopyTo(payload.AsSpan(SignatureDomain.Length));
        return payload;
    }

    private static ReleaseManifest Parse(ReadOnlySpan<byte> manifestJson, DateTimeOffset now)
    {
        try
        {
            using JsonDocument document = JsonDocument.Parse(manifestJson.ToArray());
            JsonElement root = document.RootElement;
            string product = root.GetProperty("product").GetString() ?? "";
            string rid = root.GetProperty("rid").GetString() ?? "";
            string versionText = root.GetProperty("version").GetString() ?? "";
            Version? parsedVersion = ParseVersion(versionText);
            string file = root.GetProperty("file").GetString() ?? "";
            long size = root.GetProperty("size").GetInt64();
            string sha256 = root.GetProperty("sha256").GetString() ?? "";
            string publishedText = root.GetProperty("publishedAt").GetString() ?? "";
            string expiresText = root.GetProperty("expiresAt").GetString() ?? "";

            if (product != Product ||
                rid != DefaultRid ||
                parsedVersion is null ||
                !IsSafeFileName(file) ||
                size <= 0 || size > 512L * 1024 * 1024 ||
                sha256.Length != 64 || !IsHex(sha256) ||
                !DateTimeOffset.TryParse(publishedText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset publishedAt) ||
                !DateTimeOffset.TryParse(expiresText, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset expiresAt) ||
                expiresAt <= publishedAt ||
                now > expiresAt)
            {
                throw new CryptographicException("The release description is invalid or expired.");
            }

            string normalizedVersion = $"{parsedVersion.Major}.{parsedVersion.Minor}.{parsedVersion.Build}";
            return new ReleaseManifest(normalizedVersion, file, size, sha256.ToUpperInvariant(), rid, publishedAt, expiresAt);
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
