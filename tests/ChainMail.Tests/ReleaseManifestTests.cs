using System.Security.Cryptography;
using System.Text;
using ChainMail.Core.Updates;

namespace ChainMail.Tests;

public class ReleaseManifestTests
{
    private static readonly DateTimeOffset SamplePublished = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset SampleExpires = SamplePublished + TimeSpan.FromDays(365);
    private static readonly ReleaseManifest Sample = new("0.2.1", "ChainMail.exe", 21_000_000, new string('A', 64), ReleaseManifest.DefaultRid, SamplePublished, SampleExpires);

    [Fact]
    public void SignedManifest_Verifies()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = Sample.ToJson();
        string signature = ReleaseManifest.Sign(json, key);

        ReleaseManifest verified = ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo(), SamplePublished + TimeSpan.FromDays(1));
        Assert.Equal(Sample, verified);
    }

    [Fact]
    public void ExpiredManifest_AndNullSignature_AreRejected()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = Sample.ToJson();
        string signature = ReleaseManifest.Sign(json, key);

        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo(), SampleExpires + TimeSpan.FromSeconds(1)));
        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, null, key.ExportSubjectPublicKeyInfo(), SamplePublished));
    }

    [Fact]
    public void TamperedManifest_IsRejected()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string signature = ReleaseManifest.Sign(Sample.ToJson(), key);
        byte[] tampered = (Sample with { Sha256 = new string('B', 64) }).ToJson();

        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(tampered, signature, key.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void OtherKeysSignature_IsRejected()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa attacker = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = Sample.ToJson();
        string signature = ReleaseManifest.Sign(json, attacker);

        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo()));
    }

    [Theory]
    [InlineData("not base64!")]
    [InlineData("")]
    [InlineData("AAAA")]
    public void MalformedSignature_IsRejected(string signature)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(Sample.ToJson(), signature, key.ExportSubjectPublicKeyInfo()));
    }

    [Theory]
    [InlineData("..\\evil.exe")]
    [InlineData("ChainMail.dll")]
    [InlineData("sub/ChainMail.exe")]
    public void UnsafeFileName_IsRejectedEvenWhenSigned(string fileName)
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = (Sample with { FileName = fileName }).ToJson();
        string signature = ReleaseManifest.Sign(json, key);

        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void WrongProduct_IsRejectedEvenWhenSigned()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(Sample.ToJson()).Replace("\"ChainMail\"", "\"Other\"", StringComparison.Ordinal));
        string signature = ReleaseManifest.Sign(json, key);

        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo()));
    }

    [Theory]
    [InlineData("0.2.0", "0.2.0")]
    [InlineData("v1.10.3", "1.10.3")]
    [InlineData(" 0.3.0 ", "0.3.0")]
    [InlineData("vvvv1.2.3", null)]
    [InlineData("0.2", null)]
    [InlineData("0.2.0.1", null)]
    [InlineData("latest", null)]
    [InlineData(null, null)]
    public void ParseVersion_AcceptsOnlyThreePartVersions(string? text, string? expected) =>
        Assert.Equal(expected is null ? null : Version.Parse(expected), ReleaseManifest.ParseVersion(text));

    [Fact]
    public void NewerVersions_CompareNumerically() =>
        Assert.True(ReleaseManifest.ParseVersion("0.10.0") > ReleaseManifest.ParseVersion("0.9.9"));

    /// <summary>
    /// What ChainMail 0.4 does with release.json and release.json.sig, copied from it: a plain signature
    /// over the JSON, then these five fields. Later releases must keep passing this, or 0.4 copies can't update.
    /// </summary>
    private static bool PassesTheCheckIn04(byte[] json, string signatureText, byte[] publicKeySpki)
    {
        using ECDsa key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(publicKeySpki, out _);
        if (!key.VerifyData(json, Convert.FromBase64String(signatureText), HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
        {
            return false;
        }

        using var document = System.Text.Json.JsonDocument.Parse(json);
        System.Text.Json.JsonElement root = document.RootElement;
        return root.GetProperty("product").GetString() == "ChainMail" &&
               ReleaseManifest.ParseVersion(root.GetProperty("version").GetString()) is not null &&
               root.GetProperty("file").GetString()!.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
               root.GetProperty("size").GetInt64() > 0 &&
               root.GetProperty("sha256").GetString()!.Length == 64;
    }

    [Fact]
    public void OlderCopies_CanStillCheckANewRelease()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = key.ExportSubjectPublicKeyInfo();
        byte[] json = Sample.ToJson();

        string legacy = ReleaseManifest.SignLegacy(json, key);
        Assert.True(PassesTheCheckIn04(json, legacy, spki));
        Assert.True(ReleaseManifest.CheckLegacySignature(json, legacy, spki));

        // The new signature alone would be refused by 0.4, which is why both are published.
        Assert.False(PassesTheCheckIn04(json, ReleaseManifest.Sign(json, key), spki));
    }

    [Fact]
    public void ThePlainSignature_IsNotAcceptedInPlaceOfTheNewOne()
    {
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] json = Sample.ToJson();
        string legacy = ReleaseManifest.SignLegacy(json, key);
        Assert.Throws<CryptographicException>(() => ReleaseManifest.Verify(json, legacy, key.ExportSubjectPublicKeyInfo(), SamplePublished));
    }
}
