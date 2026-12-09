namespace ChainMail.App.Services.Updates;

/// <summary>
/// Public half of the maintainer's release signing key (tools/ChainMail.ReleaseTool). An update is
/// installed only if its release.json is signed by the matching private key, which never leaves the
/// maintainer's PC. Changing this means older copies can no longer accept updates.
/// </summary>
internal static class ReleaseKey
{
    public static ReadOnlySpan<byte> PublicKey => s_publicKey;

    private static readonly byte[] s_publicKey = Convert.FromBase64String(
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAETTFDK7DhSQe52v6vaFe51liAwP7/WUVEWdCWGhHMK8NuoVkegg2EzmZTALepTpLZoNtAY8sxP3Owi8I2Ez9QJA==");
}
