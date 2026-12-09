using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ChainMail.Core.Config;
using ChainMail.Core.Updates;

// Maintainer tool: owns the release signing key and signs builds for publishing.
//   chainmail-release keygen                 create the signing key (once)
//   chainmail-release public-key             print the public key to build into the app
//   chainmail-release backup <file>          password-protected copy of the key for safekeeping
//   chainmail-release restore <file>         bring a backup onto this PC
//   chainmail-release sign <exe> <out dir>   write release.json and release.json.sig
//
// The key lives in %AppData%\ChainMail-release, encrypted with DPAPI for this Windows account.
// It is never part of the repository.

string keyDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ChainMail-release");
string keyPath = Path.Combine(keyDirectory, "release-key.dpapi");

try
{
    switch (args.FirstOrDefault())
    {
        case "keygen":
            if (File.Exists(keyPath))
            {
                Fail($"A release key already exists at {keyPath}. Making a new one would stop every installed copy from accepting updates.");
            }

            using (ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                SaveKey(key);
                Console.WriteLine($"Created the release key at {keyPath}.");
                Console.WriteLine("Back it up now with 'backup <file>': without it you can't publish updates that installed copies accept.");
                Console.WriteLine();
                Console.WriteLine("Public key (goes into ReleaseKey.cs):");
                Console.WriteLine(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
            }

            break;

        case "public-key":
            using (ECDsa key = LoadKey())
            {
                Console.WriteLine(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
            }

            break;

        case "backup" when args.Length == 2:
            using (ECDsa key = LoadKey())
            {
                string password = ReadPassword("Password for the backup: ");
                if (password.Length < 12 || password != ReadPassword("Repeat it: "))
                {
                    Fail("The passwords don't match, or it's shorter than 12 characters.");
                }

                var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000);
                File.WriteAllText(args[1], key.ExportEncryptedPkcs8PrivateKeyPem(password, pbe));
                Console.WriteLine($"Wrote {args[1]}. Keep it somewhere other than this PC, with the password stored separately.");
            }

            break;

        case "restore" when args.Length == 2:
            if (File.Exists(keyPath))
            {
                Fail($"A release key already exists at {keyPath}.");
            }

            using (ECDsa key = ECDsa.Create())
            {
                key.ImportFromEncryptedPem(File.ReadAllText(args[1]), ReadPassword("Backup password: "));
                SaveKey(key);
                Console.WriteLine($"Restored the release key to {keyPath}.");
            }

            break;

        case "sign" when args.Length == 3:
            Sign(args[1], args[2]);
            break;

        default:
            Console.WriteLine("Usage: chainmail-release keygen | public-key | backup <file> | restore <file> | sign <exe> <out dir>");
            return 2;
    }

    return 0;
}
catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

void Sign(string exePath, string outDirectory)
{
    // The exe's file version is "0.2.0.0"; releases are numbered "0.2.0".
    if (!Version.TryParse(FileVersionInfo.GetVersionInfo(exePath).FileVersion, out Version? fileVersion))
    {
        Fail($"Couldn't read a version from {exePath}.");
    }

    string version = Format(fileVersion);

    string hash;
    long size;
    using (FileStream stream = File.OpenRead(exePath))
    {
        size = stream.Length;
        hash = ReleaseManifest.HashFile(stream);
    }

    var manifest = new ReleaseManifest(version, Path.GetFileName(exePath), size, hash);
    byte[] json = manifest.ToJson();
    using ECDsa key = LoadKey();
    string signature = ReleaseManifest.Sign(json, key);

    // Prove the published pair verifies exactly as the app will check it.
    ReleaseManifest.Verify(json, signature, key.ExportSubjectPublicKeyInfo());

    Directory.CreateDirectory(outDirectory);
    File.WriteAllBytes(Path.Combine(outDirectory, ReleaseManifest.ManifestAssetName), json);
    File.WriteAllText(Path.Combine(outDirectory, ReleaseManifest.SignatureAssetName), signature);
    Console.WriteLine($"Signed {manifest.FileName} {manifest.Version} ({size:N0} bytes, SHA-256 {hash}).");
}

static string Format(Version v) => $"{v.Major}.{v.Minor}.{Math.Max(0, v.Build)}";

void SaveKey(ECDsa key)
{
    Directory.CreateDirectory(keyDirectory);
    byte[] pkcs8 = key.ExportPkcs8PrivateKey();
    try
    {
        File.WriteAllBytes(keyPath, Dpapi.Protect(pkcs8));
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pkcs8);
    }
}

ECDsa LoadKey()
{
    if (!File.Exists(keyPath))
    {
        Fail($"No release key at {keyPath}. Run 'keygen' or 'restore' first.");
    }

    byte[] pkcs8 = Dpapi.Unprotect(File.ReadAllBytes(keyPath));
    try
    {
        ECDsa key = ECDsa.Create();
        key.ImportPkcs8PrivateKey(pkcs8, out _);
        return key;
    }
    finally
    {
        CryptographicOperations.ZeroMemory(pkcs8);
    }
}

static string ReadPassword(string prompt)
{
    Console.Write(prompt);
    var text = new StringBuilder();
    while (true)
    {
        ConsoleKeyInfo key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            return text.ToString();
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (text.Length > 0)
            {
                text.Length--;
            }
        }
        else if (!char.IsControl(key.KeyChar))
        {
            text.Append(key.KeyChar);
        }
    }
}

[System.Diagnostics.CodeAnalysis.DoesNotReturn]
static void Fail(string message) => throw new ArgumentException(message);
