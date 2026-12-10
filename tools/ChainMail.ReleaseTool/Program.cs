using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using ChainMail.Core.Config;
using ChainMail.Core.Updates;

// Maintainer tool: owns the release signing key and signs builds for publishing.
//   chainmail-release keygen                 create the signing key (once)
//   chainmail-release migrate                move a key from the old DPAPI file to a passphrase-protected one
//   chainmail-release public-key             print the public key to build into the app
//   chainmail-release backup <file>          copy the (passphrase-protected) key somewhere safe
//   chainmail-release restore <file>         bring a backup onto this PC
//   chainmail-release sign <exe> <out dir>   write release.json and release.json.sig
//
// The key lives in %AppData%\ChainMail-release, encrypted with a passphrase that is asked for every
// time it's used, so other programs running on this account can't sign with it. It is never part of
// the repository.

const int MinPassphraseLength = 12;
string keyDirectory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "ChainMail-release");
string keyPath = Path.Combine(keyDirectory, "release-key.pem");
string publicKeyPath = Path.Combine(keyDirectory, "release-key.pub");
string legacyKeyPath = Path.Combine(keyDirectory, "release-key.dpapi");

try
{
    switch (args.FirstOrDefault())
    {
        case "keygen":
            if (File.Exists(keyPath) || File.Exists(legacyKeyPath))
            {
                Fail($"A release key already exists in {keyDirectory}. Making a new one would stop every installed copy from accepting updates.");
            }

            using (ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                SaveKey(key, ReadNewPassphrase());
                Console.WriteLine($"Created the release key at {keyPath}.");
                Console.WriteLine("Back it up now with 'backup <file>': without it you can't publish updates that installed copies accept.");
                Console.WriteLine();
                Console.WriteLine("Public key (goes into ReleaseKey.cs):");
                Console.WriteLine(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo()));
            }

            break;

        case "migrate":
            if (!File.Exists(legacyKeyPath))
            {
                Fail($"There's no old key at {legacyKeyPath}.");
            }

            if (File.Exists(keyPath))
            {
                Fail($"{keyPath} already exists.");
            }

            using (ECDsa key = ECDsa.Create())
            {
                byte[] pkcs8 = Dpapi.Unprotect(File.ReadAllBytes(legacyKeyPath));
                try
                {
                    key.ImportPkcs8PrivateKey(pkcs8, out _);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pkcs8);
                }

                string passphrase = ReadNewPassphrase();
                SaveKey(key, passphrase);
                using ECDsa check = LoadKey(passphrase);
                if (!check.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()))
                {
                    Fail("The migrated key doesn't match; the old file was kept.");
                }

                File.Delete(legacyKeyPath);
                Console.WriteLine($"Moved the release key to {keyPath}. It now asks for this passphrase every time.");
                Console.WriteLine("Make a new backup with 'backup <file>'.");
            }

            break;

        case "public-key":
            if (!File.Exists(publicKeyPath))
            {
                Fail($"No public key at {publicKeyPath}. Run 'keygen', 'migrate' or 'restore' first.");
            }

            Console.WriteLine(File.ReadAllText(publicKeyPath).Trim());
            break;

        case "backup" when args.Length == 2:
            RequireKey();
            File.Copy(keyPath, args[1], overwrite: false);
            Console.WriteLine($"Wrote {args[1]}. It's protected by your passphrase; keep it somewhere other than this PC.");
            break;

        case "restore" when args.Length == 2:
            EnsureSafeKeyDirectory();
            if (File.Exists(keyPath) || File.Exists(legacyKeyPath))
            {
                Fail($"A release key already exists in {keyDirectory}.");
            }

            byte[] backupBytes = File.ReadAllBytes(args[1]);
            string backupPem = Encoding.ASCII.GetString(backupBytes);
            using (ECDsa key = ECDsa.Create())
            {
                key.ImportFromEncryptedPem(backupPem, ReadPassphrase("Passphrase: "));
                EnsureP256(key);
                Directory.CreateDirectory(keyDirectory);
                EnsureSafeKeyDirectory();
                WriteNew(keyPath, backupBytes);
                WriteNew(publicKeyPath, Encoding.ASCII.GetBytes(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())));
                Console.WriteLine($"Restored the release key to {keyPath}.");
            }

            break;

        case "sign" when args.Length == 3:
            Sign(args[1], args[2]);
            break;

        default:
            Console.WriteLine("Usage: chainmail-release keygen | migrate | public-key | backup <file> | restore <file> | sign <exe> <out dir>");
            return 2;
    }

    return 0;
}
catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException or ArgumentException or InvalidOperationException)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}

void Sign(string exePath, string outDirectory)
{
    EnsureSafeKeyDirectory();
    if (!File.Exists(publicKeyPath))
    {
        Fail($"No public key at {publicKeyPath}. Run 'keygen', 'migrate' or 'restore' first.");
    }

    byte[] expectedPublicKey = Convert.FromBase64String(File.ReadAllText(publicKeyPath).Trim());

    string version;
    string hash;
    long size;
    // Hold the exe locked against renames/writes while reading its version and hashing it.
    using (var stream = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.Read))
    {
        // The exe's file version is "0.2.0.0"; releases are numbered "0.2.0".
        if (!Version.TryParse(FileVersionInfo.GetVersionInfo(exePath).FileVersion, out Version? fileVersion))
        {
            Fail($"Couldn't read a version from {exePath}.");
        }

        version = $"{fileVersion.Major}.{fileVersion.Minor}.{Math.Max(0, fileVersion.Build)}";
        size = stream.Length;
        hash = ReleaseManifest.HashFile(stream);
    }

    DateTimeOffset now = DateTimeOffset.UtcNow;
    var manifest = new ReleaseManifest(version, Path.GetFileName(exePath), size, hash, ReleaseManifest.DefaultRid, now, now + ReleaseManifest.DefaultValidity);
    byte[] json = manifest.ToJson();
    RequireKey();
    using ECDsa key = LoadKey(ReadPassphrase("Release key passphrase: "));
    EnsureP256(key);
    string signature = ReleaseManifest.Sign(json, key);
    string legacySignature = ReleaseManifest.SignLegacy(json, key); // for copies up to 0.4, which check only this

    // Prove both published signatures verify against the pinned release-key.pub file.
    ReleaseManifest.Verify(json, signature, expectedPublicKey, now);
    if (!ReleaseManifest.CheckLegacySignature(json, legacySignature, expectedPublicKey))
    {
        Fail("The signature for older copies doesn't verify against release-key.pub.");
    }

    Directory.CreateDirectory(outDirectory);
    WriteAtomic(Path.Combine(outDirectory, ReleaseManifest.ManifestAssetName), json);
    WriteAtomic(Path.Combine(outDirectory, ReleaseManifest.SignatureAssetName), Encoding.ASCII.GetBytes(signature));
    WriteAtomic(Path.Combine(outDirectory, ReleaseManifest.LegacySignatureAssetName), Encoding.ASCII.GetBytes(legacySignature));
    Console.WriteLine($"Signed {manifest.FileName} {manifest.Version} ({size:N0} bytes, SHA-256 {hash}).");
}

void EnsureSafeKeyDirectory()
{
    string full = Path.GetFullPath(keyDirectory);
    string? cur = full;
    while (!string.IsNullOrEmpty(cur))
    {
        if (Directory.Exists(cur) || File.Exists(cur))
        {
            FileAttributes attrs = File.GetAttributes(cur);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                Fail($"Refusing to use reparse point in key path: {cur}");
            }
        }

        string? parent = Path.GetDirectoryName(cur);
        if (string.Equals(parent, cur, StringComparison.OrdinalIgnoreCase))
        {
            break;
        }

        cur = parent;
    }
}

static void EnsureP256(ECDsa key)
{
    if (key.KeySize != 256)
    {
        Fail($"Release key must be NIST P-256 (got {key.KeySize}-bit key).");
    }

    ECParameters p = key.ExportParameters(includePrivateParameters: false);
    if (!string.Equals(p.Curve.Oid?.Value, ECCurve.NamedCurves.nistP256.Oid?.Value, StringComparison.Ordinal))
    {
        Fail("Release key must use the NIST P-256 curve.");
    }
}

static void WriteAtomic(string path, byte[] bytes)
{
    string tmp = $"{path}.{Guid.NewGuid():N}.tmp";
    try
    {
        using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            fs.Write(bytes);
            fs.Flush(flushToDisk: true);
        }

        File.Move(tmp, path, overwrite: true);
    }
    catch
    {
        try { File.Delete(tmp); } catch { }
        throw;
    }
}

void RequireKey()
{
    if (File.Exists(keyPath))
    {
        return;
    }

    Fail(File.Exists(legacyKeyPath)
        ? $"The key is still in the old format ({legacyKeyPath}). Run 'migrate' first."
        : $"No release key at {keyPath}. Run 'keygen' or 'restore' first.");
}

void SaveKey(ECDsa key, string passphrase)
{
    EnsureSafeKeyDirectory();
    Directory.CreateDirectory(keyDirectory);
    EnsureSafeKeyDirectory();
    var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 600_000);
    WriteNew(keyPath, Encoding.ASCII.GetBytes(key.ExportEncryptedPkcs8PrivateKeyPem(passphrase, pbe)));
    WriteNew(publicKeyPath, Encoding.ASCII.GetBytes(Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())));
}

ECDsa LoadKey(string passphrase)
{
    EnsureSafeKeyDirectory();
    ECDsa key = ECDsa.Create();
    try
    {
        key.ImportFromEncryptedPem(File.ReadAllText(keyPath), passphrase);
        EnsureP256(key);
        return key;
    }
    catch
    {
        key.Dispose();
        throw;
    }
}

// Never overwrites: a key file that exists stays as it is.
static void WriteNew(string path, byte[] contents)
{
    using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None);
    file.Write(contents);
}

static string ReadNewPassphrase()
{
    string passphrase = ReadPassphrase("New passphrase for the release key: ");
    if (passphrase.Length < MinPassphraseLength || passphrase != ReadPassphrase("Repeat it: "))
    {
        Fail($"The passphrases don't match, or it's shorter than {MinPassphraseLength} characters.");
    }

    return passphrase;
}

static string ReadPassphrase(string prompt)
{
    if (Console.IsInputRedirected)
    {
        Fail("This needs to be run in an interactive console, to type the passphrase.");
    }

    Console.Write(prompt);
    var text = new StringBuilder();
    try
    {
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
    finally
    {
        for (int i = 0; i < text.Length; i++)
        {
            text[i] = '\0';
        }

        text.Clear();
    }
}

[System.Diagnostics.CodeAnalysis.DoesNotReturn]
static void Fail(string message) => throw new ArgumentException(message);
