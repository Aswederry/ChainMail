using ChainMail.Core.Resources;
using System.Security.Cryptography;
using System.Text.Json;
using ChainMail.Core.Diagnostics;

namespace ChainMail.Core.Config;

public interface IConfigStore
{
    AppConfig Load();

    void Save(AppConfig config);
}

/// <summary>Keeps the config in memory only (tests, throwaway nodes).</summary>
public sealed class MemoryConfigStore : IConfigStore
{
    private readonly Lock _gate = new();
    private string _json;

    public MemoryConfigStore(AppConfig? initial = null)
    {
        _json = JsonSerializer.Serialize(initial ?? new AppConfig(), ConfigJsonContext.Default.AppConfig);
    }

    public AppConfig Load()
    {
        lock (_gate)
        {
            AppConfig config = JsonSerializer.Deserialize(_json, ConfigJsonContext.Default.AppConfig) ?? new AppConfig();
            config.Normalize();
            return config;
        }
    }

    public void Save(AppConfig config)
    {
        lock (_gate)
        {
            _json = JsonSerializer.Serialize(config, ConfigJsonContext.Default.AppConfig);
        }
    }
}

/// <summary>
/// JSON file storing node settings. The identity key and network keys are encrypted with DPAPI,
/// so the file is useless if copied to another account or PC.
/// </summary>
public sealed class FileConfigStore(string path) : IConfigStore
{
    private readonly Lock _gate = new();

    public string Path { get; } = System.IO.Path.GetFullPath(path);

    public AppConfig Load()
    {
        lock (_gate)
        {
            PathSafety.EnsureNoReparsePoints(Path);
            if (!File.Exists(Path))
            {
                return new AppConfig();
            }

            try
            {
                AppConfig config;
                using (FileStream fs = File.OpenRead(Path))
                {
                    config = JsonSerializer.Deserialize(fs, ConfigJsonContext.Default.AppConfig) ?? new AppConfig();
                }

                config.Normalize();

                if (config.UdpPort is < 0 or > 65535)
                {
                    Log.Warn(Loc.F(CoreStrings.Config_BadPort, config.UdpPort, AppConfig.DefaultUdpPort));
                    config.UdpPort = AppConfig.DefaultUdpPort;
                }

                if (config.IdentityPrivateKey is not null)
                {
                    config.IdentityPrivateKey = Unprotect(config.IdentityPrivateKey);
                }

                foreach (NetworkConfig network in config.Networks)
                {
                    network.Psk = Unprotect(network.Psk);
                    network.OldKeys = network.OldKeys.Select(Unprotect).ToList();
                }

                return config;
            }
            catch (CryptographicException ex)
            {
                string backup = BackupCorruptFile();
                string message = Loc.F(CoreStrings.Config_Undecryptable, ex.Message, backup);
                Log.Error(message);
                throw new InvalidOperationException(message, ex);
            }
            catch (Exception ex) when (ex is JsonException or FormatException)
            {
                string backup = BackupCorruptFile();
                Log.Error(Loc.F(CoreStrings.Config_Unreadable, ex.Message, backup));
                return new AppConfig();
            }
        }
    }

    public void Save(AppConfig config)
    {
        lock (_gate)
        {
            PathSafety.EnsureNoReparsePoints(Path);

            // Build an encrypted copy directly without serializing plaintext secrets to an intermediate string.
            AppConfig copy = CloneWithProtectedSecrets(config);

            string? directory = System.IO.Path.GetDirectoryName(Path);
            if (!string.IsNullOrEmpty(directory))
            {
                Directory.CreateDirectory(directory);
                PathSafety.EnsureNoReparsePoints(directory);
            }

            string temp = $"{Path}.{Guid.NewGuid():N}.tmp";
            try
            {
                using (var fs = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    JsonSerializer.Serialize(fs, copy, ConfigJsonContext.Default.AppConfig);
                    fs.Flush(flushToDisk: true);
                }

                PathSafety.EnsureNoReparsePoints(Path);
                File.Move(temp, Path, overwrite: true);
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
    }

    private string BackupCorruptFile()
    {
        string stamp = DateTime.UtcNow.ToString("yyyyMMddHHmmss");
        string backup = $"{Path}.broken.{stamp}";
        if (File.Exists(backup))
        {
            backup = $"{Path}.broken.{stamp}.{Guid.NewGuid():N}";
        }

        PathSafety.EnsureNoReparsePoints(backup);
        File.Copy(Path, backup, overwrite: false);
        return backup;
    }

    private static AppConfig CloneWithProtectedSecrets(AppConfig source)
    {
        var copy = new AppConfig
        {
            DisplayName = source.DisplayName,
            IdentityPrivateKey = source.IdentityPrivateKey is not null ? Protect(source.IdentityPrivateKey) : null,
            IdentityPublicKey = source.IdentityPublicKey,
            UdpPort = source.UdpPort is >= 0 and <= 65535 ? source.UdpPort : AppConfig.DefaultUdpPort,
            StunServers = new List<string>(source.StunServers),
            PreferAdapterForBroadcast = source.PreferAdapterForBroadcast,
            LastPublicEndpoints = new List<string>(source.LastPublicEndpoints),
            LastPublicAt = source.LastPublicAt,
            MarkAdapterPrivate = source.MarkAdapterPrivate,
            Networks = new List<NetworkConfig>(source.Networks.Count),
        };

        foreach (NetworkConfig network in source.Networks)
        {
            var networkCopy = new NetworkConfig
            {
                Id = network.Id,
                Name = network.Name,
                Psk = Protect(network.Psk),
                Subnet = network.Subnet,
                MyIp = network.MyIp,
                SelfVersion = network.SelfVersion,
                Off = network.Off,
                Policies = new List<string>(network.Policies),
                OldKeys = network.OldKeys.Select(Protect).ToList(),
                OldKeyMembers = new List<string>(network.OldKeyMembers),
                Shares = network.Shares.Select(static s => new ShareConfig
                {
                    Id = s.Id,
                    Name = s.Name,
                    Device = s.Device,
                    DevicePort = s.DevicePort,
                    Port = s.Port,
                    Tcp = s.Tcp,
                    Udp = s.Udp,
                }).ToList(),
                Members = new List<MemberConfig>(network.Members.Count),
            };

            foreach (MemberConfig member in network.Members)
            {
                networkCopy.Members.Add(new MemberConfig
                {
                    Id = member.Id,
                    StaticKey = member.StaticKey,
                    Name = member.Name,
                    Ip = member.Ip,
                    Version = member.Version,
                    Left = member.Left,
                    Signature = member.Signature,
                    Endpoints = new List<string>(member.Endpoints),
                    Recent = new List<string>(member.Recent),
                });
            }

            copy.Networks.Add(networkCopy);
        }

        return copy;
    }

    private static string Protect(string base64)
    {
        if (string.IsNullOrEmpty(base64))
        {
            throw new CryptographicException("Cannot protect an empty secret.");
        }

        if (base64.Length <= 84)
        {
            Span<byte> stackBuf = stackalloc byte[64];
            if (!Convert.TryFromBase64String(base64, stackBuf, out int written))
            {
                throw new FormatException("Invalid base64 secret.");
            }

            try
            {
                return Convert.ToBase64String(Dpapi.Protect(stackBuf[..written]));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(stackBuf[..written]);
            }
        }

        byte[] plain = Convert.FromBase64String(base64);
        try
        {
            return Convert.ToBase64String(Dpapi.Protect(plain));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }

    private static string Unprotect(string protectedBase64)
    {
        if (string.IsNullOrEmpty(protectedBase64))
        {
            throw new CryptographicException("Stored secret is empty.");
        }

        if (protectedBase64.Length <= 680)
        {
            Span<byte> stackCipher = stackalloc byte[512];
            if (!Convert.TryFromBase64String(protectedBase64, stackCipher, out int written))
            {
                throw new FormatException("Invalid base64 protected secret.");
            }

            return Dpapi.UnprotectToBase64(stackCipher[..written]);
        }

        byte[] cipher = Convert.FromBase64String(protectedBase64);
        return Dpapi.UnprotectToBase64(cipher);
    }
}
