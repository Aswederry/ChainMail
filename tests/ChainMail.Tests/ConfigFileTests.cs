using ChainMail.Core.Config;

namespace ChainMail.Tests;

public class ConfigFileTests
{
    /// <summary>Every network setting must survive the real file store, which copies fields one by one to encrypt keys.</summary>
    [Fact]
    public void FileStore_KeepsEveryNetworkSetting()
    {
        string folder = Path.Combine(Path.GetTempPath(), "chainmail-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var store = new FileConfigStore(Path.Combine(folder, "config.json"));
            var config = new AppConfig { DisplayName = "Alex" };
            config.Networks.Add(new NetworkConfig
            {
                Id = "00112233445566778899aabbccddeeff",
                Name = "LAN party",
                Psk = Convert.ToBase64String(new byte[32]),
                Subnet = "10.70.0.0",
                MyIp = "10.70.1.2",
                SelfVersion = 5,
                Off = true,
                Policies = ["cG9saWN5"],
                OldKeys = [Convert.ToBase64String(Enumerable.Repeat((byte)7, 32).ToArray())],
                OldKeyMembers = ["member"],
                Shares = [new ShareConfig { Id = 9, Name = "NAS", Device = "192.168.1.20", DevicePort = 445, Port = 4450, Tcp = true }],
            });
            store.Save(config);

            NetworkConfig loaded = Assert.Single(store.Load().Networks);
            Assert.True(loaded.Off);
            Assert.Equal(["cG9saWN5"], loaded.Policies);
            Assert.Equal(config.Networks[0].Psk, loaded.Psk);
            Assert.Equal(5ul, loaded.SelfVersion);
            Assert.Equal(config.Networks[0].OldKeys, loaded.OldKeys);
            Assert.Equal(["member"], loaded.OldKeyMembers);
            ShareConfig share = Assert.Single(loaded.Shares);
            Assert.Equal(("NAS", "192.168.1.20", 445, 4450, true, false), (share.Name, share.Device, share.DevicePort, share.Port, share.Tcp, share.Udp));
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
