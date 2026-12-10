using ChainMail.Core.Config;
using ChainMail.Core.Crypto;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

/// <summary>Finding members again after addresses changed.</summary>
public class ReconnectTests
{
    private static IPv4Endpoint Ep(string text) => IPv4Endpoint.TryParse(text, out IPv4Endpoint ep) ? ep : throw new FormatException(text);

    [Fact]
    public void LastPublicAddress_IsKept_UntilANewOneIsKnown()
    {
        IPv4Endpoint[] lan = [Ep("192.168.1.20:37373")];
        IPv4Endpoint[] before = [Ep("81.2.69.160:41000"), Ep("192.168.1.20:37373")];

        // Restarted, nobody has told us our public address yet: the old one stays advertised.
        Assert.Equal(before, GossipService.KeepLastPublic(lan, before));

        // A member reports the new one: it replaces the old one.
        IPv4Endpoint[] fresh = [Ep("81.2.69.161:52000"), Ep("192.168.1.20:37373")];
        Assert.Equal(fresh, GossipService.KeepLastPublic(fresh, before));

        // Never had one: nothing is invented.
        Assert.Equal(lan, GossipService.KeepLastPublic(lan, lan));
    }

    [Fact]
    public void WorkingAddress_IsSaved_BesideTheSignedRecord()
    {
        using var identity = StaticIdentity.Generate();
        NetworkId network = NetworkId.NewRandom();
        var record = new MemberRecord
        {
            Id = identity.NodeId,
            StaticKey = identity.PublicKey,
            Name = "Sam",
            VirtualIp = 0x0A460102,
            Version = 3,
            Candidates = [Ep("192.168.1.20:37373")],
        }.Sign(identity, network);

        // The session ran over a public address the record doesn't list (it was signed with LAN addresses only).
        List<IPv4Endpoint> known = [Ep("81.2.69.160:41000"), Ep("192.168.1.20:37373")];
        MemberConfig saved = ConfigMapper.ToConfig(record, known);

        Assert.Equal(["192.168.1.20:37373"], saved.Endpoints); // exactly as signed
        Assert.Equal(["81.2.69.160:41000"], saved.Recent);
    }

    [Fact]
    public void FileStore_KeepsRecentAddresses()
    {
        string folder = Path.Combine(Path.GetTempPath(), "chainmail-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        try
        {
            var store = new FileConfigStore(Path.Combine(folder, "config.json"));
            var config = new AppConfig { DisplayName = "Alex" };
            var network = new NetworkConfig
            {
                Id = "00112233445566778899aabbccddeeff",
                Name = "LAN party",
                Psk = Convert.ToBase64String(new byte[32]),
                Subnet = "10.70.0.0",
                MyIp = "10.70.1.2",
            };
            network.Members.Add(new MemberConfig { Id = "m", Endpoints = ["192.168.1.20:37373"], Recent = ["81.2.69.160:41000"] });
            config.Networks.Add(network);
            store.Save(config);

            MemberConfig loaded = Assert.Single(Assert.Single(store.Load().Networks).Members);
            Assert.Equal(["81.2.69.160:41000"], loaded.Recent);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }
}
