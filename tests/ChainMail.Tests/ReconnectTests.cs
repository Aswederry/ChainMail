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

    [Theory]
    [InlineData(1, true)]
    [InlineData(48, false)]
    public async Task LastPublicAddress_SurvivesARestart_ForADay(int hoursAgo, bool kept)
    {
        IPv4Endpoint lastPublic = Ep("81.2.69.160:40000");
        NetworkId net;
        IConfigStore store;
        using (var alex = new TestNode("Alex"))
        {
            net = alex.Node.CreateNetwork("LAN party");
            lock (alex.Node.Context.Sync)
            {
                alex.Node.Context.Gossip.RememberPublic([lastPublic], DateTimeOffset.UtcNow.AddHours(-hoursAgo));
                alex.Node.Context.MarkDirty();
            }

            await Task.Delay(400);
            store = alex.Store;
        }

        using var restarted = new TestNode("Alex", store);
        MeshContext ctx = restarted.Node.Context;
        lock (ctx.Sync)
        {
            Assert.Equal(kept, ctx.Networks[net].Self.Candidates.Contains(lastPublic));
        }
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
        MemberConfig saved = ConfigMapper.ToConfig(record, known, known[0]);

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

    /// <summary>
    /// What a member holding the network key could do: rewrite the sender id inside their own code and
    /// recompute the network-key MAC. Only the sender's signature can then catch it.
    /// </summary>
    private static string SwapSender(string code, ChainMail.Core.Model.NodeId newSender, byte[] networkKey)
    {
        byte[] data = System.Buffers.Text.Base64Url.DecodeFromChars(code.AsSpan(ReconnectCode.Prefix.Length));
        newSender.Write(data.AsSpan(1 + ChainMail.Core.Model.NetworkId.Size, ChainMail.Core.Model.NodeId.Size));
        int macAt = data.Length - 4 - ReconnectCode.MacSize;
        byte[] macInput = [.. "ChainMail-ReconnectCode-v1"u8.ToArray(), .. data[..macAt]];
        System.Security.Cryptography.HMACSHA256.HashData(networkKey, macInput).CopyTo(data, macAt);
        byte[] payload = data[..^4];
        byte[] checksum = System.Security.Cryptography.SHA256.HashData(payload)[..4];
        checksum.CopyTo(data, data.Length - 4);
        return ReconnectCode.Prefix + System.Buffers.Text.Base64Url.EncodeToString(data);
    }

    /// <summary>Both members restart on new ports while apart, so neither can reach the other's saved address.</summary>
    private static async Task<(TestNode Alex, TestNode Sam, NetworkId Net)> MembersWhoLostEachOtherAsync()
    {
        var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex), "first connection");
        await Task.Delay(300); // let both save

        alex.Dispose();
        sam.Dispose();
        alex = new TestNode("Alex", alex.Store);
        sam = new TestNode("Sam", sam.Store);
        await Task.Delay(1500);
        Assert.False(alex.IsConnectedTo(net, sam));
        return (alex, sam, net);
    }

    [Fact]
    public async Task ReconnectCode_BringsBackMembersWhoseAddressesChanged()
    {
        (TestNode alex, TestNode sam, NetworkId net) = await MembersWhoLostEachOtherAsync();
        using (alex)
        using (sam)
        {
            string code = await alex.Node.CreateReconnectCodeAsync(net);
            Assert.True(ReconnectCode.LooksLike(code));

            ReconnectHandle handle = await sam.Node.UseReconnectCodeAsync(code);
            Assert.Equal("Alex", handle.MemberName);
            Assert.Equal("LAN party", handle.NetworkName);
            Assert.True(await handle.Completion.WaitAsync(TimeSpan.FromSeconds(10)));
            await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam), "Alex sees Sam again");
        }
    }

    [Fact]
    public async Task TheReplyCode_WorksTheOtherWay()
    {
        (TestNode alex, TestNode sam, NetworkId net) = await MembersWhoLostEachOtherAsync();
        using (alex)
        using (sam)
        {
            // Sam can't get through to Alex (as if Alex's router dropped them), so Alex uses Sam's code instead.
            ushort alexPort = alex.Port;
            sam.Node.Transport.DropOutgoing = ep => ep.Port == alexPort;
            ReconnectHandle samSide = await sam.Node.UseReconnectCodeAsync(await alex.Node.CreateReconnectCodeAsync(net));
            await Task.Delay(1000);
            Assert.False(samSide.Completion.IsCompleted);
            sam.Node.Transport.DropOutgoing = null;

            ReconnectHandle alexSide = await alex.Node.UseReconnectCodeAsync(samSide.ReplyCode);
            Assert.Equal("Sam", alexSide.MemberName);
            Assert.True(await alexSide.Completion.WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.True(await samSide.Completion.WaitAsync(TimeSpan.FromSeconds(10)));
        }
    }

    [Fact]
    public async Task ReconnectCodes_AreRefused_OutsideTheNetwork()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var stranger = new TestNode("Stranger");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        string code = await alex.Node.CreateReconnectCodeAsync(net);

        await Assert.ThrowsAsync<InvalidOperationException>(() => stranger.Node.UseReconnectCodeAsync(code));
        await Assert.ThrowsAsync<InvalidOperationException>(() => alex.Node.UseReconnectCodeAsync(code)); // its own

        // A code with the network key but signed by someone other than the member it names doesn't verify
        // (a member, or one removed who still knows an old key, can't speak for another).
        var dana = new TestNode("Dana");
        using (dana)
        {
            await TestMesh.InviteAsync(alex, net, dana);
            byte[] networkKey = dana.Node.Context.Networks[net].Psk;
            Assert.Throws<InvalidOperationException>(() => new ReconnectCode
            {
                NetworkId = net,
                From = alex.Node.Id,
                ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
                Candidates = [],
            }.Encode(networkKey, dana.Node.Context.Identity));

            string danaCode = await dana.Node.CreateReconnectCodeAsync(net);
            string forged = SwapSender(danaCode, alex.Node.Id, networkKey); // a valid network-key MAC, Dana's signature
            await Assert.ThrowsAsync<InvalidOperationException>(() => sam.Node.UseReconnectCodeAsync(forged));
        }
        await Assert.ThrowsAsync<FormatException>(() => sam.Node.UseReconnectCodeAsync(code[..^6]));
    }
}
