using ChainMail.Core.Crypto;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

/// <summary>Choosing which member relays traffic between two members that can't connect directly.</summary>
public class RelayChoiceTests
{
    [Fact]
    public void TheWholeRouteCounts_NotOnlyTheFirstLeg()
    {
        var network = new MeshNetwork(NetworkId.NewRandom(), "LAN party");
        Peer target = NewPeer(network, "Kim");
        Peer near = NewPeer(network, "Alex");   // close to us, far from Kim
        Peer middle = NewPeer(network, "Dana"); // a bit further from us, close to Kim

        near.AddRttSample(5);
        near.GetOrCreateNeighborRtt()[target.Id] = 80;
        middle.AddRttSample(30);
        middle.GetOrCreateNeighborRtt()[target.Id] = 10;

        Assert.Equal(85, PathService.RouteCostMs(near, target));
        Assert.Equal(40, PathService.RouteCostMs(middle, target));
    }

    [Fact]
    public void ARelayThatDoesNotReportPings_CountsItsLegAsLongAsOurs()
    {
        var network = new MeshNetwork(NetworkId.NewRandom(), "LAN party");
        Peer target = NewPeer(network, "Kim");
        Peer older = NewPeer(network, "Alex");
        Assert.True(PathService.RouteCostMs(older, target) > 10_000); // no ping to it yet

        older.AddRttSample(12);
        Assert.Equal(24, PathService.RouteCostMs(older, target));
    }

    [Fact]
    public void OneSlowPing_MovesTheAverageOnlyAQuarter()
    {
        var network = new MeshNetwork(NetworkId.NewRandom(), "LAN party");
        Peer peer = NewPeer(network, "Alex");
        peer.AddRttSample(20);
        peer.AddRttSample(100);
        Assert.Equal(100, peer.RttMs);
        Assert.Equal(40, peer.SmoothedRttMs);
    }

    [Fact]
    public void NeighborLatency_RoundTrips()
    {
        NodeId a = NodeId.Read(System.Security.Cryptography.RandomNumberGenerator.GetBytes(NodeId.Size));
        NodeId b = NodeId.Read(System.Security.Cryptography.RandomNumberGenerator.GetBytes(NodeId.Size));
        var buffer = new byte[WireFormat.MaxDatagramSize];
        int length = ControlMessages.WriteNeighborLatency(buffer, [a, b], [7, -1]);
        Assert.Equal((byte)MessageKind.NeighborLatency, buffer[0]);

        var neighbors = new HashSet<NodeId>();
        var rtt = new Dictionary<NodeId, int>();
        Assert.True(ControlMessages.TryReadNeighborLatency(buffer.AsSpan(1, length - 1), neighbors, rtt));
        Assert.True(neighbors.SetEquals([a, b]));
        Assert.Equal(7, rtt[a]);
        Assert.False(rtt.ContainsKey(b)); // unknown stays unknown

        Assert.False(ControlMessages.TryReadNeighborLatency(buffer.AsSpan(1, length - 2), neighbors, rtt));
    }

    [Fact]
    public async Task MembersTellEachOtherTheirPings()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        sam.BlockDirect(kim);

        NetworkId net = alex.Node.CreateNetwork("Relay test");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, kim), "Sam reaches Kim through Alex", 15_000);

        // Sam learns how fast Alex reaches Kim, which is what relay choice needs.
        await TestMesh.WaitUntil(() =>
        {
            MeshContext ctx = sam.Node.Context;
            lock (ctx.Sync)
            {
                return ctx.Networks[net].Peers[alex.Node.Id].NeighborRttMs(kim.Node.Id) >= 0;
            }
        }, "Alex's ping to Kim reported to Sam", 15_000);
    }

    private static Peer NewPeer(MeshNetwork network, string name)
    {
        using var identity = StaticIdentity.Generate();
        MemberRecord record = new MemberRecord
        {
            Id = identity.NodeId,
            StaticKey = identity.PublicKey,
            Name = name,
            VirtualIp = 0x0A640000u + (uint)network.Peers.Count + 2,
            Version = 1,
            Candidates = [new IPv4Endpoint(0x7F000001, 40000)],
        }.Sign(identity, network.Id);
        var peer = new Peer(network, record, MeshContext.Now);
        network.Peers[peer.Id] = peer;
        return peer;
    }
}

/// <summary>What members send each other while nothing changes.</summary>
public class IdleTrafficTests
{
    [Fact]
    public async Task MembersWhoAgree_SendOnlyAFingerprint_AndChangesStillSpread()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(
            () => sam.IsConnectedTo(net, kim) && kim.Member(net, sam) is { Name: "Sam" } && sam.Member(net, kim) is { Name: "Kim" },
            "everyone knows everyone", 15_000);
        await Task.Delay(2500); // let the first exchanges settle

        int[] before = [FullSent(alex), FullSent(sam), FullSent(kim)];
        await Task.Delay(3500); // several gossip rounds with the test timings
        int[] after = [FullSent(alex), FullSent(sam), FullSent(kim)];
        Assert.Equal(before, after);

        // A change still reaches everyone through the fingerprints.
        sam.Node.UpdateSettings(sam.Node.GetSettings() with { DisplayName = "Samantha" });
        await TestMesh.WaitUntil(
            () => alex.Member(net, sam) is { Name: "Samantha" } && kim.Member(net, sam) is { Name: "Samantha" },
            "the new name spread");
    }

    private static int FullSent(TestNode node)
    {
        lock (node.Node.Context.Sync)
        {
            return node.Node.Context.Gossip.FullRostersSent;
        }
    }
}

/// <summary>How fast a game's traffic moves to a relay when the direct path breaks.</summary>
public class FailoverTests
{
    [Fact]
    public async Task WhilePlaying_ABrokenDirectPath_IsLeftInSeconds()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(
            () => sam.Member(net, kim) is { Status: PeerStatus.Direct, VirtualIp.Length: > 0 } &&
                  kim.Member(net, sam) is { Status: PeerStatus.Direct, VirtualIp.Length: > 0 },
            "Sam and Kim connected directly", 15_000);

        int atKim = 0;
        int atSam = 0;
        kim.Node.DataPlane.InboundObserver = _ => Interlocked.Increment(ref atKim);
        sam.Node.DataPlane.InboundObserver = _ => Interlocked.Increment(ref atSam);
        byte[] toKim = TestMesh.UdpPacket(sam.MyIp(net), kim.MyIp(net), 25565, "move"u8);
        byte[] toSam = TestMesh.UdpPacket(kim.MyIp(net), sam.MyIp(net), 25565, "move"u8);

        using var playing = new CancellationTokenSource();
        Task game = Task.Run(async () =>
        {
            while (!playing.IsCancellationRequested)
            {
                sam.Node.DataPlane.OnOutboundPacket(toKim);
                kim.Node.DataPlane.OnOutboundPacket(toSam);
                await Task.Delay(50);
            }
        });

        try
        {
            await TestMesh.WaitUntil(() => Volatile.Read(ref atKim) > 5 && Volatile.Read(ref atSam) > 5, "game traffic flowing");
            sam.BlockDirect(kim);
            var clock = System.Diagnostics.Stopwatch.StartNew();
            Interlocked.Exchange(ref atKim, 0);
            Interlocked.Exchange(ref atSam, 0);

            // Anything still in flight is gone; what arrives later came through Alex.
            await Task.Delay(100);
            Interlocked.Exchange(ref atKim, 0);
            Interlocked.Exchange(ref atSam, 0);
            await TestMesh.WaitUntil(() => Volatile.Read(ref atKim) > 3 && Volatile.Read(ref atSam) > 3, "traffic back through Alex", 10_000);

            // With the test timings the long timeout is 4 s; while playing, 1.5 s of silence is enough.
            Assert.True(clock.ElapsedMilliseconds < 3500, $"Took {clock.ElapsedMilliseconds} ms.");
            Assert.Equal(PeerStatus.Relayed, sam.Member(net, kim)!.Status);
        }
        finally
        {
            playing.Cancel();
            await game;
        }
    }
}
