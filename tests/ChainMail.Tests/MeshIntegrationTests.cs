using System.Security.Cryptography;
using ChainMail.Core.Config;
using ChainMail.Core.Crypto;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

/// <summary>Real nodes talking over real UDP sockets on localhost, without virtual adapters.</summary>
public class MeshIntegrationTests
{
    [Fact]
    public async Task Invite_JoinsAndCarriesPacketsBothWays()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");

        Assert.Equal(net, await TestMesh.InviteAsync(alex, net, sam));
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex), "Alex and Sam connected");
        await TestMesh.WaitUntil(
            () => sam.Member(net, alex) is { Name: "Alex", VirtualIp.Length: > 0 } &&
                  alex.Member(net, sam) is { Name: "Sam", VirtualIp.Length: > 0 },
            "names and virtual IPs gossiped");

        uint alexIp = alex.MyIp(net);
        uint samIp = sam.MyIp(net);
        Assert.NotEqual(0u, samIp);
        Assert.Equal(alexIp & 0xFFFF0000, samIp & 0xFFFF0000);
        Assert.Equal(sam.Network(net).Subnet, alex.Network(net).Subnet);

        alex.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(alexIp, samIp, 25565, "ping"u8));
        byte[]? atSam = sam.Take();
        Assert.NotNull(atSam);
        Assert.Equal("ping"u8.ToArray(), atSam[28..]);

        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(samIp, alexIp, 25565, "pong"u8));
        byte[]? atAlex = alex.Take();
        Assert.NotNull(atAlex);
        Assert.Equal("pong"u8.ToArray(), atAlex[28..]);
    }

    [Fact]
    public async Task ThirdMember_ConnectsToEveryoneAndGetsBroadcasts()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("Squad");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);

        // Sam and Kim never exchanged codes; they find each other through Alex.
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, kim) && kim.IsConnectedTo(net, sam), "Sam and Kim connected via gossip");
        await TestMesh.WaitUntil(() => sam.Member(net, kim)!.Status == PeerStatus.Direct, "Sam-Kim path is direct");

        uint samIp = sam.MyIp(net);
        uint kimIp = kim.MyIp(net);
        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(samIp, kimIp, 4445, "hi kim"u8));
        Assert.Equal("hi kim"u8.ToArray(), kim.Take()![28..]);

        // Minecraft-style LAN announcement: multicast must reach everyone else.
        uint multicast = 0xE000023C; // 224.0.2.60
        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(samIp, multicast, 4445, "[MOTD]world[/MOTD]"u8));
        Assert.Equal(multicast, ReadDestination(alex.Take()!));
        Assert.Equal(multicast, ReadDestination(kim.Take()!));

        // Subnet broadcast too.
        uint broadcast = (samIp & 0xFFFF0000) | 0xFFFF;
        kim.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(kimIp, broadcast, 9999, "anyone?"u8));
        Assert.Equal(broadcast, ReadDestination(alex.Take()!));
        Assert.Equal(broadcast, ReadDestination(sam.Take()!));
    }

    [Fact]
    public async Task MembersThatCannotReachEachOther_AreRelayedThroughAThird()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        sam.BlockDirect(kim);

        NetworkId net = alex.Node.CreateNetwork("Relay test");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);

        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, kim) && kim.IsConnectedTo(net, sam), "Sam and Kim connected", 15_000);
        Assert.Equal(PeerStatus.Relayed, sam.Member(net, kim)!.Status);
        Assert.Contains("Alex", sam.Member(net, kim)!.PathDescription);

        uint samIp = sam.MyIp(net);
        uint kimIp = kim.MyIp(net);
        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(samIp, kimIp, 7777, "through alex"u8));
        Assert.Equal("through alex"u8.ToArray(), kim.Take()![28..]);
        kim.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(kimIp, samIp, 7777, "back"u8));
        Assert.Equal("back"u8.ToArray(), sam.Take()![28..]);
        Assert.True(alex.Node.GetSnapshot().RelayedBytes > 0);
    }

    [Fact]
    public async Task SpoofedSourceAddresses_AreDropped()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("Spoof");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, alex), "connected");

        uint alexIp = alex.MyIp(net);
        uint fake = (alexIp & 0xFFFF0000) | 0x0102;
        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(fake, alexIp, 1, "spoof"u8));
        Assert.Null(alex.Take(500));
    }

    [Fact]
    public async Task Restart_ReconnectsWithoutANewInvite()
    {
        var alexStore = new MemoryConfigStore(new AppConfig { DisplayName = "Alex" });
        using var sam = new TestNode("Sam");
        NetworkId net;
        uint alexIp;
        using (var alex = new TestNode("Alex", alexStore))
        {
            net = alex.Node.CreateNetwork("Persistent");
            await TestMesh.InviteAsync(alex, net, sam);
            await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam), "connected before restart");
            alexIp = alex.MyIp(net);
        }

        // Same identity and saved network, new process (and new port: Sam learns it from Alex's handshake).
        using var alexAgain = new TestNode("Alex", alexStore);
        Assert.Equal(alexIp, alexAgain.MyIp(net));
        await TestMesh.WaitUntil(() => alexAgain.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alexAgain), "reconnected after restart", 15_000);
    }

    [Fact]
    public async Task Leaving_RemovesTheMemberEverywhere()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("Leave");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => kim.IsConnectedTo(net, sam), "everyone connected");

        sam.Node.LeaveNetwork(net);
        Assert.DoesNotContain(sam.Node.GetSnapshot().Networks, n => n.Id == net);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is null && kim.Member(net, sam) is null, "Sam removed from Alex and Kim");
    }

    [Fact]
    public async Task ForgedOrUnsignedMemberRecord_IsRejectedByGossip()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("SignedGossip");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && alex.IsConnectedTo(net, kim), "connected");

        // Sam tries to forge a Left tombstone for Kim with a bad signature (zeros or Sam's signature).
        MemberRecord kimOriginal;
        MeshContext alexCtx = alex.Node.Context;
        Peer samPeerOnAlex;
        lock (alexCtx.Sync)
        {
            MeshNetwork network = alexCtx.Networks[net];
            kimOriginal = network.Peers[kim.Node.Id].Record;
            samPeerOnAlex = network.Peers[sam.Node.Id];
        }

        byte[] badSig = new byte[MemberRecord.SignatureSize];
        RandomNumberGenerator.Fill(badSig);
        var forgedLeft = kimOriginal with
        {
            Version = kimOriginal.Version + 10_000,
            Flags = MemberFlags.Left,
            Signature = badSig,
        };

        byte[] rosterBuf = new byte[WireFormat.MaxControlMessage];
        int next = 0;
        int len = ControlMessages.WriteRoster(rosterBuf, [forgedLeft], ref next);

        lock (alexCtx.Sync)
        {
            alexCtx.Gossip.OnRoster(samPeerOnAlex, rosterBuf.AsSpan(1, len - 1));
            MeshNetwork network = alexCtx.Networks[net];
            Assert.True(network.Peers.ContainsKey(kim.Node.Id));
            Assert.False(network.Tombstones.ContainsKey(kim.Node.Id));
        }
    }

    [Fact]
    public async Task InviteForAlreadyJoinedNetwork_IsRejectedWithoutInjectingPeer()
    {
        using var alex = new TestNode("Alex");
        using var attacker = new TestNode("Attacker");
        NetworkId net = alex.Node.CreateNetwork("PrivateNet");

        // Attacker crafts an invite claiming Alex's existing NetworkId without knowing Alex's PSK.
        byte[] attackerSecret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize);
        string maliciousInvite = new InviteCode
        {
            NetworkId = net,
            NetworkName = "PrivateNet",
            InviteId = 0x123456789ABCDEF1,
            Secret = attackerSecret,
            InviterStaticKey = attacker.Node.Context.Identity.PublicKey,
            InviterName = "Attacker",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
            Candidates = [new IPv4Endpoint(0x7F000001, attacker.Port)],
        }.Encode();

        await Assert.ThrowsAsync<InvalidOperationException>(() => alex.Node.BeginJoinAsync(maliciousInvite, TestContext.Current.CancellationToken));
        Assert.Null(alex.Member(net, attacker));
    }

    [Fact]
    public async Task CrossNetworkAndOutOfSubnetVirtualIp_IsBlocked()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId netA = alex.Node.CreateNetwork("NetA");
        NetworkId netB = alex.Node.CreateNetwork("NetB");
        await TestMesh.InviteAsync(alex, netB, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(netB, sam), "connected on NetB");

        uint netAHostIp = (alex.MyIp(netA) & 0xFFFF0000) | 0x0203;
        MeshContext alexCtx = alex.Node.Context;
        MeshContext samCtx = sam.Node.Context;

        // Sam signs a record for NetB claiming an IP inside NetA's subnet (and also 127.0.0.1).
        MemberRecord badCrossSubnet;
        MemberRecord badLoopback;
        ulong samBaseVer;
        lock (samCtx.Sync)
        {
            samBaseVer = samCtx.Networks[netB].Self.Version;
            badCrossSubnet = (samCtx.Networks[netB].Self with { VirtualIp = netAHostIp, Version = samBaseVer + 10 })
                .Sign(samCtx.Identity, netB);
            badLoopback = (samCtx.Networks[netB].Self with { VirtualIp = 0x7F000001, Version = samBaseVer + 20 })
                .Sign(samCtx.Identity, netB);
        }

        byte[] rosterBuf = new byte[WireFormat.MaxControlMessage];
        int next = 0;
        int len = ControlMessages.WriteRoster(rosterBuf, [badCrossSubnet, badLoopback], ref next);

        uint samOriginalIp;
        lock (alexCtx.Sync)
        {
            Peer samPeer = alexCtx.Networks[netB].Peers[sam.Node.Id];
            samOriginalIp = samPeer.Record.VirtualIp;
            alexCtx.Gossip.OnRoster(samPeer, rosterBuf.AsSpan(1, len - 1));
            Assert.Equal(samOriginalIp, samPeer.Record.VirtualIp);
        }

        // Direct inbound delivery with spoofed out-of-subnet source must also be dropped.
        lock (alexCtx.Sync)
        {
            Peer samPeer = alexCtx.Networks[netB].Peers[sam.Node.Id];
            alex.Node.DataPlane.DeliverInbound(samPeer, TestMesh.UdpPacket(netAHostIp, alex.MyIp(netB), 1234, "spoof"u8));
            alex.Node.DataPlane.DeliverInbound(samPeer, TestMesh.UdpPacket(0x7F000001, alex.MyIp(netB), 1234, "loop"u8));
        }

        Assert.Null(alex.Take(200));
    }

    [Theory]
    [InlineData(0x7F000000u, 0x7F000001u)] // 127.0.0.0/16 loopback
    [InlineData(0x00000000u, 0x00000001u)] // 0.0.0.0/16 unspecified
    [InlineData(0x08080000u, 0x08080001u)] // 8.8.0.0/16 public
    [InlineData(0x0A400000u, 0x00000000u)] // AssignedIp == 0 (B2 fallthrough regression)
    [InlineData(0x0A400000u, 0x0A40FFFFu)] // Broadcast host address
    public async Task InvalidWelcomeSubnetOrIp_FailsJoinCleanly(uint badSubnet, uint badIp)
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("ValidNet");

        // Craft an invite whose inviter won't auto-send Welcome so we can inject a malicious Welcome directly.
        byte[] secret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize);
        string invite = new InviteCode
        {
            NetworkId = net,
            NetworkName = "ValidNet",
            InviteId = 0x0102030405060709,
            Secret = secret,
            InviterStaticKey = alex.Node.Context.Identity.PublicKey,
            InviterName = "Alex",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
            Candidates = [new IPv4Endpoint(0x7F000001, alex.Port)],
        }.Encode();

        JoinHandle join = await sam.Node.BeginJoinAsync(invite, TestContext.Current.CancellationToken);

        byte[] psk = RandomNumberGenerator.GetBytes(ControlMessages.PskSize);
        var badWelcome = new WelcomeMessage(net, "ValidNet", psk, badSubnet, badIp);
        byte[] buf = new byte[256];
        int len = ControlMessages.WriteWelcome(buf, badWelcome);

        MeshContext samCtx = sam.Node.Context;
        lock (samCtx.Sync)
        {
            Peer inviterPeer = samCtx.Networks[net].Peers[alex.Node.Id];
            samCtx.Joins.OnWelcome(inviterPeer, buf.AsSpan(1, len - 1));
        }

        await Assert.ThrowsAsync<InvalidOperationException>(() => join.Completion.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        Assert.DoesNotContain(sam.Node.GetSnapshot().Networks, n => n.Id == net);
    }

    [Fact]
    public async Task GossipEcho_DoesNotInflateSelfVersion()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("NoEchoLoop");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex), "connected");
        await TestMesh.WaitUntil(() => alex.Member(net, sam)?.Name == "Sam" && sam.Member(net, alex)?.Name == "Alex", "synced");

        ulong alexVerBefore;
        ulong samVerBefore;
        lock (alex.Node.Context.Sync)
        {
            alexVerBefore = alex.Node.Context.Networks[net].Self.Version;
        }

        lock (sam.Node.Context.Sync)
        {
            samVerBefore = sam.Node.Context.Networks[net].Self.Version;
        }

        // Wait through >2 gossip intervals (FastTimings.GossipIntervalMs == 1000ms).
        await Task.Delay(2500, TestContext.Current.CancellationToken);

        ulong alexVerAfter;
        ulong samVerAfter;
        lock (alex.Node.Context.Sync)
        {
            alexVerAfter = alex.Node.Context.Networks[net].Self.Version;
        }

        lock (sam.Node.Context.Sync)
        {
            samVerAfter = sam.Node.Context.Networks[net].Self.Version;
        }

        Assert.Equal(alexVerBefore, alexVerAfter);
        Assert.Equal(samVerBefore, samVerAfter);
    }

    [Fact]
    public async Task ReinvitingPreviouslyDepartedMember_SucceedsAcrossMesh()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("Reinvite");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, kim) && kim.IsConnectedTo(net, sam), "initial mesh");

        sam.Node.LeaveNetwork(net);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is null && kim.Member(net, sam) is null, "Sam tombstoned");

        // Re-invite Sam; neither Alex nor Kim's stale tombstone should re-kick Sam.
        Assert.Equal(net, await TestMesh.InviteAsync(alex, net, sam));
        await TestMesh.WaitUntil(() =>
            alex.IsConnectedTo(net, sam) &&
            sam.IsConnectedTo(net, alex) &&
            kim.IsConnectedTo(net, sam) &&
            sam.IsConnectedTo(net, kim),
            "Sam rejoined and connected to both Alex and Kim",
            15_000);

        // Stay connected past multiple gossip rounds so stale tombstones would have circulated.
        await Task.Delay(1500, TestContext.Current.CancellationToken);
        Assert.True(alex.IsConnectedTo(net, sam));
        Assert.True(kim.IsConnectedTo(net, sam));

        sam.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(sam.MyIp(net), kim.MyIp(net), 5555, "back again"u8));
        Assert.Equal("back again"u8.ToArray(), kim.Take()![28..]);
    }

    [Fact]
    public async Task ResponderHoldsSessionPendingUntilKeyConfirmation_AndRejectsStaleTimestamp()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("KeyConfirm");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex), "connected");

        MeshContext alexCtx = alex.Node.Context;
        byte[] psk;
        ulong pskTag;
        Session oldSession;
        IPv4Endpoint oldDirect;
        lock (alexCtx.Sync)
        {
            MeshNetwork network = alexCtx.Networks[net];
            psk = network.Psk.ToArray();
            pskTag = network.PskTag;
            Peer samPeer = network.Peers[sam.Node.Id];
            oldSession = samPeer.Current!;
            oldDirect = samPeer.Paths.Direct;
        }

        // 1. Stale timestamp (>5 min old) is rejected by responder.
        using (var staleInit = new HandshakeInitiator(sam.Node.Context.Identity, alexCtx.Identity.PublicKey, psk))
        {
            byte[] initBuf = new byte[WireFormat.InitSize];
            ulong staleTs = (ulong)DateTimeOffset.UtcNow.AddMinutes(-10).ToUnixTimeMilliseconds();
            staleInit.WriteInit(initBuf, 0x11111111, pskTag, staleTs);
            Assert.False(HandshakeResponder.TryReadInit(alexCtx.Identity, initBuf, psk, out _));
        }

        // 2. Valid Init from a new endpoint puts responder session in Pending without replacing Current or Direct.
        await Task.Delay(250, TestContext.Current.CancellationToken); // clear per-peer Init accept cooldown after initial join handshake
        IPv4Endpoint spoofedEp = new(0x7F000001, 59999);
        using (var freshInit = new HandshakeInitiator(sam.Node.Context.Identity, alexCtx.Identity.PublicKey, psk))
        {
            byte[] initBuf = new byte[WireFormat.InitSize];
            ulong freshTs = (ulong)DateTimeOffset.UtcNow.AddSeconds(1).ToUnixTimeMilliseconds();
            freshInit.WriteInit(initBuf, 0x22222222, pskTag, freshTs);
            alexCtx.Handshakes.OnInit(initBuf, PacketOrigin.Direct(spoofedEp));
        }

        lock (alexCtx.Sync)
        {
            Peer samPeer = alexCtx.Networks[net].Peers[sam.Node.Id];
            Assert.Same(oldSession, samPeer.Current);
            Assert.NotNull(samPeer.Pending);
            Assert.True(samPeer.Pending!.IsPendingConfirmation);
            Assert.Equal(oldDirect, samPeer.Paths.Direct);
        }
    }

    [Fact]
    public async Task UnauthenticatedPunch_IsDroppedWithoutAddingHintOrResettingHandshake()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("PunchAuth");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam), "connected");

        MeshContext alexCtx = alex.Node.Context;
        ulong pskTag;
        byte[] psk;
        long futureHandshakeAt = MeshContext.Now + 60_000;
        lock (alexCtx.Sync)
        {
            MeshNetwork network = alexCtx.Networks[net];
            pskTag = network.PskTag;
            psk = network.Psk.ToArray();
            Peer samPeer = network.Peers[sam.Node.Id];
            samPeer.DropSessions(alexCtx.Sessions, MeshContext.Now);
            samPeer.NextHandshakeAt = futureHandshakeAt;
        }

        // Build a valid punch then corrupt its MAC.
        byte[] forgedPunch = new byte[PunchPacket.Size];
        PunchPacket.Write(forgedPunch, pskTag, sam.Node.Id, psk);
        forgedPunch[^1] ^= 0xFF;

        IPv4Endpoint attackerEp = new(0x7F000001, 54321);
        alexCtx.Connections.OnPunch(forgedPunch, attackerEp);

        lock (alexCtx.Sync)
        {
            Peer samPeer = alexCtx.Networks[net].Peers[sam.Node.Id];
            Assert.DoesNotContain(attackerEp, samPeer.Paths.GetCandidates());
            Assert.Equal(futureHandshakeAt, samPeer.NextHandshakeAt);
        }

        // Now send a validly authenticated punch: hint is accepted.
        byte[] validPunch = new byte[PunchPacket.Size];
        PunchPacket.Write(validPunch, pskTag, sam.Node.Id, psk);
        IPv4Endpoint realNewEp = new(0x7F000001, 54322);
        alexCtx.Connections.OnPunch(validPunch, realNewEp);

        lock (alexCtx.Sync)
        {
            Peer samPeer = alexCtx.Networks[net].Peers[sam.Node.Id];
            Assert.Contains(realNewEp, samPeer.Paths.GetCandidates());
        }
    }

    [Fact]
    public async Task PinnedReplyCode_RejectsDifferentJoinerIdentity()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var eve = new TestNode("Eve");
        NetworkId net = alex.Node.CreateNetwork("PinnedInvite");

        string inviteCode = await alex.Node.CreateInviteAsync(net, TestContext.Current.CancellationToken);
        JoinHandle samJoin = await sam.Node.BeginJoinAsync(inviteCode, TestContext.Current.CancellationToken);
        alex.Node.AcceptReplyCode(samJoin.ReplyCode, out NodeId pinnedId);
        Assert.Equal(sam.Node.Id, pinnedId);

        // Eve intercepts the same invite code and tries to redeem it directly via handshake.
        InviteCode decoded = InviteCode.Decode(inviteCode);
        using (var eveInit = new HandshakeInitiator(eve.Node.Context.Identity, alex.Node.Context.Identity.PublicKey, decoded.Secret))
        {
            byte[] initBuf = new byte[WireFormat.InitSize];
            ulong ts = (ulong)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            eveInit.WriteInit(initBuf, 0x33333333, decoded.InviteId, ts);
            alex.Node.Context.Handshakes.OnInit(initBuf, PacketOrigin.Direct(new IPv4Endpoint(0x7F000001, eve.Port)));
        }

        Assert.Null(alex.Member(net, eve));
        // Intended joiner Sam still succeeds cleanly.
        Assert.Equal(net, await samJoin.Completion.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }

    private static uint ReadDestination(byte[] packet) => System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(16));
}
