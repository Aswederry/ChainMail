using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using ChainMail.Core.Config;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Tests;

/// <summary>A node on 127.0.0.1 with no virtual adapter, fast timers, and a queue of packets delivered to it.</summary>
internal sealed class TestNode : IDisposable
{
    public static readonly MeshTimings FastTimings = new()
    {
        TickMs = 50,
        PingIntervalMs = 1000,
        SessionTimeoutMs = 5000,
        DirectPathTimeoutMs = 4000,
        ActiveDirectTimeoutMs = 1500,
        ActiveSilenceMs = 400,
        ActivePingIntervalMs = 300,
        ActiveSendWindowMs = 1000,
        HandshakeRetryFastMs = 300,
        HandshakeRetrySlowMs = 1000,
        PendingHandshakeLifetimeMs = 3000,
        InitiateGraceMs = 1500,
        GossipIntervalMs = 1000,
        NeighborsIntervalMs = 500,
        ProbeFastIntervalMs = 500,
        InvitePunchIntervalMs = 200,
        WelcomeRetryMs = 300,
        SaveDebounceMs = 100,
        JoinRetryMs = 300,
        HelloTimeoutMs = 2500,
    };

    public TestNode(string name, IConfigStore? store = null, IPEndPoint? nameServer = null, IPAddress? shareListen = null)
    {
        Name = name;
        Store = store ?? new MemoryConfigStore(new AppConfig { DisplayName = name });
        Node = MeshNode.Create(new MeshNodeOptions
        {
            Store = Store,
            BindAddress = IPAddress.Loopback,
            UdpPortOverride = 0,
            CandidateOverride = local => [new IPv4Endpoint(0x7F000001, local.Port)],
            Timings = FastTimings,
            Log = new NodeLog($"[{name}] "),
            NameServerEndpoint = nameServer,
            ShareListenAddressForTests = shareListen,
        });
        Node.DataPlane.InboundObserver = packet => Received.Add(packet.ToArray());
        Node.Start();
    }

    public string Name { get; }
    public IConfigStore Store { get; }
    public MeshNode Node { get; }
    public BlockingCollection<byte[]> Received { get; } = new();
    public ushort Port => Node.LocalEndpoint.Port;

    public NetworkSnapshot Network(NetworkId id) => Node.GetSnapshot().Networks.Single(n => n.Id == id);

    public uint MyIp(NetworkId id) => IPv4.TryParse(Network(id).MyIp, out uint ip) ? ip : 0;

    public MemberSnapshot? Member(NetworkId id, TestNode other) =>
        Network(id).Members.SingleOrDefault(m => m.Id == other.Node.Id);

    public bool IsConnectedTo(NetworkId id, TestNode other) =>
        Member(id, other) is { Status: PeerStatus.Direct or PeerStatus.Relayed };

    /// <summary>Makes both nodes drop everything they'd send to each other (simulates routers that can't be punched).</summary>
    public void BlockDirect(TestNode other)
    {
        ushort theirPort = other.Port;
        ushort myPort = Port;
        Node.Transport.DropOutgoing = ep => ep.Port == theirPort;
        other.Node.Transport.DropOutgoing = ep => ep.Port == myPort;
    }

    public void Dispose() => Node.Dispose();
}

internal static class TestMesh
{
    public static async Task<NetworkId> InviteAsync(TestNode inviter, NetworkId network, TestNode joiner)
    {
        string invite = await inviter.Node.CreateInviteAsync(network);
        JoinHandle join = await joiner.Node.BeginJoinAsync(invite);
        Assert.Equal(inviter.Name, join.InviterName);
        Assert.Equal(joiner.Name, inviter.Node.AcceptReplyCode(join.ReplyCode, out NodeId joinerId));
        Assert.Equal(joiner.Node.Id, joinerId);
        return await join.Completion.WaitAsync(TimeSpan.FromSeconds(10));
    }

    public static async Task WaitUntil(Func<bool> condition, string what, int timeoutMs = 10_000)
    {
        long deadline = Environment.TickCount64 + timeoutMs;
        while (!condition())
        {
            if (Environment.TickCount64 > deadline)
            {
                string log = string.Join(Environment.NewLine, Log.GetRecent().TakeLast(60));
                Assert.Fail($"Timed out waiting for: {what}{Environment.NewLine}{log}");
            }

            await Task.Delay(50);
        }
    }

    /// <summary>A minimal IPv4/UDP packet.</summary>
    public static byte[] UdpPacket(uint source, uint destination, ushort port, ReadOnlySpan<byte> payload)
    {
        var packet = new byte[28 + payload.Length];
        packet[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(2), (ushort)packet.Length);
        packet[8] = 64;
        packet[9] = 17;
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(12), source);
        BinaryPrimitives.WriteUInt32BigEndian(packet.AsSpan(16), destination);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(20), port);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(22), port);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(24), (ushort)(8 + payload.Length));
        payload.CopyTo(packet.AsSpan(28));
        return packet;
    }

    public static byte[]? Take(this TestNode node, int timeoutMs = 5000) =>
        node.Received.TryTake(out byte[]? packet, timeoutMs) ? packet : null;
}
