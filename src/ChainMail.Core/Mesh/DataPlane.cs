using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Numerics;
using System.Runtime.CompilerServices;
using ChainMail.Core.Buffers;
using ChainMail.Core.Net;
using ChainMail.Core.Tunnel;

namespace ChainMail.Core.Mesh;

/// <summary>Sees a delivered packet (test hook). The span is only valid during the call.</summary>
internal delegate void InboundPacketObserver(ReadOnlySpan<byte> packet);

/// <summary>
/// Moves IP packets between the virtual adapter and peers. Runs on the adapter's read thread and the
/// UDP receive thread without taking the node lock: it reads route snapshots rebuilt by <see cref="Rebuild"/>.
/// </summary>
internal sealed class DataPlane(MeshContext ctx) : ITunnelPacketHandler
{
    private const byte ProtocolUdp = 17;

    private static readonly Comparison<Peer> ComparePeerById = static (a, b) => a.Id.CompareTo(b.Id);

    private readonly struct RouteSlot(uint ip, Peer peer)
    {
        public readonly uint Ip = ip;
        public readonly Peer Peer = peer;
    }

    private readonly List<Peer> _sortScratch = new();
    private volatile RouteSlot[] _routeTable = new RouteSlot[16];
    private volatile MeshNetwork[] _networks = [];

    /// <summary>Test hook: receives packets delivered to this node when there's no tunnel.</summary>
    internal InboundPacketObserver? InboundObserver { get; set; }

    /// <summary>Rebuilds the routing snapshots. Call under the node lock.</summary>
    public void Rebuild(IEnumerable<MeshNetwork> networks)
    {
        var routes = new Dictionary<uint, Peer>();
        var active = new List<MeshNetwork>();
        foreach (MeshNetwork network in networks)
        {
            if (network.IsJoining ||
                !IPv4.IsValidChainMailSubnet(network.SubnetBase) ||
                !IPv4.IsValidHostInSubnet(network.MyIp, network.SubnetBase))
            {
                continue;
            }

            active.Add(network);

            // On an address clash the lower id wins, matching how the clash gets resolved.
            // Every peer IP must belong to its own network's /16 so one network can never hijack another's routes.
            int peerCount = network.Peers.Count;
            if (peerCount == 0)
            {
                continue;
            }

            if (peerCount == 1)
            {
                foreach (Peer peer in network.Peers.Values)
                {
                    uint ip = peer.Record.VirtualIp;
                    if (IPv4.IsValidHostInSubnet(ip, network.SubnetBase) && ip != network.MyIp && !peer.Record.HasLeft)
                    {
                        routes.TryAdd(ip, peer);
                    }
                }

                continue;
            }

            _sortScratch.Clear();
            foreach (Peer peer in network.Peers.Values)
            {
                _sortScratch.Add(peer);
            }

            _sortScratch.Sort(ComparePeerById);
            for (int i = 0; i < _sortScratch.Count; i++)
            {
                Peer peer = _sortScratch[i];
                uint ip = peer.Record.VirtualIp;
                if (IPv4.IsValidHostInSubnet(ip, network.SubnetBase) && ip != network.MyIp && !peer.Record.HasLeft)
                {
                    routes.TryAdd(ip, peer);
                }
            }

            _sortScratch.Clear();
        }

        int capacity = Math.Max(16, (int)BitOperations.RoundUpToPowerOf2((uint)(routes.Count * 2 + 1)));
        var table = new RouteSlot[capacity];
        int mask = capacity - 1;
        foreach (KeyValuePair<uint, Peer> kv in routes)
        {
            int slot = (int)((kv.Key * 2654435761u) & (uint)mask);
            while (table[slot].Ip != 0)
            {
                slot = (slot + 1) & mask;
            }

            table[slot] = new RouteSlot(kv.Key, kv.Value);
        }

        _routeTable = table;
        _networks = active.ToArray();
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryLookupRoute(uint ip, [MaybeNullWhen(false)] out Peer peer)
    {
        if (ip == 0)
        {
            peer = null;
            return false;
        }

        RouteSlot[] table = _routeTable;
        int mask = table.Length - 1;
        int slot = (int)((ip * 2654435761u) & (uint)mask);
        while (true)
        {
            ref readonly RouteSlot entry = ref table[slot];
            if (entry.Ip == ip)
            {
                peer = entry.Peer;
                return peer is not null;
            }

            if (entry.Ip == 0)
            {
                peer = null;
                return false;
            }

            slot = (slot + 1) & mask;
        }
    }

    /// <summary>A packet the OS sent into the adapter.</summary>
    public void OnOutboundPacket(ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20 || (packet[0] >> 4) != 4)
        {
            return;
        }

        uint destination = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
        if (TryLookupRoute(destination, out Peer? peer))
        {
            if (ctx.Sender.Send(peer, packet))
            {
                peer.AddBytesOut(packet.Length);
            }

            return;
        }

        bool isMulticast = IPv4.IsMulticast(destination);
        bool maybeBroadcast = destination == IPv4.LimitedBroadcast || (destination & 0xFFFF) == 0xFFFF;
        if ((!isMulticast && !maybeBroadcast) || packet[9] != ProtocolUdp)
        {
            return;
        }

        int headerLength = (packet[0] & 0x0F) * 4;
        if (headerLength < 20 || packet.Length < headerLength || Discovery.IsSystemChatter(packet, headerLength))
        {
            return;
        }

        // LAN discovery traffic (broadcast / multicast) goes to every member. Windows sends it through the
        // adapter once, from one of its addresses, so for "everyone" (255.255.255.255 and multicast) each other
        // network gets a copy from our address in that network, which is where its members' replies come to.
        // A broadcast to one network's own range stays in that network.
        uint source = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        MeshNetwork[] networks = _networks;
        bool fromUs = false;
        foreach (MeshNetwork network in networks)
        {
            fromUs |= network.MyIp == source;
        }

        if (!fromUs)
        {
            return;
        }

        bool toEveryone = isMulticast || destination == IPv4.LimitedBroadcast;
        if (toEveryone)
        {
            // Windows sent it here instead of to the home network; home computers get a copy too.
            ctx.LanMirror?.Send(packet, headerLength, destination, ctx.Candidates.HomeNetworks);
        }

        foreach (MeshNetwork network in networks)
        {
            ReadOnlySpan<byte> copy;
            if (network.MyIp == source)
            {
                if (!toEveryone && destination != network.BroadcastAddress)
                {
                    continue;
                }

                copy = packet;
            }
            else if (toEveryone && network.CanDeliverData)
            {
                Span<byte> buffer = Scratch.Build;
                int length = Discovery.CopyWithSource(packet, headerLength, network.MyIp, buffer);
                if (length == 0)
                {
                    continue;
                }

                copy = buffer[..length];
            }
            else
            {
                continue;
            }

            foreach (Peer member in network.PeerArray)
            {
                if (member.Current is not null && member.Record.VirtualIp != 0 && ctx.Sender.Send(member, copy))
                {
                    member.AddBytesOut(copy.Length);
                }
            }
        }
    }

    /// <summary>An IP packet received from <paramref name="peer"/>. Checked against the peer's address before it reaches the OS.</summary>
    public void DeliverInbound(Peer peer, ReadOnlySpan<byte> packet)
    {
        if (packet.Length < 20)
        {
            return;
        }

        int headerLength = (packet[0] & 0x0F) * 4;
        int totalLength = BinaryPrimitives.ReadUInt16BigEndian(packet[2..]);
        if (headerLength < 20 || totalLength < headerLength || totalLength > packet.Length)
        {
            return;
        }

        packet = packet[..totalLength];
        uint source = BinaryPrimitives.ReadUInt32BigEndian(packet[12..]);
        uint destination = BinaryPrimitives.ReadUInt32BigEndian(packet[16..]);
        MeshNetwork network = peer.Network;

        if (!network.CanDeliverData)
        {
            return;
        }

        // A member can only send as itself (and within this network's /16), and only to us or broadcast/multicast.
        if (source == 0 || source != peer.Record.VirtualIp || !IPv4.IsValidHostInSubnet(source, network.SubnetBase))
        {
            return;
        }

        bool toUs = destination == network.MyIp && destination != 0;
        bool toAll = destination == IPv4.LimitedBroadcast || destination == network.BroadcastAddress || IPv4.IsMulticast(destination);
        if (!toUs && !(toAll && packet[9] == ProtocolUdp))
        {
            return;
        }

        if (!toUs && Discovery.IsSystemChatter(packet, headerLength))
        {
            return; // older members still send it
        }

        if (ctx.Tunnel is { } tunnel)
        {
            tunnel.TryInject(packet);
        }
        else
        {
            InboundObserver?.Invoke(packet);
        }
    }
}
