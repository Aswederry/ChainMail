using ChainMail.Core.Crypto;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Transport;
using ChainMail.Core.Tunnel;

namespace ChainMail.Core.Mesh;

internal enum TagKeyKind
{
    Network,
    OutgoingInvite,
    IncomingJoin,

    /// <summary>An earlier network key, accepted only from members who may still use it.</summary>
    OldNetworkKey,
}

internal readonly record struct TagKeyEntry(ulong Tag, byte[] Psk, NetworkId NetworkId, TagKeyKind Kind);

/// <summary>
/// State and services shared by the parts of a node. Control-plane state (networks, members,
/// pending handshakes, invites) is only touched while holding <see cref="Sync"/>; the data plane
/// reads lock-free snapshots instead.
/// </summary>
internal sealed class MeshContext
{
    private volatile uint[] _virtualSubnets = [];
    private volatile Dictionary<ulong, TagKeyEntry> _tagIndex = new();

    public MeshContext(
        StaticIdentity identity,
        MeshTimings timings,
        NodeLog log,
        UdpTransport transport,
        ITunnelDevice? tunnel,
        bool allowLoopbackCandidates = false)
    {
        Identity = identity;
        Timings = timings;
        Log = log;
        Transport = transport;
        Tunnel = tunnel;
        AllowLoopbackCandidates = allowLoopbackCandidates;
        Stun = new StunClient(transport);
        Sender = new PacketSender(transport, timings);
    }

    public Lock Sync { get; } = new();

    public StaticIdentity Identity { get; }
    public MeshTimings Timings { get; }
    public NodeLog Log { get; }
    public UdpTransport Transport { get; }
    public ITunnelDevice? Tunnel { get; }
    public bool AllowLoopbackCandidates { get; }
    public StunClient Stun { get; }
    public PacketSender Sender { get; }
    public SessionTable Sessions { get; } = new();
    public PublicAddressTracker PublicAddresses { get; } = new();
    public Dictionary<NetworkId, MeshNetwork> Networks { get; } = new();

    /// <summary>
    /// Networks switched off by the user. They're kept (key, members, address) but take no part in
    /// anything: they're absent from <see cref="Networks"/>, so their packets aren't recognized and
    /// nothing is sent to their members.
    /// </summary>
    public Dictionary<NetworkId, MeshNetwork> PausedNetworks { get; } = new();

    /// <summary>Address ranges of every network, switched off or not.</summary>
    public IEnumerable<uint> AllSubnets => Networks.Values.Concat(PausedNetworks.Values).Select(static n => n.SubnetBase);

    private string _displayName = "";

    public string DisplayName
    {
        get => _displayName;
        set
        {
            _displayName = value;
            Diagnostics.SeenNames.Add(value);
        }
    }
    public IReadOnlyList<string> StunServers { get; set; } = [];
    public bool ConfigDirty { get; private set; }

    public CandidateGatherer Candidates { get; set; } = null!;

    /// <summary>Copies games' discovery traffic onto the home network; null when ChainMail isn't preferred for it.</summary>
    public LanMirror? LanMirror { get; init; }
    public ReceiveDispatcher Dispatcher { get; set; } = null!;
    public ControlMessageHandler Control { get; set; } = null!;
    public HandshakeService Handshakes { get; set; } = null!;
    public ConnectionManager Connections { get; set; } = null!;
    public GossipService Gossip { get; set; } = null!;
    public PathService Paths { get; set; } = null!;
    public RelayService Relay { get; set; } = null!;
    public InviteService Invites { get; set; } = null!;
    public JoinService Joins { get; set; } = null!;
    public ReconnectService Reconnects { get; set; } = null!;
    public NatInfoService NatInfo { get; set; } = null!;
    public PolicyService Policies { get; set; } = null!;

    public ChatService Chat { get; set; } = null!;

    public Sharing.ShareService Shares { get; set; } = null!;
    public DataPlane DataPlane { get; set; } = null!;

    public NodeId Me => Identity.NodeId;

    public static long Now => Environment.TickCount64;

    public IEnumerable<MeshNetwork> ActiveNetworks => Networks.Values.Where(n => !n.IsJoining);

    public void MarkDirty() => ConfigDirty = true;

    /// <summary>Forgets a network here (after leaving it or being removed): disconnects, removes its address, wipes its key.</summary>
    public void DropNetwork(MeshNetwork network)
    {
        long now = Now;
        foreach (Peer peer in network.Peers.Values)
        {
            Handshakes.CancelFor(peer);
            peer.DropSessions(Sessions, now);
        }

        Joins.CancelFor(network);
        Invites.RemoveFor(network);
        RemoveAdapterAddress(network);
        network.ZeroPsk();
        Networks.Remove(network.Id);
        PausedNetworks.Remove(network.Id);
        TopologyChanged(tagKeysChanged: true);
        MarkDirty();
    }

    public void ClearDirty() => ConfigDirty = false;

    public MeshNetwork? FindNetworkByPskTag(ulong tag)
    {
        foreach (MeshNetwork network in Networks.Values)
        {
            if (!network.IsJoining && network.PskTag == tag)
            {
                return network;
            }
        }

        return null;
    }

    /// <summary>Lock-free lookup of network PSKs and active invite secrets by their wire tag.</summary>
    public bool TryGetTagKey(ulong tag, out TagKeyEntry entry) => _tagIndex.TryGetValue(tag, out entry);

    /// <summary>Rebuilds the lock-free tag->key table. Call under <see cref="Sync"/> whenever networks or invites change.</summary>
    public void RefreshTagIndex()
    {
        var index = new Dictionary<ulong, TagKeyEntry>();
        foreach (MeshNetwork network in Networks.Values)
        {
            if (!network.IsJoining && network.Psk.Length == ControlMessages.PskSize && network.PskTag != 0)
            {
                index[network.PskTag] = new TagKeyEntry(network.PskTag, (byte[])network.Psk.Clone(), network.Id, TagKeyKind.Network);
                foreach ((byte[] psk, ulong tag) in network.OldKeys)
                {
                    index.TryAdd(tag, new TagKeyEntry(tag, (byte[])psk.Clone(), network.Id, TagKeyKind.OldNetworkKey));
                }
            }
        }

        if (Invites is not null)
        {
            Invites.AppendTagKeys(index);
        }

        if (Joins is not null)
        {
            Joins.AppendTagKeys(index);
        }

        _tagIndex = index;
    }

    /// <summary>Zeroes key copies in the lock-free tag index during node shutdown (after receive thread has exited).</summary>
    public void ZeroTagIndex()
    {
        Dictionary<ulong, TagKeyEntry> current = _tagIndex;
        _tagIndex = new Dictionary<ulong, TagKeyEntry>();
        foreach (TagKeyEntry entry in current.Values)
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(entry.Psk);
        }
    }

    /// <summary>True if the address is inside one of our virtual subnets (safe to call from any thread).</summary>
    public bool IsVirtualAddress(uint address)
    {
        foreach (uint subnet in _virtualSubnets)
        {
            if ((address & 0xFFFF0000) == subnet)
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True if <paramref name="endpoint"/> is a safe UDP endpoint to store as a hint or probe:
    /// valid non-zero IP/port, not unspecified/multicast/reserved/link-local/virtual-subnet,
    /// and not loopback unless loopback mode is explicitly enabled for local testing.
    /// </summary>
    public bool IsValidCandidate(IPv4Endpoint endpoint)
    {
        if (!endpoint.IsValid)
        {
            return false;
        }

        uint address = endpoint.Address;
        if (IPv4.IsUnspecified(address) ||
            IPv4.IsMulticast(address) ||
            IPv4.IsReserved(address) ||
            IPv4.IsLinkLocal(address) ||
            IsVirtualAddress(address))
        {
            return false;
        }

        if (IPv4.IsLoopback(address))
        {
            return AllowLoopbackCandidates;
        }

        return true;
    }

    /// <summary>Filters candidates without LINQ/delegate allocations; returns input array directly if all are valid.</summary>
    public IPv4Endpoint[] FilterValidCandidates(IPv4Endpoint[] candidates)
    {
        if (candidates.Length == 0)
        {
            return [];
        }

        int validCount = 0;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (IsValidCandidate(candidates[i]))
            {
                validCount++;
            }
        }

        if (validCount == candidates.Length)
        {
            return candidates;
        }

        if (validCount == 0)
        {
            return [];
        }

        var filtered = new IPv4Endpoint[validCount];
        int dst = 0;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (IsValidCandidate(candidates[i]))
            {
                filtered[dst++] = candidates[i];
            }
        }

        return filtered;
    }

    /// <summary>Call (under the lock) whenever networks, members or addresses change.</summary>
    public void TopologyChanged(bool tagKeysChanged = false)
    {
        int subnetCount = 0;
        foreach (MeshNetwork network in Networks.Values)
        {
            network.RefreshIndexes();
            if (network.SubnetBase != 0)
            {
                subnetCount++;
            }
        }

        if (subnetCount == 0)
        {
            _virtualSubnets = [];
        }
        else
        {
            var subnets = new uint[subnetCount];
            int idx = 0;
            foreach (MeshNetwork network in Networks.Values)
            {
                if (network.SubnetBase != 0)
                {
                    subnets[idx++] = network.SubnetBase;
                }
            }

            _virtualSubnets = subnets;
        }

        DataPlane.Rebuild(Networks.Values);
        if (tagKeysChanged)
        {
            RefreshTagIndex();
        }

        MarkDirty();
    }

    public void ApplyAdapterAddress(MeshNetwork network)
    {
        if (Tunnel is null || network.MyIp == 0)
        {
            return;
        }

        try
        {
            Tunnel.AddAddress(network.MyIp, MeshNetwork.PrefixLength);
        }
        catch (TunnelException ex)
        {
            Log.Error(ex.Message);
        }
    }

    public void RemoveAdapterAddress(MeshNetwork network)
    {
        if (Tunnel is not null && network.MyIp != 0)
        {
            Tunnel.RemoveAddress(network.MyIp, MeshNetwork.PrefixLength);
        }
    }

    public string Describe(uint virtualIp) => virtualIp == 0 ? "?" : IPv4.Format(virtualIp);
}
