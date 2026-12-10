using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>One network this node belongs to (or is in the middle of joining).</summary>
internal sealed class MeshNetwork(NetworkId id, string name)
{
    /// <summary>Every network gets its own 10.x.0.0/16.</summary>
    public const byte PrefixLength = 16;

    /// <summary>Hard upper bounds to stop gossip floods from exhausting memory or disk.</summary>
    public const int MaxPeers = 256;
    public const int MaxTombstones = 512;

    private static readonly Comparison<Peer> ComparePeerForSnapshot = static (a, b) =>
    {
        int c = StringComparer.OrdinalIgnoreCase.Compare(a.DisplayName, b.DisplayName);
        return c != 0 ? c : a.Id.CompareTo(b.Id);
    };

    private volatile Peer[] _peerArray = [];
    private volatile Dictionary<NodeId, Peer> _peerIndex = new();
    private uint _subnetBase;
    private uint _myIp;
    private bool _isJoining;
    private volatile bool _canDeliverData;
    private uint _cachedSubnetBase;
    private string _cachedSubnetText = "";
    private uint _cachedMyIp;
    private string _cachedMyIpText = "";
    private Func<NodeId, MemberRecord?>? _knownRecordLookup;

    public NetworkId Id { get; } = id;
    private string _name = Remember(name);

    public string Name
    {
        get => _name;
        set => _name = Remember(value);
    }

    private static string Remember(string name)
    {
        Diagnostics.SeenNames.Add(name);
        return name;
    }

    /// <summary>The network key every member holds. Empty while joining.</summary>
    public byte[] Psk { get; private set; } = [];

    /// <summary>Public, non-secret tag derived from the key; tells a responder which key a handshake uses.</summary>
    public ulong PskTag { get; private set; }

    public uint SubnetBase
    {
        get => _subnetBase;
        set
        {
            _subnetBase = value;
            UpdateDeliverable();
        }
    }

    public uint MyIp
    {
        get => _myIp;
        set
        {
            _myIp = value;
            UpdateDeliverable();
        }
    }

    /// <summary>True between pasting an invite and receiving the inviter's welcome.</summary>
    public bool IsJoining
    {
        get => _isJoining;
        set
        {
            _isJoining = value;
            UpdateDeliverable();
        }
    }

    /// <summary>Cached lock-free check for the inbound data plane (non-joining, valid /16 subnet and host IP).</summary>
    public bool CanDeliverData => _canDeliverData;

    private void UpdateDeliverable() =>
        _canDeliverData = !_isJoining &&
                          IPv4.IsValidChainMailSubnet(_subnetBase) &&
                          IPv4.IsValidHostInSubnet(_myIp, _subnetBase);

    public MemberRecord Self { get; set; } = null!;

    /// <summary>Policies kept, oldest first; the last is current. Kept so members who missed changes can catch up.</summary>
    public const int MaxPolicyHistory = 16;

    private readonly List<NetworkPolicy> _policies = [];

    public IReadOnlyList<NetworkPolicy> PolicyHistory => _policies;

    /// <summary>The current policy, or null for a network from before ChainMail 0.4 that has none yet.</summary>
    public NetworkPolicy? Policy => _policies.Count == 0 ? null : _policies[^1];

    /// <summary>The member whose invite we used; its first policy is trusted as is.</summary>
    public NodeId JoinedVia { get; set; }

    /// <summary>Without a policy yet (a network from before 0.4), every member counts as an admin.</summary>
    public MemberRole RoleOf(NodeId id) => Policy is { } policy ? policy.RoleOf(id) : MemberRole.Admin;

    public bool IsAdmin(NodeId id) => RoleOf(id) != MemberRole.Member;

    public bool IsRemoved(NodeId id) => Policy?.IsRemoved(id) == true;

    public void AddPolicy(NetworkPolicy policy)
    {
        if (_policies.Count > 0 && _policies[^1].Version == policy.Version)
        {
            _policies[^1] = policy; // a competing change with the same number won
        }
        else
        {
            _policies.Add(policy);
        }

        if (_policies.Count > MaxPolicyHistory)
        {
            _policies.RemoveAt(0);
        }
    }

    /// <summary>Tests: makes the network look like one from before 0.4.</summary>
    /// <summary>Drops every policy, for one proving the owner to replace those without.</summary>
    internal void ForgetPolicies() => _policies.Clear();

    public NetworkPolicy? PolicyAt(ulong version)
    {
        foreach (NetworkPolicy policy in _policies)
        {
            if (policy.Version == version)
            {
                return policy;
            }
        }

        return null;
    }

    /// <summary>Other members, keyed by id. Only touch under the node lock.</summary>
    public Dictionary<NodeId, Peer> Peers { get; } = new();

    /// <summary>Records of members who left, so gossip can't bring them back.</summary>
    public Dictionary<NodeId, MemberRecord> Tombstones { get; } = new();

    /// <summary>Lock-free snapshot of <see cref="Peers"/> for the data plane.</summary>
    public Peer[] PeerArray => _peerArray;

    /// <summary>Devices this computer shares with the network.</summary>
    public List<Sharing.SharedDevice> Shares { get; } = [];

    public uint BroadcastAddress => SubnetBase | 0x0000FFFF;

    public string SubnetText
    {
        get
        {
            uint s = SubnetBase;
            if (s == 0)
            {
                return "";
            }

            if (s != _cachedSubnetBase || _cachedSubnetText.Length == 0)
            {
                _cachedSubnetBase = s;
                _cachedSubnetText = $"{IPv4.Format(s)}/{PrefixLength}";
            }

            return _cachedSubnetText;
        }
    }

    public string MyIpText
    {
        get
        {
            uint ip = MyIp;
            if (ip == 0)
            {
                return "";
            }

            if (ip != _cachedMyIp || _cachedMyIpText.Length == 0)
            {
                _cachedMyIp = ip;
                _cachedMyIpText = IPv4.Format(ip);
            }

            return _cachedMyIpText;
        }
    }

    public Func<NodeId, MemberRecord?> KnownRecordLookup => _knownRecordLookup ??= FindKnownRecord;

    public MemberRecord? FindKnownRecord(NodeId id)
    {
        if (Self is not null && Self.Id == id && Self.IsSigned)
        {
            return Self;
        }

        if (Peers.TryGetValue(id, out Peer? peer) && peer.Record.IsSigned)
        {
            return peer.Record;
        }

        if (Tombstones.TryGetValue(id, out MemberRecord? tombstone) && tombstone.IsSigned)
        {
            return tombstone;
        }

        return null;
    }

    public bool InSubnet(uint address) => SubnetBase != 0 && (address & 0xFFFF0000) == SubnetBase;

    public bool TryGetPeerLockFree(NodeId id, out Peer? peer) => _peerIndex.TryGetValue(id, out peer);

    public void SetPsk(byte[] psk)
    {
        if (psk.Length != ControlMessages.PskSize)
        {
            throw new ArgumentException($"Network PSK must be {ControlMessages.PskSize} bytes.", nameof(psk));
        }

        if (Psk.Length > 0)
        {
            CryptographicOperations.ZeroMemory(Psk);
        }

        Psk = psk.ToArray();
        PskTag = ComputeTag(Psk);
    }

    public void ZeroPsk()
    {
        if (Psk.Length > 0)
        {
            CryptographicOperations.ZeroMemory(Psk);
        }

        Psk = [];
        PskTag = 0;
        ForgetOldKeys();
    }

    /// <summary>Earlier network keys, newest first, so members who missed a key change can still reconnect.</summary>
    public const int MaxOldKeys = 4;

    private readonly List<(byte[] Psk, ulong Tag)> _oldKeys = [];

    public IReadOnlyList<(byte[] Psk, ulong Tag)> OldKeys => _oldKeys;

    /// <summary>
    /// Members allowed to connect with an earlier key: those known when the key changed that haven't
    /// connected with the new one since. Anyone else (a removed member under a new identity, say) is refused.
    /// </summary>
    public HashSet<NodeId> OldKeyMembers { get; } = new();

    /// <summary>Switches to a new key, keeping the current one for <paramref name="members"/> until they have the new one.</summary>
    public void ChangeKey(ReadOnlySpan<byte> psk, IEnumerable<NodeId> members)
    {
        byte[] fresh = psk.ToArray(); // first: psk may be one of the old keys wiped below
        ulong tag = ComputeTag(fresh);
        if (tag == PskTag)
        {
            CryptographicOperations.ZeroMemory(fresh);
            return;
        }

        int earlier = _oldKeys.FindIndex(k => k.Tag == tag);
        if (earlier >= 0)
        {
            // Back to an earlier key: a competing change without a new key won.
            CryptographicOperations.ZeroMemory(_oldKeys[earlier].Psk);
            _oldKeys.RemoveAt(earlier);
        }

        if (Psk.Length == ControlMessages.PskSize)
        {
            _oldKeys.Insert(0, (Psk, PskTag));
        }

        while (_oldKeys.Count > MaxOldKeys)
        {
            CryptographicOperations.ZeroMemory(_oldKeys[^1].Psk);
            _oldKeys.RemoveAt(_oldKeys.Count - 1);
        }

        Psk = fresh;
        PskTag = tag;
        OldKeyMembers.UnionWith(members);
    }

    /// <summary>Restores a saved earlier key (oldest last).</summary>
    public void AddOldKey(byte[] psk)
    {
        if (psk.Length == ControlMessages.PskSize && _oldKeys.Count < MaxOldKeys)
        {
            _oldKeys.Add((psk.ToArray(), ComputeTag(psk)));
        }
    }

    public byte[]? OldKeyByTag(ulong tag)
    {
        foreach ((byte[] psk, ulong oldTag) in _oldKeys)
        {
            if (oldTag == tag)
            {
                return psk;
            }
        }

        return null;
    }

    /// <summary>Wipes earlier keys once every member has the current one. Returns whether any were wiped.</summary>
    public bool ForgetOldKeysIfDone()
    {
        if (_oldKeys.Count == 0 || OldKeyMembers.Count > 0)
        {
            return false;
        }

        ForgetOldKeys();
        return true;
    }

    private void ForgetOldKeys()
    {
        foreach ((byte[] psk, _) in _oldKeys)
        {
            CryptographicOperations.ZeroMemory(psk);
        }

        _oldKeys.Clear();
        OldKeyMembers.Clear();
    }

    /// <summary>
    /// The key for the next handshake with <paramref name="peer"/>: the current one, alternating with the
    /// earlier ones while the peer may not have it yet.
    /// </summary>
    public (byte[] Psk, ulong Tag) HandshakeKeyFor(Peer peer, long now)
    {
        if (_oldKeys.Count == 0 || !OldKeyMembers.Contains(peer.Id) || peer.HandshakeAttempts % 2 == 0 || peer.OldKeyRefusedUntil > now)
        {
            return (Psk, PskTag);
        }

        return _oldKeys[(peer.HandshakeAttempts / 2) % _oldKeys.Count];
    }

    public void RefreshIndexes()
    {
        int count = Peers.Count;
        if (count == 0)
        {
            _peerArray = [];
            _peerIndex = new Dictionary<NodeId, Peer>();
            return;
        }

        var array = new Peer[count];
        int i = 0;
        foreach (Peer peer in Peers.Values)
        {
            array[i++] = peer;
        }

        if (count > 1)
        {
            Array.Sort(array, ComparePeerForSnapshot);
        }

        _peerArray = array;
        _peerIndex = new Dictionary<NodeId, Peer>(Peers);
    }

    /// <summary>Populates <paramref name="destination"/> with signed records worth gossiping (zero allocation).</summary>
    public void FillAllRecords(List<MemberRecord> destination)
    {
        destination.Clear();
        if (Self.Version > 0 && Self.IsSigned)
        {
            destination.Add(Self);
        }

        foreach (Peer peer in Peers.Values)
        {
            if (peer.Record.Version > 0 && peer.Record.IsSigned)
            {
                destination.Add(peer.Record);
            }
        }

        foreach (MemberRecord tombstone in Tombstones.Values)
        {
            if (tombstone.IsSigned)
            {
                destination.Add(tombstone);
            }
        }
    }

    /// <summary>Signed records worth gossiping: ourselves, known members and tombstones.</summary>
    public List<MemberRecord> AllRecords()
    {
        var records = new List<MemberRecord>(Peers.Count + Tombstones.Count + 1);
        FillAllRecords(records);
        return records;
    }

    internal static ulong ComputeTag(ReadOnlySpan<byte> psk)
    {
        ReadOnlySpan<byte> domain = "ChainMail psk tag"u8;
        Span<byte> input = stackalloc byte[domain.Length + ControlMessages.PskSize];
        Span<byte> digest = stackalloc byte[32];
        try
        {
            domain.CopyTo(input);
            psk.CopyTo(input[domain.Length..]);
            SHA256.HashData(input, digest);
            return BinaryPrimitives.ReadUInt64LittleEndian(digest) | 1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(input);
        }
    }
}

internal static class MemberVersions
{
    /// <summary>Versions are time-based so a node's record always wins over what it published before a restart.</summary>
    public static ulong Next(ulong previous)
    {
        if (previous == ulong.MaxValue)
        {
            return ulong.MaxValue;
        }

        ulong now = (ulong)DateTime.UtcNow.Ticks;
        return Math.Max(previous + 1, now);
    }

    public static ulong MaxAcceptable() => (ulong)DateTime.UtcNow.AddDays(1).Ticks;

    public static bool IsAcceptable(ulong version) => version > 0 && version < ulong.MaxValue && version <= MaxAcceptable();
}
