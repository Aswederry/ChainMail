using ChainMail.Core.Resources;
using System.Runtime.CompilerServices;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Another member of a network, as seen from this node. Fields read by the data plane
/// (record, sessions, paths, counters) are volatile or interlocked; the rest is lock-protected.
/// </summary>
internal sealed class Peer
{
    private const int MaxOutstandingPings = 4;
    private const long RelayBytesPerSecond = 8 * 1024 * 1024;
    private const long RelayBurstBytes = 8 * 1024 * 1024;
    private const int RelayPacketsPerSecond = 8_000;
    private const int RelayBurstPackets = 8_000;

    private static readonly HashSet<NodeId> EmptyNeighbors = [];

    [InlineArray(MaxOutstandingPings)]
    private struct PingRing
    {
        private (long Token, long SentAt) _element0;
    }

    private PingRing _sentPings;
    private int _sentPingCount;
    private int _sentPingNext;
    private Dictionary<NodeId, long>? _relayPenalties;
    private HashSet<NodeId>? _neighbors;
    private Dictionary<NodeId, int>? _neighborRtt;
    private readonly Lock _relayQuotaGate = new();
    private long _relayQuotaAt;
    private double _relayByteTokens = RelayBurstBytes;
    private double _relayPacketTokens = RelayBurstPackets;

    private volatile MemberRecord _record;
    private volatile Session? _current;
    private long _lastReceive;
    private long _lastRelayedReceive;
    private long _bytesIn;
    private long _bytesOut;
    private long _lastDataSent = long.MinValue / 2;

    // Cached formatted strings for zero-alloc GetSnapshot() & HandlePong().
    private string? _cachedDisplayName;
    private string? _cachedPublicAddressSourceKey;
    private uint _cachedVirtualIp;
    private string _cachedVirtualIpText = "";
    private long _cachedDirectPacked;
    private string? _cachedDirectPathText;
    private string? _cachedDirectEndpointText;
    private Peer? _cachedRelayPeer;
    private string? _cachedRelayName;
    private string? _cachedRelayPathText;

    public Peer(MeshNetwork network, MemberRecord record, long now)
    {
        Network = network;
        Id = record.Id;
        _record = record;
        Diagnostics.SeenNames.Add(record.Name);
        Paths.SetRecordCandidates(record.Candidates);
        DisconnectedAt = now;
        NextHandshakeAt = now;
        _relayQuotaAt = now;
    }

    public MeshNetwork Network { get; }

    public NodeId Id { get; }

    public MemberRecord Record
    {
        get => _record;
        set
        {
            _record = value;
            Diagnostics.SeenNames.Add(value.Name);
            _cachedDisplayName = null;
            Paths.SetRecordCandidates(value.Candidates);
        }
    }

    public string DisplayName
    {
        get
        {
            if (_cachedDisplayName is { } cached)
            {
                return cached;
            }

            string name = _record.Name;
            string resolved = string.IsNullOrWhiteSpace(name) ? Id.ToShortString() : name;
            _cachedDisplayName = resolved;
            return resolved;
        }
    }

    public string PublicAddressSourceKey => _cachedPublicAddressSourceKey ??= "peer:" + Id;

    public string VirtualIpText
    {
        get
        {
            uint ip = _record.VirtualIp;
            if (ip == 0)
            {
                return "";
            }

            if (ip != _cachedVirtualIp || _cachedVirtualIpText.Length == 0)
            {
                _cachedVirtualIp = ip;
                _cachedVirtualIpText = IPv4.Format(ip);
            }

            return _cachedVirtualIpText;
        }
    }

    public string GetDirectPathText(IPv4Endpoint endpoint, out string endpointText)
    {
        long packed = (long)endpoint.Pack();
        if (packed == _cachedDirectPacked && _cachedDirectPathText is { } cached && _cachedDirectEndpointText is { } cachedEndpoint)
        {
            endpointText = cachedEndpoint;
            return cached;
        }

        endpointText = endpoint.ToString();
        string text = Loc.F(endpoint.IsPrivate ? CoreStrings.Path_Lan : CoreStrings.Path_Direct, endpointText);
        _cachedDirectPacked = packed;
        _cachedDirectPathText = text;
        _cachedDirectEndpointText = endpointText;
        return text;
    }

    public string GetRelayedPathText(Peer? relay)
    {
        if (relay is null)
        {
            return CoreStrings.Path_Relayed;
        }

        string relayName = relay.DisplayName;
        if (ReferenceEquals(relay, _cachedRelayPeer) && relayName == _cachedRelayName && _cachedRelayPathText is { } cached)
        {
            return cached;
        }

        string text = Loc.F(CoreStrings.Path_RelayedVia, relayName);
        _cachedRelayPeer = relay;
        _cachedRelayName = relayName;
        _cachedRelayPathText = text;
        return text;
    }

    /// <summary>The session we send on.</summary>
    public Session? Current => _current;

    /// <summary>The session before it, kept so packets still in flight on it can be received.</summary>
    public Session? Previous { get; private set; }

    /// <summary>Responder session awaiting the initiator's first authenticated transport packet (key confirmation).</summary>
    public Session? Pending { get; private set; }

    public PeerPaths Paths { get; } = new();

    /// <summary>Members this peer is directly connected to (from its Neighbors messages); used to pick relays.</summary>
    public HashSet<NodeId> Neighbors => _neighbors ?? EmptyNeighbors;

    public HashSet<NodeId> GetOrCreateNeighbors() => _neighbors ??= [];

    /// <summary>This peer's ping to each of its neighbors, as it reported (members on protocol 5 and later).</summary>
    public Dictionary<NodeId, int> GetOrCreateNeighborRtt() => _neighborRtt ??= [];

    /// <summary>This peer's reported ping to <paramref name="id"/>, or -1 if it didn't say.</summary>
    public int NeighborRttMs(NodeId id) => _neighborRtt is { } known && known.TryGetValue(id, out int rtt) ? rtt : -1;

    /// <summary>When the full member list was last sent to this peer (limits how often a fingerprint can ask for it).</summary>
    public long LastFullRosterAt { get; set; } = long.MinValue / 2;

    public void ClearNeighbors()
    {
        _neighbors?.Clear();
        _neighborRtt?.Clear();
    }

    public long LastReceive => Volatile.Read(ref _lastReceive);
    public long LastRelayedReceive => Volatile.Read(ref _lastRelayedReceive);
    public long BytesIn => Volatile.Read(ref _bytesIn);
    public long BytesOut => Interlocked.Read(ref _bytesOut);
    public int RttMs { get; private set; } = -1;

    /// <summary>Ping averaged over recent measurements (-1 until the first), so one slow ping doesn't move relays.</summary>
    public int SmoothedRttMs { get; private set; } = -1;

    public void AddRttSample(int rttMs)
    {
        RttMs = rttMs;
        SmoothedRttMs = SmoothedRttMs < 0 ? rttMs : (SmoothedRttMs * 3 + rttMs + 2) / 4;
    }

    public void ResetRtt()
    {
        RttMs = -1;
        SmoothedRttMs = -1;
    }

    /// <summary>The peer's protocol version from its Hello; 0 until known (see <see cref="ProtocolInfo"/>).</summary>
    public ushort ProtocolVersion { get; set; }

    public ushort ProtocolMinCompatible { get; set; }

    /// <summary>The peer's ChainMail version ("0.2.0"), or null until known.</summary>
    public string? AppVersion { get; set; }

    /// <summary>When a peer that still hasn't said Hello on this session is taken to be a 0.1 node (0 = not waiting).</summary>
    public long HelloDeadline { get; set; }

    /// <summary>The session the version exchange below belongs to.</summary>
    public Session? HelloSession { get; set; }

    /// <summary>The peer's Hello arrived on the current session.</summary>
    public bool HelloReceived { get; set; }

    /// <summary>The peer confirmed it has our Hello for the current session.</summary>
    public bool PeerHasOurHello { get; set; }

    /// <summary>Hellos still to resend (one per Ping) until the peer confirms; 0.1 peers never do.</summary>
    public int HelloResendsLeft { get; set; }

    /// <summary>The "can't work together" warning was logged for this connection.</summary>
    public bool VersionWarned { get; set; }

    public long ConnectedAt { get; set; }
    public long DisconnectedAt { get; set; }
    public long NextHandshakeAt { get; set; }
    public int HandshakeAttempts { get; set; }
    public long NextPingAt { get; set; }
    public long NextProbeAt { get; set; }
    public int ProbeRound { get; set; }
    public long LastProbeBurst { get; set; }
    public long LastHandshakeInitAcceptedAt { get; set; }

    /// <summary>The latest session was made with an earlier network key; the peer still needs the current one.</summary>
    public bool SessionOnOldKey { get; set; }

    /// <summary>Until then, handshakes with an earlier key are refused (a version that can't take the new key).</summary>
    public long OldKeyRefusedUntil { get; set; }

    public bool OldKeyVersionWarned { get; set; }

    /// <summary>The devices this member shares with the network, as it last said.</summary>
    public IReadOnlyList<Sharing.SharedDeviceInfo> Shares { get; set; } = [];

    /// <summary>How the member says their router behaves (0.6 and later); unknown otherwise.</summary>
    public Nat.NatBehavior Nat { get; set; }
    public long LastPunchResetAt { get; set; }
    public long RelaySelectedAt { get; set; }
    public PathKind LastReportedPath { get; set; } = PathKind.None;

    /// <summary>Set on the inviter while it waits for a new member to acknowledge the welcome.</summary>
    public PendingInvite? WelcomePending { get; set; }
    public long NextWelcomeAt { get; set; }
    public int WelcomeAttempts { get; set; }

    /// <summary>Prior tombstone removed when re-inviting a departed member, so we can help them leapfrog it.</summary>
    public MemberRecord? PriorTombstone { get; set; }

    public bool IsAlive(long now, int timeoutMs) => _current is not null && now - LastReceive < timeoutMs;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void MarkReceive(long now, int bytes)
    {
        Volatile.Write(ref _lastReceive, now);
        // Only the single UDP receive thread updates _bytesIn; plain volatile store avoids a lock xadd per packet.
        Volatile.Write(ref _bytesIn, _bytesIn + bytes);
    }

    public void MarkRelayedReceive(long now) => Volatile.Write(ref _lastRelayedReceive, now);

    public void AddBytesOut(int bytes)
    {
        Interlocked.Add(ref _bytesOut, bytes);
        Volatile.Write(ref _lastDataSent, Environment.TickCount64);
    }

    /// <summary>When an IP packet (not ChainMail's own upkeep) was last sent to this member.</summary>
    public long LastDataSent => Volatile.Read(ref _lastDataSent);

    /// <summary>When the last ping went to this member.</summary>
    public long LastPingAt { get; set; }

    /// <summary>
    /// Whether the direct path still counts as working. While data is being sent to the member, a few seconds
    /// of silence are enough to give up on it (a game would otherwise freeze until the long timeout); at rest,
    /// the long timeout applies, as pings are rare then.
    /// </summary>
    public bool IsDirectUsable(long now, MeshTimings timings) =>
        Paths.IsDirectActive(now, now - LastDataSent < timings.ActiveSendWindowMs ? timings.ActiveDirectTimeoutMs : timings.DirectPathTimeoutMs);

    public void RecordSentPing(long token, long sentAt)
    {
        _sentPings[_sentPingNext] = (token, sentAt);
        _sentPingNext = (_sentPingNext + 1) % MaxOutstandingPings;
        if (_sentPingCount < MaxOutstandingPings)
        {
            _sentPingCount++;
        }
    }

    public bool TryConsumePing(long token, out long sentAt)
    {
        int count = _sentPingCount;
        for (int i = 0; i < count; i++)
        {
            int idx = (_sentPingNext - 1 - i + MaxOutstandingPings) % MaxOutstandingPings;
            (long t, long at) = _sentPings[idx];
            if (t == token && at != 0)
            {
                _sentPings[idx] = default;
                sentAt = at;
                return true;
            }
        }

        sentAt = 0;
        return false;
    }

    public void PenalizeRelay(NodeId relayId, long until) => (_relayPenalties ??= [])[relayId] = until;

    public void ClearRelayPenalty(NodeId relayId) => _relayPenalties?.Remove(relayId);

    public bool IsRelayPenalized(NodeId relayId, long now)
    {
        if (_relayPenalties is { Count: > 0 } penalties && penalties.TryGetValue(relayId, out long until))
        {
            if (now < until)
            {
                return true;
            }

            penalties.Remove(relayId);
        }

        return false;
    }

    /// <summary>Token-bucket quota for relay traffic originated by this peer (thread-safe, no node lock).</summary>
    public bool TryConsumeRelayQuota(int bytes, long now)
    {
        lock (_relayQuotaGate)
        {
            long elapsed = now - _relayQuotaAt;
            if (elapsed > 0)
            {
                double seconds = elapsed / 1000.0;
                _relayByteTokens = Math.Min(RelayBurstBytes, _relayByteTokens + (seconds * RelayBytesPerSecond));
                _relayPacketTokens = Math.Min(RelayBurstPackets, _relayPacketTokens + (seconds * RelayPacketsPerSecond));
                _relayQuotaAt = now;
            }

            if (_relayByteTokens < bytes || _relayPacketTokens < 1.0)
            {
                return false;
            }

            _relayByteTokens -= bytes;
            _relayPacketTokens -= 1.0;
            return true;
        }
    }

    public void Install(Session session, SessionTable table, long now)
    {
        if (Previous is not null)
        {
            table.Retire(Previous, now);
        }

        Previous = _current;
        _current = session;
    }

    public void InstallPending(Session session, SessionTable table, long now)
    {
        if (Pending is not null)
        {
            table.Retire(Pending, now);
        }

        Pending = session;
    }

    public bool PromotePending(Session session, SessionTable table, long now)
    {
        if (!ReferenceEquals(Pending, session))
        {
            return false;
        }

        Pending = null;
        session.IsPendingConfirmation = false;
        Install(session, table, now);
        return true;
    }

    public void ExpirePendingIfStale(SessionTable table, long now, int maxLifetimeMs)
    {
        if (Pending is not null && now - Pending.CreatedAt > maxLifetimeMs)
        {
            table.Retire(Pending, now);
            Pending = null;
        }
    }

    public void DropSessions(SessionTable table, long now)
    {
        if (_current is not null)
        {
            table.Retire(_current, now);
        }

        if (Previous is not null)
        {
            table.Retire(Previous, now);
        }

        if (Pending is not null)
        {
            table.Retire(Pending, now);
        }

        _current = null;
        Previous = null;
        Pending = null;
        _sentPingCount = 0;
        _sentPingNext = 0;
        for (int i = 0; i < MaxOutstandingPings; i++)
        {
            _sentPings[i] = default;
        }
    }
}

internal enum PathKind
{
    None,
    Direct,
    Relayed,
}
