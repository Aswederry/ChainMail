using ChainMail.Core.Resources;
using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>Starts handshakes, answers them, and turns completed ones into sessions.</summary>
internal sealed class HandshakeService(MeshContext ctx) : IDisposable
{
    private const int MaxTrackedTimestamps = 1024;
    private const double GlobalInitBurst = 64.0;
    private const double GlobalInitPerSecond = 48.0;
    private const double PerSourceInitBurst = 24.0;
    private const double PerSourceInitPerSecond = 16.0;
    private const int MaxTrackedRateSources = 512;

    private readonly Dictionary<uint, PendingHandshake> _pending = new();
    private readonly Dictionary<(ulong Tag, NodeId Initiator), (ulong Timestamp, long SeenAt)> _lastTimestamps = new();
    private readonly Lock _rateLock = new();
    private readonly Dictionary<ulong, RateBucket> _sourceRates = new();
    private RateBucket _globalRate = new(GlobalInitBurst, Environment.TickCount64);
    private long _lastTimestampMs;
    private long _nextTimestampPruneAt;

    private struct RateBucket(double tokens, long lastAt)
    {
        public double Tokens = tokens;
        public long LastAt = lastAt;

        public bool TryTake(long now, double burst, double perSecond)
        {
            long elapsed = now - LastAt;
            if (elapsed > 0)
            {
                Tokens = Math.Min(burst, Tokens + ((elapsed / 1000.0) * perSecond));
                LastAt = now;
            }

            if (Tokens < 1.0)
            {
                return false;
            }

            Tokens -= 1.0;
            return true;
        }
    }

    private sealed class PendingHandshake(HandshakeInitiator state, Peer peer, long createdAt, ulong tag)
    {
        public HandshakeInitiator State { get; } = state;
        public Peer Peer { get; } = peer;
        public long CreatedAt { get; } = createdAt;
        public ulong Tag { get; } = tag;
    }

    /// <summary>
    /// Sends one Init (same bytes) to every endpoint and, if given, through a relay.
    /// Duplicates are harmless: the responder accepts only the first copy of a timestamp. Call under the lock.
    /// </summary>
    public void Initiate(Peer peer, byte[] psk, ulong pskTag, ReadOnlySpan<IPv4Endpoint> endpoints, Peer? relay)
    {
        if (endpoints.Length == 0 && relay is null)
        {
            return;
        }

        uint index = ctx.Sessions.ReserveIndex();
        HandshakeInitiator? state = null;
        int length;
        Span<byte> buffer = Scratch.Build;
        try
        {
            state = new HandshakeInitiator(ctx.Identity, peer.Record.StaticKey, psk);
            length = state.WriteInit(buffer, index, pskTag, NextTimestampUnixMs());
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            state?.Dispose();
            ctx.Sessions.ReleaseIndex(index);
            ctx.Log.Warn(Loc.F(CoreStrings.Peer_HandshakeFailed, peer.DisplayName, ex.Message));
            return;
        }

        _pending[index] = new PendingHandshake(state, peer, MeshContext.Now, pskTag);
        for (int i = 0; i < endpoints.Length; i++)
        {
            IPv4Endpoint endpoint = endpoints[i];
            if (ctx.IsValidCandidate(endpoint))
            {
                ctx.Sender.SendRaw(buffer[..length], endpoint);
            }
        }

        if (relay is not null)
        {
            ctx.Sender.SendOuterViaRelay(relay, peer.Id, buffer[..length]);
        }
    }

    public bool HasPending(Peer peer)
    {
        foreach (PendingHandshake pending in _pending.Values)
        {
            if (pending.Peer == peer)
            {
                return true;
            }
        }

        return false;
    }

    public void CancelFor(Peer peer)
    {
        if (_pending.Count == 0)
        {
            return;
        }

        List<uint>? toRemove = null;
        foreach (KeyValuePair<uint, PendingHandshake> kv in _pending)
        {
            if (kv.Value.Peer == peer)
            {
                (toRemove ??= []).Add(kv.Key);
            }
        }

        if (toRemove is not null)
        {
            for (int i = 0; i < toRemove.Count; i++)
            {
                Remove(toRemove[i]);
            }
        }
    }

    public void Tick(long now)
    {
        if (_pending.Count > 0)
        {
            int lifetime = ctx.Timings.PendingHandshakeLifetimeMs;
            List<uint>? expired = null;
            foreach (KeyValuePair<uint, PendingHandshake> kv in _pending)
            {
                if (now - kv.Value.CreatedAt > lifetime)
                {
                    (expired ??= []).Add(kv.Key);
                }
            }

            if (expired is not null)
            {
                for (int i = 0; i < expired.Count; i++)
                {
                    Remove(expired[i]);
                }
            }
        }

        if (_lastTimestamps.Count > 0 && now >= _nextTimestampPruneAt)
        {
            _nextTimestampPruneAt = now + 30_000;
            PruneTimestamps(now);
        }
    }

    /// <summary>
    /// A handshake Init arrived (receive thread). Performs tag lookup, rate limiting, and P-256 ECDH
    /// validation outside <see cref="MeshContext.Sync"/> so unauthenticated floods cannot starve the node lock.
    /// </summary>
    public void OnInit(ReadOnlySpan<byte> message, PacketOrigin origin)
    {
        if (message.Length != WireFormat.InitSize)
        {
            return;
        }

        ulong tag = BinaryPrimitives.ReadUInt64LittleEndian(message[8..]);
        if (!ctx.TryGetTagKey(tag, out TagKeyEntry tagKey) || tagKey.Kind == TagKeyKind.IncomingJoin)
        {
            return;
        }

        long now = MeshContext.Now;
        if (!AllowInitFrom(origin, now))
        {
            return;
        }

        if (!HandshakeResponder.TryReadInit(ctx.Identity, message, tagKey.Psk, out HandshakeResponse? response))
        {
            return;
        }

        using (response)
        {
            NodeId initiator = NodeId.FromPublicKey(response.InitiatorStatic);
            if (initiator == ctx.Me || (!origin.IsDirect && origin.RelayedFrom != initiator))
            {
                return;
            }

            lock (ctx.Sync)
            {
                now = MeshContext.Now;
                MeshNetwork? network;
                PendingInvite? invite = null;
                if (tagKey.Kind == TagKeyKind.Network)
                {
                    network = ctx.FindNetworkByPskTag(tag);
                    if (network is null || network.Id != tagKey.NetworkId)
                    {
                        return;
                    }
                }
                else if (tagKey.Kind == TagKeyKind.OldNetworkKey)
                {
                    // An earlier key: only from a member who was there when it changed and may still need it.
                    if (!ctx.Networks.TryGetValue(tagKey.NetworkId, out network) || network.OldKeyByTag(tag) is null ||
                        !network.OldKeyMembers.Contains(initiator) || network.IsRemoved(initiator) ||
                        !network.Peers.TryGetValue(initiator, out Peer? member) || member.OldKeyRefusedUntil > now)
                    {
                        return;
                    }
                }
                else
                {
                    invite = ctx.Invites.FindByTag(tag);
                    if (invite is null || invite.Network.Id != tagKey.NetworkId)
                    {
                        return;
                    }

                    network = invite.Network;
                }

                if (!origin.IsDirect && origin.Relay!.Network != network)
                {
                    return;
                }

                var tsKey = (tag, initiator);
                if (_lastTimestamps.TryGetValue(tsKey, out (ulong Timestamp, long SeenAt) last) && response.Timestamp <= last.Timestamp)
                {
                    return; // replay, or a duplicate copy that took another path
                }

                int acceptCooldownMs = Math.Min(1000, Math.Max(100, ctx.Timings.HandshakeRetryFastMs / 2));
                if (network.Peers.TryGetValue(initiator, out Peer? existingPeer) &&
                    existingPeer.IsAlive(now, ctx.Timings.SessionTimeoutMs) &&
                    now - existingPeer.LastHandshakeInitAcceptedAt < acceptCooldownMs)
                {
                    return;
                }

                Peer? peer = invite is not null
                    ? ctx.Invites.AdmitJoiner(invite, response.InitiatorStatic)
                    : ctx.Gossip.AdmitMemberForHandshake(network, initiator, response.InitiatorStatic);
                if (peer is null)
                {
                    return;
                }

                if (_lastTimestamps.Count >= MaxTrackedTimestamps)
                {
                    PruneTimestamps(now);
                    if (_lastTimestamps.Count >= MaxTrackedTimestamps)
                    {
                        (ulong Tag, NodeId Initiator) oldest = _lastTimestamps.MinBy(kv => kv.Value.SeenAt).Key;
                        _lastTimestamps.Remove(oldest);
                    }
                }

                _lastTimestamps[tsKey] = (response.Timestamp, now);
                peer.LastHandshakeInitAcceptedAt = now;

                uint index = ctx.Sessions.ReserveIndex();
                Span<byte> buffer = Scratch.Build;
                int length;
                SessionKeys keys;
                try
                {
                    length = response.WriteResponse(buffer, index, out keys);
                }
                catch (CryptographicException)
                {
                    ctx.Sessions.ReleaseIndex(index);
                    return;
                }

                // Hold responder session in Pending until the initiator sends its first authenticated
                // transport packet (key confirmation), preventing unconfirmed Inits from disrupting active state.
                var session = new Session(
                    index,
                    response.InitiatorIndex,
                    peer,
                    isInitiator: false,
                    keys,
                    now,
                    pendingConfirmation: true,
                    usesOldKey: tagKey.Kind == TagKeyKind.OldNetworkKey);
                ctx.Sessions.Add(session);
                peer.InstallPending(session, ctx.Sessions, now);

                if (origin.IsDirect)
                {
                    ctx.Sender.SendRaw(buffer[..length], origin.Endpoint);
                }
                else
                {
                    ctx.Sender.SendOuterViaRelay(origin.Relay!, peer.Id, buffer[..length]);
                }

                if (invite is not null)
                {
                    ctx.Invites.OnJoinerAdmitted(invite, peer, now);
                }
            }
        }
    }

    /// <summary>
    /// Promotes a responder's pending session to active once the initiator's first authenticated
    /// transport packet arrives on it.
    /// </summary>
    public void ConfirmPendingSession(Session session, PacketOrigin origin, long now)
    {
        lock (ctx.Sync)
        {
            Peer peer = session.Peer;
            if (!peer.PromotePending(session, ctx.Sessions, now))
            {
                return;
            }

            peer.SessionOnOldKey = session.UsesOldKey;

            if (origin.IsDirect)
            {
                peer.Paths.OnDirectReceive(origin.Endpoint, now, ctx);
            }
            else if (origin.Relay is not null)
            {
                peer.Paths.Relay ??= origin.Relay;
                peer.RelaySelectedAt = now;
                peer.ClearRelayPenalty(origin.Relay.Id);
                peer.MarkRelayedReceive(now);
            }

            ctx.Connections.OnSessionEstablished(peer, session, origin);
            if (peer.WelcomePending is not null)
            {
                ctx.Invites.OnJoinerConfirmed(peer);
            }
        }
    }

    /// <summary>A handshake Response arrived (receive thread).</summary>
    public void OnResponse(ReadOnlySpan<byte> message, PacketOrigin origin)
    {
        if (message.Length != WireFormat.ResponseSize)
        {
            return;
        }

        uint receiverIndex = BinaryPrimitives.ReadUInt32LittleEndian(message[8..]);
        lock (ctx.Sync)
        {
            if (!_pending.TryGetValue(receiverIndex, out PendingHandshake? pending))
            {
                return;
            }

            Peer peer = pending.Peer;
            if (!origin.IsDirect && (origin.Relay!.Network != peer.Network || origin.RelayedFrom != peer.Id))
            {
                return;
            }

            if (!pending.State.TryReadResponse(message, out uint remoteIndex, out SessionKeys keys))
            {
                return;
            }

            _pending.Remove(receiverIndex);
            pending.State.Dispose();
            long now = MeshContext.Now;
            var session = new Session(receiverIndex, remoteIndex, peer, isInitiator: true, keys, now);
            ctx.Sessions.Add(session);
            peer.SessionOnOldKey = peer.Network.OldKeyByTag(pending.Tag) is not null;
            CancelFor(peer); // other attempts in flight are no longer needed

            if (origin.IsDirect)
            {
                peer.Paths.OnDirectReceive(origin.Endpoint, now, ctx);
            }
            else if (origin.Relay is not null)
            {
                peer.Paths.Relay ??= origin.Relay;
                peer.RelaySelectedAt = now;
                peer.ClearRelayPenalty(origin.Relay.Id);
                peer.MarkRelayedReceive(now);
            }

            ctx.Connections.OnSessionEstablished(peer, session, origin);
            // Send an immediate authenticated Ping to provide responder key confirmation.
            ctx.Connections.SendPing(peer, now);
        }
    }

    public void Dispose()
    {
        foreach (PendingHandshake pending in _pending.Values)
        {
            pending.State.Dispose();
        }

        _pending.Clear();
        _lastTimestamps.Clear();
    }

    private bool AllowInitFrom(PacketOrigin origin, long now)
    {
        ulong sourceKey = origin.IsDirect
            ? (ctx.AllowLoopbackCandidates ? origin.Endpoint.Pack() : origin.Endpoint.Address)
            : (uint)origin.Relay!.Id.GetHashCode() | (1UL << 63);

        lock (_rateLock)
        {
            if (!_globalRate.TryTake(now, GlobalInitBurst, GlobalInitPerSecond))
            {
                return false;
            }

            if (_sourceRates.Count >= MaxTrackedRateSources && !_sourceRates.ContainsKey(sourceKey))
            {
                List<ulong>? stale = null;
                foreach (KeyValuePair<ulong, RateBucket> kv in _sourceRates)
                {
                    if (now - kv.Value.LastAt > 60_000)
                    {
                        stale ??= [];
                        stale.Add(kv.Key);
                    }
                }

                if (stale is not null)
                {
                    foreach (ulong k in stale)
                    {
                        _sourceRates.Remove(k);
                    }
                }

                if (_sourceRates.Count >= MaxTrackedRateSources)
                {
                    return false;
                }
            }

            if (!_sourceRates.TryGetValue(sourceKey, out RateBucket bucket))
            {
                bucket = new RateBucket(PerSourceInitBurst, now);
            }

            bool allowed = bucket.TryTake(now, PerSourceInitBurst, PerSourceInitPerSecond);
            _sourceRates[sourceKey] = bucket;
            return allowed;
        }
    }

    private void PruneTimestamps(long now)
    {
        long maxAgeMs = HandshakeResponder.MaxTimestampSkewMs + 60_000;
        List<(ulong, NodeId)>? expired = null;
        foreach (KeyValuePair<(ulong Tag, NodeId Initiator), (ulong Timestamp, long SeenAt)> kv in _lastTimestamps)
        {
            if (now - kv.Value.SeenAt > maxAgeMs)
            {
                expired ??= [];
                expired.Add(kv.Key);
            }
        }

        if (expired is not null)
        {
            foreach ((ulong, NodeId) key in expired)
            {
                _lastTimestamps.Remove(key);
            }
        }
    }

    private void Remove(uint index)
    {
        if (_pending.Remove(index, out PendingHandshake? pending))
        {
            pending.State.Dispose();
            ctx.Sessions.ReleaseIndex(index);
        }
    }

    private ulong NextTimestampUnixMs()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        _lastTimestampMs = Math.Max(now, _lastTimestampMs + 1);
        return (ulong)_lastTimestampMs;
    }
}
