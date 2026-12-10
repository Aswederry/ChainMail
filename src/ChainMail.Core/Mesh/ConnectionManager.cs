using ChainMail.Core.Resources;
using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Keeps sessions with every member alive: reconnects when one drops, pings to measure latency and
/// keep router mappings open, rekeys old sessions, and handles authenticated hole-punching packets.
/// </summary>
internal sealed class ConnectionManager(MeshContext ctx)
{
    private MeshTimings T => ctx.Timings;

    /// <summary>Called by the handshake service (under the lock) when a session completes.</summary>
    /// <summary>A member still on an earlier key gets the current one; one on the current key needs earlier keys no more.</summary>
    private void TrackKeyMigration(Peer peer)
    {
        if (peer.SessionOnOldKey)
        {
            ctx.Policies.SendKey(peer);
        }
        else if (peer.Network.OldKeyMembers.Remove(peer.Id))
        {
            ctx.MarkDirty();
            if (peer.Network.ForgetOldKeysIfDone())
            {
                ctx.RefreshTagIndex();
            }
        }
    }

    /// <summary>Protocol 3 is the first that can receive a new network key.</summary>
    public const ushort KeyChangeProtocol = 3;

    /// <summary>
    /// A member on an earlier key whose ChainMail predates key changes can never get the new key: it's
    /// disconnected, and its earlier key refused for a while, until it's updated.
    /// </summary>
    public bool CutOffIfKeyless(Peer peer, long now)
    {
        bool knownOld = peer.HelloReceived || peer.ProtocolVersion == ProtocolInfo.Legacy;
        if (!peer.SessionOnOldKey || !knownOld || peer.ProtocolVersion >= KeyChangeProtocol || peer.Current is null)
        {
            return false;
        }

        if (!peer.OldKeyVersionWarned)
        {
            peer.OldKeyVersionWarned = true;
            ctx.Log.Warn(Loc.F(CoreStrings.Key_PeerTooOld, peer.Network.Name, peer.DisplayName));
        }

        peer.OldKeyRefusedUntil = now + 5 * 60_000;
        ctx.Handshakes.CancelFor(peer);
        Disconnect(peer, now);
        return true;
    }

    /// <summary>Forgets the sessions with a peer; the next tick starts reconnecting (if its network is on).</summary>
    public void Disconnect(Peer peer, long now)
    {
        peer.DropSessions(ctx.Sessions, now);
        peer.DisconnectedAt = now;
        peer.NextHandshakeAt = now;
        peer.HandshakeAttempts = 0;
        peer.ResetRtt();
        peer.ClearNeighbors();
        ctx.Gossip.MarkNeighborsChanged();
    }

    public void OnSessionEstablished(Peer peer, Session session, PacketOrigin origin)
    {
        long now = MeshContext.Now;
        bool wasAlive = peer.IsAlive(now, T.SessionTimeoutMs);
        if (!ReferenceEquals(peer.Current, session))
        {
            peer.Install(session, ctx.Sessions, now);
        }

        // Every new session, rekeys included: the peer may have restarted (an update, say) without
        // ever looking disconnected, and then it knows nothing about us. (A responder's session is
        // already current here, promoted from pending, so this can't key off Install.)
        if (!ReferenceEquals(peer.HelloSession, session))
        {
            peer.HelloSession = session;
            if (!wasAlive)
            {
                peer.VersionWarned = false;
            }

            StartHelloExchange(peer, now);
        }

        peer.MarkReceive(now, 0);
        peer.HandshakeAttempts = 0;
        peer.NextPingAt = now + T.PingIntervalMs;
        if (peer.WelcomePending is null)
        {
            TrackKeyMigration(peer); // every new session, renewals included: one may be the first on the new key
        }

        if (wasAlive)
        {
            return;
        }

        peer.ConnectedAt = now;
        ctx.Log.Info(peer.Network.IsJoining
            ? Loc.F(CoreStrings.Peer_ConnectedJoining, peer.DisplayName, origin)
            : Loc.F(CoreStrings.Peer_Connected, peer.Network.Name, peer.DisplayName, origin));
        if (peer.WelcomePending is null)
        {
            ctx.Gossip.OnPeerConnected(peer);
            ctx.Shares.SendTo(peer);
            ctx.NatInfo.SendTo(peer);
        }

        ctx.Paths.OnPeerConnected(peer, now);
    }

    private const int HelloResends = 5;

    /// <summary>Test hook: behave like ChainMail 0.1, which never sends Hello.</summary>
    internal bool SuppressHelloForTests { get; set; }

    /// <summary>Test hook: drop this many outgoing Hellos, as a lossy path would.</summary>
    internal int DropHellosForTests { get; set; }

    /// <summary>Begins the version exchange for a new session. Call under the lock.</summary>
    private void StartHelloExchange(Peer peer, long now)
    {
        peer.HelloReceived = false;
        peer.PeerHasOurHello = false;
        peer.HelloResendsLeft = HelloResends;
        peer.HelloDeadline = now + T.HelloTimeoutMs;
        SendHello(peer);
    }

    /// <summary>Tells the peer which versions we speak. Call under the lock.</summary>
    private void SendHello(Peer peer)
    {
        if (SuppressHelloForTests)
        {
            return;
        }

        if (DropHellosForTests > 0)
        {
            DropHellosForTests--;
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteHello(buffer, haveYours: peer.HelloReceived);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    /// <summary>Records a peer's Hello, and answers it if the peer doesn't have ours yet. Call under the lock.</summary>
    public void OnHello(Peer peer, ReadOnlySpan<byte> body)
    {
        if (!ControlMessages.TryReadHello(body, out ushort version, out ushort minCompatible, out string appVersion, out bool hasOurs))
        {
            return;
        }

        peer.ProtocolVersion = version;
        peer.ProtocolMinCompatible = minCompatible;
        peer.AppVersion = appVersion.Length > 0 ? appVersion : null;
        peer.HelloReceived = true;
        peer.HelloDeadline = 0;
        ctx.Gossip.MarkNeighborsChanged(); // they may now get pings with the neighbor list
        if (CutOffIfKeyless(peer, MeshContext.Now))
        {
            return;
        }
        if (hasOurs)
        {
            peer.PeerHasOurHello = true;
        }
        else
        {
            // Our reply carries "have yours", so it is never answered in turn.
            SendHello(peer);
        }

        if (!peer.VersionWarned && ProtocolInfo.Compare(version, minCompatible) is VersionMatch.PeerTooOld or VersionMatch.SelfTooOld)
        {
            peer.VersionWarned = true;
            ctx.Log.Warn(Loc.F(CoreStrings.Peer_Incompatible, peer.Network.Name, peer.DisplayName, peer.AppVersion ?? CoreStrings.Peer_UnknownVersion, ProtocolInfo.AppVersion));
        }
    }

    /// <summary>Sends an authenticated Ping carrying an unpredictable 64-bit token for Pong correlation. Call under the lock.</summary>
    public void SendPing(Peer peer, long now)
    {
        Span<byte> tokenBytes = stackalloc byte[8];
        RandomNumberGenerator.Fill(tokenBytes);
        long token = BinaryPrimitives.ReadInt64LittleEndian(tokenBytes);
        peer.RecordSentPing(token, now);
        peer.LastPingAt = now;
        peer.NextPingAt = now + T.PingIntervalMs;

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WritePing(buffer, token);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    public void Tick(long now)
    {
        foreach (MeshNetwork network in ctx.Networks.Values)
        {
            if (network.IsJoining)
            {
                continue;
            }

            foreach (Peer peer in network.Peers.Values)
            {
                TickPeer(network, peer, now);
            }
        }
    }

    private void TickPeer(MeshNetwork network, Peer peer, long now)
    {
        peer.ExpirePendingIfStale(ctx.Sessions, now, T.PendingHandshakeLifetimeMs);

        bool expired = peer.Current is { } active && active.IsExpired(now, T.RejectAfterMs);
        bool alive = !expired && peer.IsAlive(now, T.SessionTimeoutMs);
        if (peer.Current is not null && !alive)
        {
            ctx.Log.Info(expired
                ? Loc.F(CoreStrings.Peer_SessionExpired, network.Name, peer.DisplayName)
                : Loc.F(CoreStrings.Peer_Lost, network.Name, peer.DisplayName));
            Disconnect(peer, now);
        }

        if (!alive)
        {
            if (now >= peer.NextHandshakeAt)
            {
                TryConnect(network, peer, now);
            }

            return;
        }

        // While a game is sending, a silence gets checked at once instead of at the next routine ping, so a
        // broken path is noticed in seconds.
        bool checkSilence = now - peer.LastDataSent < T.ActiveSendWindowMs &&
                            now - peer.LastReceive > T.ActiveSilenceMs &&
                            now - peer.LastPingAt >= T.ActivePingIntervalMs;
        if (now >= peer.NextPingAt || checkSilence)
        {
            SendPing(peer, now);
            if (!peer.PeerHasOurHello && peer.HelloResendsLeft > 0)
            {
                // UDP: the first Hello may have been lost.
                peer.HelloResendsLeft--;
                SendHello(peer);
            }
        }

        if (!peer.HelloReceived && peer.HelloDeadline != 0 && now >= peer.HelloDeadline)
        {
            // ChainMail 0.1 predates Hello. A late Hello still corrects this.
            peer.ProtocolVersion = ProtocolInfo.Legacy;
            peer.ProtocolMinCompatible = ProtocolInfo.Legacy;
            peer.AppVersion = ProtocolInfo.LegacyAppVersion;
            peer.HelloDeadline = 0;
            if (CutOffIfKeyless(peer, now))
            {
                return;
            }
        }

        // Rekey: initiator starts at RekeyAfterMs (or RekeyAfterMessages); responder falls back before RejectAfterMs.
        Session current = peer.Current!;
        int responderRekeyMs = T.RejectAfterMs > T.RekeyAfterMs
            ? Math.Min(T.RejectAfterMs - 15_000, T.RekeyAfterMs + 30_000)
            : T.RekeyAfterMs;
        bool shouldRekey =
            current.Cipher.NeedsRekey ||
            (current.IsInitiator ? now - current.CreatedAt > T.RekeyAfterMs : now - current.CreatedAt > responderRekeyMs);
        if (shouldRekey && !ctx.Handshakes.HasPending(peer))
        {
            Span<IPv4Endpoint> candidates = stackalloc IPv4Endpoint[10];
            int count = peer.Paths.FillCandidates(candidates);
            ctx.Handshakes.Initiate(peer, network.Psk, network.PskTag, candidates[..count], ctx.Paths.SelectRelay(peer, now));
        }
    }

    private void TryConnect(MeshNetwork network, Peer peer, long now)
    {
        Span<IPv4Endpoint> candidateBuf = stackalloc IPv4Endpoint[10];
        int count = peer.Paths.FillCandidates(candidateBuf);
        ReadOnlySpan<IPv4Endpoint> candidates = candidateBuf[..count];
        Peer? relay = ctx.Paths.SelectRelay(peer, now);

        // To avoid duplicate sessions the lower id initiates. The other side sends punch packets so its
        // router lets those handshakes in, and only initiates itself if nothing happened for a while.
        bool initiate = ctx.Me < peer.Id || now - peer.DisconnectedAt > T.InitiateGraceMs;
        (byte[] psk, ulong tag) = network.HandshakeKeyFor(peer, now);
        if (initiate)
        {
            ctx.Handshakes.Initiate(peer, psk, tag, candidates, relay);
        }
        else
        {
            SendPunches(tag, psk, candidates);
        }

        peer.HandshakeAttempts++;
        peer.NextHandshakeAt = now + (peer.HandshakeAttempts < T.HandshakeFastAttempts ? T.HandshakeRetryFastMs : T.HandshakeRetrySlowMs);
    }

    public void SendPunches(ulong tag, ReadOnlySpan<byte> key, ReadOnlySpan<IPv4Endpoint> endpoints)
    {
        if (key.Length != ControlMessages.PskSize || endpoints.Length == 0)
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = PunchPacket.Write(buffer, tag, ctx.Me, key);
        for (int i = 0; i < endpoints.Length; i++)
        {
            IPv4Endpoint endpoint = endpoints[i];
            if (ctx.IsValidCandidate(endpoint))
            {
                ctx.Sender.SendRaw(buffer[..length], endpoint);
            }
        }
    }

    /// <summary>An authenticated punch packet arrived: its source address tells us where that member can be reached.</summary>
    public void OnPunch(ReadOnlySpan<byte> packet, IPv4Endpoint from)
    {
        if (!ctx.IsValidCandidate(from) || !PunchPacket.TryReadHeader(packet, out ulong tag, out var sender))
        {
            return;
        }

        // Authenticate lock-free before acquiring the global node lock.
        if (!ctx.TryGetTagKey(tag, out TagKeyEntry tagKey) || !PunchPacket.Verify(packet, tagKey.Psk))
        {
            return;
        }

        lock (ctx.Sync)
        {
            long now = MeshContext.Now;
            if (tagKey.Kind == TagKeyKind.Network)
            {
                MeshNetwork? network = ctx.FindNetworkByPskTag(tag);
                if (network is not null &&
                    network.Id == tagKey.NetworkId &&
                    network.Peers.TryGetValue(sender, out Peer? peer) &&
                    !peer.IsAlive(now, T.SessionTimeoutMs) &&
                    peer.Paths.AddHint(from) &&
                    (ctx.Me < peer.Id || now - peer.DisconnectedAt > T.InitiateGraceMs) &&
                    now - peer.LastPunchResetAt >= T.HandshakeRetryFastMs)
                {
                    peer.LastPunchResetAt = now;
                    peer.NextHandshakeAt = Math.Min(peer.NextHandshakeAt, now);
                }

                return;
            }

            if (tagKey.Kind == TagKeyKind.OldNetworkKey)
            {
                // A member who missed a key change (or uses a reconnect code made with the key they still have).
                if (ctx.Networks.TryGetValue(tagKey.NetworkId, out MeshNetwork? network) &&
                    network.OldKeyMembers.Contains(sender) &&
                    !network.IsRemoved(sender) &&
                    network.Peers.TryGetValue(sender, out Peer? peer) &&
                    !peer.IsAlive(now, T.SessionTimeoutMs) &&
                    now >= peer.OldKeyRefusedUntil &&
                    peer.Paths.AddHint(from) &&
                    now - peer.LastPunchResetAt >= T.HandshakeRetryFastMs)
                {
                    peer.LastPunchResetAt = now;
                    peer.NextHandshakeAt = Math.Min(peer.NextHandshakeAt, now);
                }

                return;
            }

            if (tagKey.Kind == TagKeyKind.IncomingJoin)
            {
                ctx.Joins.OnPunch(tag, sender, from);
            }
        }
    }
}
