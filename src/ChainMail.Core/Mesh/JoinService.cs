using ChainMail.Core.Resources;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>Returned when someone starts joining with an invite code.</summary>
public sealed class JoinHandle
{
    private readonly Action _cancel;

    private readonly Func<bool?> _usedReplyCode;

    internal JoinHandle(string replyCode, string networkName, string inviterName, Task<NetworkId> completion, Action cancel, Func<bool?> usedReplyCode)
    {
        _usedReplyCode = usedReplyCode;
        ReplyCode = replyCode;
        NetworkName = networkName;
        InviterName = inviterName;
        Completion = completion;
        _cancel = cancel;
    }

    /// <summary>Send this back to the inviter.</summary>
    public string ReplyCode { get; }

    public string NetworkName { get; }

    public string InviterName { get; }

    /// <summary>Completes when the inviter has welcomed us into the network; faults on timeout or cancel.</summary>
    public Task<NetworkId> Completion { get; }

    /// <summary>After joining: whether the reply code was needed, or the connection was made directly. Null if unknown.</summary>
    public bool? UsedReplyCode => _usedReplyCode();

    public void Cancel() => _cancel();
}

internal sealed class JoinAttempt
{
    public required InviteCode Invite { get; init; }
    public required MeshNetwork Network { get; init; }
    public required Peer Inviter { get; init; }
    public required IReadOnlyList<LocalNetwork> LocalNetworks { get; init; }
    public required long Deadline { get; init; }
    public TaskCompletionSource<NetworkId> Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
    public long NextAttempt { get; set; }
    public long NextStunRefresh { get; set; }
    public long ConnectedWithoutWelcomeSince { get; set; }
    public long LastPunchResetAt { get; set; }

    /// <summary>Whether the inviter needed our reply code; null until it says (or if it predates 0.4).</summary>
    public bool? UsedReplyCode { get; set; }

    public void ZeroSecret() => CryptographicOperations.ZeroMemory(Invite.Secret);
}

/// <summary>
/// Joiner side: keeps sending handshakes (keyed with the invite secret) to the inviter's addresses
/// until one gets through, then waits for the welcome that carries the network key and our address.
/// </summary>
internal sealed class JoinService(MeshContext ctx) : IDisposable
{
    private readonly List<JoinAttempt> _attempts = new();

    public void AppendTagKeys(Dictionary<ulong, TagKeyEntry> index)
    {
        foreach (JoinAttempt attempt in _attempts)
        {
            if (attempt.Invite.Secret.Length == InviteCode.SecretSize)
            {
                index[attempt.Invite.InviteId] = new TagKeyEntry(
                    attempt.Invite.InviteId,
                    (byte[])attempt.Invite.Secret.Clone(),
                    attempt.Network.Id,
                    TagKeyKind.IncomingJoin);
            }
        }
    }

    public async Task<JoinHandle> BeginJoinAsync(string inviteText, CancellationToken cancellationToken)
    {
        InviteCode invite = InviteCode.Decode(inviteText);
        if (invite.ExpiresAt < DateTimeOffset.UtcNow)
        {
            CryptographicOperations.ZeroMemory(invite.Secret);
            throw new InvalidOperationException(CoreStrings.Join_Expired);
        }

        if (invite.InviterId == ctx.Me)
        {
            CryptographicOperations.ZeroMemory(invite.Secret);
            throw new InvalidOperationException(CoreStrings.Join_OwnInvite);
        }

        IPv4Endpoint[] candidates = await ctx.Candidates.GatherForInviteAsync(cancellationToken).ConfigureAwait(false);
        List<LocalNetwork> localNetworks = LocalAddresses.GetLanNetworks(ctx.IsVirtualAddress, Tunnel.WintunNames.AdapterName);

        JoinAttempt attempt;
        string reply;
        lock (ctx.Sync)
        {
            if (ctx.Networks.TryGetValue(invite.NetworkId, out MeshNetwork? existing) && !existing.IsJoining)
            {
                CryptographicOperations.ZeroMemory(invite.Secret);
                throw new InvalidOperationException(CoreStrings.Join_AlreadyMember);
            }

            if (ctx.PausedNetworks.ContainsKey(invite.NetworkId))
            {
                CryptographicOperations.ZeroMemory(invite.Secret);
                throw new InvalidOperationException(CoreStrings.Join_AlreadyMemberOff);
            }

            JoinAttempt? sameInvite = _attempts.Find(a => a.Invite.InviteId == invite.InviteId);
            if (sameInvite is not null)
            {
                CryptographicOperations.ZeroMemory(invite.Secret);
                attempt = sameInvite;
            }
            else
            {
                // Supersede any stale join attempt targeting the same NetworkId.
                foreach (JoinAttempt other in _attempts.Where(a => a.Network.Id == invite.NetworkId).ToList())
                {
                    Fail(other, CoreStrings.Join_Replaced);
                }

                attempt = StartAttempt(invite, localNetworks);
            }

            reply = new ReplyCode
            {
                InviteId = attempt.Invite.InviteId,
                JoinerId = ctx.Me,
                JoinerName = ctx.DisplayName,
                Candidates = candidates,
            }.Encode(attempt.Invite.Secret);
        }

        string networkName = Log.SanitizeText(attempt.Invite.NetworkName).Trim();
        string inviterName = Log.SanitizeText(attempt.Invite.InviterName).Trim();
        return new JoinHandle(reply, networkName, inviterName, attempt.Completion.Task, () => Cancel(attempt), () => attempt.UsedReplyCode);
    }

    public void Tick(long now)
    {
        if (_attempts.Count == 0)
        {
            return;
        }

        Span<IPv4Endpoint> candidateBuf = stackalloc IPv4Endpoint[10];
        for (int i = _attempts.Count - 1; i >= 0; i--)
        {
            JoinAttempt attempt = _attempts[i];
            if (attempt.Completion.Task.IsCompleted)
            {
                _attempts.RemoveAt(i);
                attempt.ZeroSecret();
                ctx.RefreshTagIndex();
                continue;
            }

            if (now > attempt.Deadline)
            {
                Fail(attempt, CoreStrings.Join_TimedOut);
                continue;
            }

            if (attempt.Inviter.Current is null)
            {
                attempt.ConnectedWithoutWelcomeSince = 0;
                if (now >= attempt.NextAttempt)
                {
                    attempt.NextAttempt = now + ctx.Timings.JoinRetryMs;
                    int count = attempt.Inviter.Paths.FillCandidates(candidateBuf);
                    ctx.Handshakes.Initiate(attempt.Inviter, attempt.Invite.Secret, attempt.Invite.InviteId, candidateBuf[..count], relay: null);
                }
            }
            else
            {
                if (attempt.ConnectedWithoutWelcomeSince == 0)
                {
                    attempt.ConnectedWithoutWelcomeSince = now;
                }

                if (now >= attempt.NextAttempt)
                {
                    attempt.NextAttempt = now + ctx.Timings.JoinRetryMs;
                    int retryHandshakeAfterMs = Math.Max(3_000, ctx.Timings.JoinRetryMs * 5);
                    if (!attempt.Inviter.IsAlive(now, ctx.Timings.SessionTimeoutMs) ||
                        now - attempt.ConnectedWithoutWelcomeSince >= retryHandshakeAfterMs)
                    {
                        attempt.ConnectedWithoutWelcomeSince = now;
                        int count = attempt.Inviter.Paths.FillCandidates(candidateBuf);
                        ctx.Handshakes.Initiate(attempt.Inviter, attempt.Invite.Secret, attempt.Invite.InviteId, candidateBuf[..count], relay: null);
                    }
                    else
                    {
                        ctx.Connections.SendPing(attempt.Inviter, now);
                    }
                }
            }

            if (now >= attempt.NextStunRefresh)
            {
                attempt.NextStunRefresh = now + ctx.Timings.StunKeepaliveMs;
                ctx.Candidates.RefreshStunInBackground();
            }
        }
    }

    /// <summary>The inviter's authenticated punch packets show its real address, which matters when its router changes ports.</summary>
    public void OnPunch(ulong tag, NodeId sender, IPv4Endpoint from)
    {
        long now = MeshContext.Now;
        foreach (JoinAttempt attempt in _attempts)
        {
            if (attempt.Invite.InviteId == tag &&
                attempt.Invite.InviterId == sender &&
                attempt.Inviter.Paths.AddHint(from) &&
                now - attempt.LastPunchResetAt >= ctx.Timings.JoinRetryMs)
            {
                attempt.LastPunchResetAt = now;
                attempt.NextAttempt = now;
            }
        }
    }

    /// <summary>The inviter handed us the network key and our address. Under the lock.</summary>
    public void OnJoinMethod(Peer from, ReadOnlySpan<byte> body)
    {
        if (ControlMessages.TryReadJoinMethod(body, out bool usedReplyCode) && _attempts.Find(a => a.Inviter == from) is { } attempt)
        {
            attempt.UsedReplyCode = usedReplyCode;
        }
    }

    public void OnWelcome(Peer from, ReadOnlySpan<byte> body)
    {
        if (!ControlMessages.TryReadWelcome(body, out WelcomeMessage welcome))
        {
            return;
        }

        try
        {
            if (welcome.NetworkId != from.Network.Id)
            {
                return;
            }

            MeshNetwork network = from.Network;
            if (!network.IsJoining)
            {
                // Already joined: acknowledge duplicate Welcome retries from the inviter without re-triggering state.
                SendWelcomeAck(from);
                return;
            }

            JoinAttempt? attempt = _attempts.Find(a => a.Inviter == from && a.Network == network);
            if (attempt is null)
            {
                return;
            }

            if (welcome.Psk.Length != ControlMessages.PskSize ||
                !IPv4.IsValidChainMailSubnet(welcome.SubnetBase) ||
                !IPv4.IsValidHostInSubnet(welcome.AssignedIp, welcome.SubnetBase))
            {
                Fail(attempt, CoreStrings.Join_BadAddress);
                return;
            }

            if (ctx.Networks.Values.Any(n => n != network && n.SubnetBase == welcome.SubnetBase) || ctx.PausedNetworks.Values.Any(n => n.SubnetBase == welcome.SubnetBase))
            {
                Fail(attempt, CoreStrings.Join_RangeInUse);
                return;
            }

            // A local network inside the range would take traffic meant for members there: refuse.
            // A wider one (such as 10.0.0.0/8) loses to ChainMail's more specific route: allow, and say so.
            foreach (LocalNetwork local in attempt.LocalNetworks)
            {
                if (local.IsInside(welcome.SubnetBase, 16))
                {
                    Fail(attempt, Loc.F(CoreStrings.Join_RangeConflict, local, local.Adapter));
                    return;
                }
            }

            foreach (LocalNetwork local in attempt.LocalNetworks)
            {
                if (local.Overlaps(welcome.SubnetBase, 16))
                {
                    Diagnostics.SeenNames.Add(local.Adapter);
                    ctx.Log.Warn(Loc.F(CoreStrings.Join_RangeOverlapsWide, IPv4.Format(welcome.SubnetBase) + "/16", local, local.Adapter));
                    break;
                }
            }

            string cleanName = Log.SanitizeText(welcome.NetworkName).Trim();
            network.SetPsk(welcome.Psk);
            network.SubnetBase = welcome.SubnetBase;
            network.MyIp = welcome.AssignedIp;
            if (cleanName.Length > 0)
            {
                network.Name = cleanName.Length > 64 ? cleanName[..64] : cleanName;
            }

            network.Self = new MemberRecord
            {
                Id = ctx.Me,
                StaticKey = ctx.Identity.PublicKey,
                Name = ctx.DisplayName,
                VirtualIp = welcome.AssignedIp,
                Version = MemberVersions.Next(0),
                Candidates = ctx.Candidates.GetCurrent(),
            }.Sign(ctx.Identity, network.Id);

            network.IsJoining = false;
            network.JoinedVia = from.Id;
            _attempts.Remove(attempt);
            attempt.ZeroSecret();

            ctx.ApplyAdapterAddress(network);
            ctx.TopologyChanged(tagKeysChanged: true);
            ctx.Log.Info(Loc.F(CoreStrings.Join_Done, network.Name, IPv4.Format(network.MyIp)));

            SendWelcomeAck(from);
            ctx.Gossip.SendRoster(from);
            ctx.Gossip.MarkNeighborsChanged();
            from.NextPingAt = MeshContext.Now;
            ctx.Paths.OnPeerConnected(from, MeshContext.Now);

            attempt.Completion.TrySetResult(network.Id);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(welcome.Psk);
        }
    }

    public void CancelFor(MeshNetwork network)
    {
        foreach (JoinAttempt attempt in _attempts.Where(a => a.Network == network).ToList())
        {
            Fail(attempt, "Cancelled.");
        }
    }

    public void Dispose()
    {
        foreach (JoinAttempt attempt in _attempts)
        {
            attempt.ZeroSecret();
        }

        _attempts.Clear();
    }

    private void SendWelcomeAck(Peer peer)
    {
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteKindOnly(buffer, MessageKind.WelcomeAck);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    private JoinAttempt StartAttempt(InviteCode invite, IReadOnlyList<LocalNetwork> localNetworks)
    {
        long now = MeshContext.Now;
        string cleanNetworkName = Log.SanitizeText(invite.NetworkName).Trim();
        if (cleanNetworkName.Length == 0)
        {
            cleanNetworkName = "Network";
        }
        else if (cleanNetworkName.Length > 64)
        {
            cleanNetworkName = cleanNetworkName[..64];
        }

        string cleanInviterName = Log.SanitizeText(invite.InviterName).Trim();
        IPv4Endpoint[] validCandidates = ctx.FilterValidCandidates(invite.Candidates);

        var network = new MeshNetwork(invite.NetworkId, cleanNetworkName) { IsJoining = true };
        network.Self = new MemberRecord { Id = ctx.Me, StaticKey = ctx.Identity.PublicKey, Name = ctx.DisplayName, VirtualIp = 0, Version = 0 };
        ctx.Networks[network.Id] = network;

        var record = new MemberRecord
        {
            Id = invite.InviterId,
            StaticKey = invite.InviterStaticKey,
            Name = cleanInviterName,
            VirtualIp = 0,
            Version = 0,
            Candidates = validCandidates.Take(MemberRecord.MaxCandidates).ToArray(),
        };
        var inviter = new Peer(network, record, now);
        inviter.Paths.AddHints(validCandidates);
        network.Peers[inviter.Id] = inviter;

        long expiresIn = (long)(invite.ExpiresAt - DateTimeOffset.UtcNow).TotalMilliseconds;
        var attempt = new JoinAttempt
        {
            Invite = invite,
            Network = network,
            Inviter = inviter,
            LocalNetworks = localNetworks,
            Deadline = now + Math.Clamp(expiresIn, 60_000, 30 * 60_000),
            NextAttempt = now,
            NextStunRefresh = now + ctx.Timings.StunKeepaliveMs,
        };
        _attempts.Add(attempt);
        ctx.TopologyChanged(tagKeysChanged: true);
        ctx.Log.Info(Loc.F(CoreStrings.Join_Reaching, cleanNetworkName, cleanInviterName.Length > 0 ? cleanInviterName : invite.InviterId.ToShortString(), string.Join(", ", validCandidates)));
        return attempt;
    }

    private void Cancel(JoinAttempt attempt)
    {
        lock (ctx.Sync)
        {
            Fail(attempt, "Cancelled.");
        }
    }

    private void Fail(JoinAttempt attempt, string reason)
    {
        _attempts.Remove(attempt);
        attempt.ZeroSecret();
        if (!attempt.Completion.TrySetException(new InvalidOperationException(reason)))
        {
            ctx.RefreshTagIndex();
            return;
        }

        ctx.Log.Warn(Loc.F(CoreStrings.Join_Failed, Log.SanitizeText(attempt.Invite.NetworkName), reason));
        if (attempt.Network.IsJoining && !_attempts.Any(a => a.Network == attempt.Network))
        {
            long now = MeshContext.Now;
            foreach (Peer peer in attempt.Network.Peers.Values)
            {
                ctx.Handshakes.CancelFor(peer);
                peer.DropSessions(ctx.Sessions, now);
            }

            attempt.Network.ZeroPsk();
            ctx.Networks.Remove(attempt.Network.Id);
            ctx.TopologyChanged(tagKeysChanged: true);
        }
        else
        {
            ctx.RefreshTagIndex();
        }
    }
}
