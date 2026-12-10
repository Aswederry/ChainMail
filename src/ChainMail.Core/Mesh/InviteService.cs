using ChainMail.Core.Resources;
using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>An invite this node handed out and is waiting on.</summary>
internal sealed class PendingInvite
{
    public required ulong InviteId { get; init; }
    public required byte[] Secret { get; init; }
    public required MeshNetwork Network { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
    public IPv4Endpoint[] JoinerCandidates { get; set; } = [];
    public string? JoinerName { get; set; }
    public NodeId? ExpectedJoinerId { get; set; }
    public NodeId? UsedBy { get; set; }
    public long PunchUntil { get; set; }
    public long NextPunch { get; set; }
    public long NextStunRefresh { get; set; }

    public bool IsExpired => DateTimeOffset.UtcNow > ExpiresAt;

    public void ZeroSecret() => CryptographicOperations.ZeroMemory(Secret);
}

/// <summary>
/// Inviter side of joining: creates invite codes, verifies and pins the joiner's authenticated
/// reply code, punches toward them, admits them when their handshake (keyed with the one-time
/// secret) arrives, and hands over the network key in a welcome message once the session confirms.
/// </summary>
internal sealed class InviteService(MeshContext ctx) : IDisposable
{
    private readonly Dictionary<ulong, PendingInvite> _invites = new();

    public int ActiveCount
    {
        get
        {
            int count = 0;
            foreach (PendingInvite invite in _invites.Values)
            {
                if (!invite.IsExpired && invite.UsedBy is null)
                {
                    count++;
                }
            }

            return count;
        }
    }

    public void AppendTagKeys(Dictionary<ulong, TagKeyEntry> index)
    {
        foreach (PendingInvite invite in _invites.Values)
        {
            if (!invite.IsExpired && invite.Secret.Length == InviteCode.SecretSize)
            {
                index[invite.InviteId] = new TagKeyEntry(
                    invite.InviteId,
                    (byte[])invite.Secret.Clone(),
                    invite.Network.Id,
                    TagKeyKind.OutgoingInvite);
            }
        }
    }

    public async Task<string> CreateInviteAsync(NetworkId networkId, CancellationToken cancellationToken)
    {
        lock (ctx.Sync)
        {
            if (ctx.PausedNetworks.ContainsKey(networkId))
            {
                throw new InvalidOperationException(CoreStrings.Invite_NetworkOff);
            }

            if (!ctx.Networks.TryGetValue(networkId, out MeshNetwork? network) || network.IsJoining)
            {
                throw new InvalidOperationException(CoreStrings.Invite_NotMember);
            }

            if (!MayInvite(network))
            {
                throw new InvalidOperationException(CoreStrings.Invite_AdminsOnly);
            }
        }

        IPv4Endpoint[] candidates = await ctx.Candidates.GatherForInviteAsync(cancellationToken).ConfigureAwait(false);

        lock (ctx.Sync)
        {
            if (!ctx.Networks.TryGetValue(networkId, out MeshNetwork? network) || network.IsJoining)
            {
                throw new InvalidOperationException(CoreStrings.Invite_Left);
            }

            if (!MayInvite(network))
            {
                throw new InvalidOperationException(CoreStrings.Invite_AdminsOnly); // the rule changed meanwhile
            }

            Span<byte> idBytes = stackalloc byte[8];
            ulong inviteId;
            do
            {
                RandomNumberGenerator.Fill(idBytes);
                inviteId = BinaryPrimitives.ReadUInt64LittleEndian(idBytes) | 1;
            }
            while (_invites.ContainsKey(inviteId) || ctx.FindNetworkByPskTag(inviteId) is not null);

            long now = MeshContext.Now;
            var invite = new PendingInvite
            {
                InviteId = inviteId,
                Secret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize),
                Network = network,
                ExpiresAt = DateTimeOffset.UtcNow + ctx.Timings.InviteLifetime,
                NextStunRefresh = now + ctx.Timings.StunKeepaliveMs,
            };
            _invites[invite.InviteId] = invite;
            ctx.RefreshTagIndex();

            if (candidates.Length == 0)
            {
                ctx.Log.Warn(CoreStrings.Invite_NoAddresses);
            }
            else if (!candidates.Any(c => !c.IsPrivate))
            {
                ctx.Log.Warn(CoreStrings.Invite_LocalOnly);
            }

            ctx.Log.Info(Loc.F(CoreStrings.Invite_Created, network.Name, (int)ctx.Timings.InviteLifetime.TotalMinutes));
            return new InviteCode
            {
                NetworkId = network.Id,
                NetworkName = network.Name,
                InviteId = invite.InviteId,
                Secret = invite.Secret,
                InviterStaticKey = ctx.Identity.PublicKey,
                InviterName = ctx.DisplayName,
                ExpiresAt = invite.ExpiresAt,
                Candidates = candidates,
            }.Encode();
        }
    }

    private readonly Dictionary<ulong, (NetworkId NetworkId, InviteResult Result)> _results = new();

    /// <summary>How a used invite ended, once the new member has confirmed. Under the lock.</summary>
    public InviteResult? ResultFor(ulong inviteId)
    {
        if (!_results.TryGetValue(inviteId, out (NetworkId NetworkId, InviteResult Result) entry))
        {
            return null;
        }

        // The name arrives with the member's signed record, which can come after the welcome is confirmed.
        return ctx.Networks.TryGetValue(entry.NetworkId, out MeshNetwork? network) &&
               network.Peers.TryGetValue(entry.Result.Member, out Peer? peer)
            ? entry.Result with { Name = peer.DisplayName, Address = peer.VirtualIpText, HasName = peer.Record.IsSigned }
            : entry.Result;
    }

    /// <summary>The joiner's reply code was pasted: verify HMAC, pin joiner identity, and start punching.</summary>
    public string AcceptReply(string replyText) => AcceptReply(replyText, out _);

    /// <summary>The joiner's reply code was pasted: verify HMAC, pin joiner identity, and start punching.</summary>
    public string AcceptReply(string replyText, out NodeId joinerId)
    {
        if (!ReplyCode.TryPeekInviteId(replyText, out ulong inviteId))
        {
            throw new FormatException(CoreStrings.Invite_NotReply);
        }

        lock (ctx.Sync)
        {
            if (!_invites.TryGetValue(inviteId, out PendingInvite? invite) || invite.IsExpired)
            {
                throw new InvalidOperationException(CoreStrings.Invite_NoOpenInvite);
            }

            if (invite.UsedBy is not null)
            {
                throw new InvalidOperationException(CoreStrings.Invite_Used);
            }

            if (!MayInvite(invite.Network))
            {
                throw new InvalidOperationException(CoreStrings.Invite_AdminsOnly); // made before the rule changed
            }

            ReplyCode reply = ReplyCode.Decode(replyText, invite.Secret);
            if (reply.InviteId != invite.InviteId || reply.JoinerId == ctx.Me)
            {
                throw new FormatException(CoreStrings.Code_ReplyMismatch);
            }

            if (invite.Network.IsRemoved(reply.JoinerId))
            {
                // Inviting someone who was removed lets them back in, which only admins may do.
                if (!invite.Network.IsAdmin(ctx.Me))
                {
                    throw new InvalidOperationException(CoreStrings.Invite_RemovedMember);
                }

                NodeId returning = reply.JoinerId;
                ctx.Policies.Change(invite.Network, p => p with { Removed = p.Removed.Where(r => r != returning).ToArray() });
            }

            IPv4Endpoint[] validCandidates = ctx.FilterValidCandidates(reply.Candidates);
            string cleanName = Log.SanitizeText(reply.JoinerName).Trim();
            long now = MeshContext.Now;
            invite.ExpectedJoinerId = reply.JoinerId;
            invite.JoinerCandidates = validCandidates;
            invite.JoinerName = cleanName;
            invite.PunchUntil = now + ctx.Timings.InvitePunchDurationMs;
            invite.NextPunch = now;
            Punch(invite);
            SeenNames.Add(cleanName);
            ctx.Log.Info(Loc.F(CoreStrings.Invite_Connecting, invite.Network.Name, cleanName.Length > 0 ? cleanName : reply.JoinerId.ToShortString(), string.Join(", ", validCandidates)));
            joinerId = reply.JoinerId;
            return cleanName;
        }
    }

    public PendingInvite? FindByTag(ulong tag) =>
        _invites.TryGetValue(tag, out PendingInvite? invite) && !invite.IsExpired ? invite : null;

    /// <summary>Whether this computer may invite people into the network under its current rule.</summary>
    private bool MayInvite(MeshNetwork network) => network.Policy is not { InvitesAdminsOnly: true } || network.IsAdmin(ctx.Me);

    /// <summary>A valid invite handshake arrived: make (or find) the joiner's member entry. Under the lock.</summary>
    public Peer? AdmitJoiner(PendingInvite invite, byte[] joinerStatic)
    {
        NodeId id = NodeId.FromPublicKey(joinerStatic);
        MeshNetwork network = invite.Network;
        if (id == ctx.Me || network.IsJoining || !ctx.Networks.ContainsKey(network.Id) || network.IsRemoved(id))
        {
            return null;
        }

        // An invite made before only admins could invite (or before this computer stopped being one) is void.
        if (!MayInvite(network) && !network.Peers.ContainsKey(id))
        {
            return null;
        }

        // If a reply code was accepted, only that authenticated joiner identity may redeem the invite.
        if (invite.ExpectedJoinerId is { } expected && expected != id)
        {
            return null;
        }

        // One person per invite (retries from the same person are fine).
        if (invite.UsedBy is { } used && used != id)
        {
            return null;
        }

        if (network.Peers.TryGetValue(id, out Peer? existing))
        {
            invite.UsedBy = id;
            return existing;
        }

        if (network.Peers.Count >= MeshNetwork.MaxPeers)
        {
            return null;
        }

        invite.UsedBy = id;
        network.Tombstones.Remove(id, out MemberRecord? oldTombstone);
        var record = new MemberRecord
        {
            Id = id,
            StaticKey = joinerStatic,
            Name = invite.JoinerName ?? "",
            VirtualIp = AddressAllocator.AllocateHost(network, id),
            Version = oldTombstone?.Version ?? 0, // provisional & unsigned; replaced when joiner's signed Self arrives
            Candidates = invite.JoinerCandidates.Take(MemberRecord.MaxCandidates).ToArray(),
        };
        var peer = new Peer(network, record, MeshContext.Now) { PriorTombstone = oldTombstone };
        network.Peers[id] = peer;
        ctx.TopologyChanged();
        return peer;
    }

    /// <summary>Marks a joiner as awaiting welcome delivery once its responder session confirms.</summary>
    public void OnJoinerAdmitted(PendingInvite invite, Peer peer, long now)
    {
        peer.WelcomePending = invite;
        peer.WelcomeAttempts = 0;
        peer.NextWelcomeAt = now;
    }

    /// <summary>Called once the joiner's first authenticated transport packet confirms the responder session.</summary>
    public void OnJoinerConfirmed(Peer peer)
    {
        if (peer.WelcomePending is not null && peer.Current is not null)
        {
            SendWelcome(peer, MeshContext.Now);
        }
    }

    public void OnWelcomeAck(Peer peer)
    {
        if (peer.WelcomePending is not { } invite)
        {
            return;
        }

        peer.WelcomePending = null;
        if (_results.Count >= 16)
        {
            _results.Clear();
        }

        _results[invite.InviteId] = (peer.Network.Id, new InviteResult(peer.Id, peer.DisplayName, peer.VirtualIpText, invite.ExpectedJoinerId is not null));
        RemoveInvite(invite.InviteId);
        ctx.Log.Info(Loc.F(CoreStrings.Invite_Joined, peer.Network.Name, Log.SanitizeText(peer.DisplayName), ctx.Describe(peer.Record.VirtualIp)));
        // Now that the joiner has exited IsJoining, send our full signed Roster and Neighbors immediately.
        ctx.Gossip.OnPeerConnected(peer);
        if (peer.Record.IsSigned)
        {
            ctx.Gossip.PushSingleRecord(peer.Network, peer.Record);
        }
    }

    public void RemoveForPeer(Peer peer)
    {
        if (peer.WelcomePending is not null)
        {
            peer.WelcomePending = null;
        }

        if (_invites.Count == 0)
        {
            return;
        }

        List<ulong>? toRemove = null;
        foreach (PendingInvite invite in _invites.Values)
        {
            if (invite.UsedBy == peer.Id || invite.ExpectedJoinerId == peer.Id)
            {
                (toRemove ??= []).Add(invite.InviteId);
            }
        }

        if (toRemove is not null)
        {
            for (int i = 0; i < toRemove.Count; i++)
            {
                if (_invites.Remove(toRemove[i], out PendingInvite? invite))
                {
                    invite.ZeroSecret();
                }
            }

            ctx.RefreshTagIndex();
        }
    }

    public void RemoveFor(MeshNetwork network)
    {
        if (_invites.Count == 0)
        {
            return;
        }

        List<ulong>? toRemove = null;
        foreach (PendingInvite invite in _invites.Values)
        {
            if (invite.Network == network)
            {
                (toRemove ??= []).Add(invite.InviteId);
            }
        }

        if (toRemove is not null)
        {
            for (int i = 0; i < toRemove.Count; i++)
            {
                if (_invites.Remove(toRemove[i], out PendingInvite? invite))
                {
                    invite.ZeroSecret();
                }
            }

            ctx.RefreshTagIndex();
        }
    }

    public void Tick(long now)
    {
        bool indexDirty = false;
        if (_invites.Count > 0)
        {
            List<ulong>? expiredInvites = null;
            foreach (PendingInvite invite in _invites.Values)
            {
                if (invite.IsExpired)
                {
                    (expiredInvites ??= []).Add(invite.InviteId);
                    continue;
                }

                if (invite.UsedBy is null && now < invite.PunchUntil && now >= invite.NextPunch)
                {
                    invite.NextPunch = now + ctx.Timings.InvitePunchIntervalMs;
                    Punch(invite);
                }

                // Keep our router's mapping (and so the address in the invite) alive while we wait.
                if (invite.UsedBy is null && now >= invite.NextStunRefresh)
                {
                    invite.NextStunRefresh = now + ctx.Timings.StunKeepaliveMs;
                    ctx.Candidates.RefreshStunInBackground();
                }
            }

            if (expiredInvites is not null)
            {
                for (int i = 0; i < expiredInvites.Count; i++)
                {
                    if (_invites.Remove(expiredInvites[i], out PendingInvite? invite))
                    {
                        invite.ZeroSecret();
                        indexDirty = true;
                    }
                }
            }
        }

        bool topologyDirty = false;
        foreach (MeshNetwork network in ctx.Networks.Values)
        {
            if (network.IsJoining)
            {
                continue;
            }

            List<Peer>? unconfirmedToRemove = null;
            foreach (Peer peer in network.Peers.Values)
            {
                if (peer.WelcomePending is not { } invite)
                {
                    continue;
                }

                if (invite.IsExpired || peer.WelcomeAttempts >= ctx.Timings.WelcomeMaxAttempts)
                {
                    ctx.Log.Warn(Loc.F(CoreStrings.Invite_NotConfirmed, network.Name, Log.SanitizeText(peer.DisplayName)));
                    peer.WelcomePending = null;
                    if (_invites.Remove(invite.InviteId))
                    {
                        invite.ZeroSecret();
                        indexDirty = true;
                    }

                    if (!peer.Record.IsSigned)
                    {
                        (unconfirmedToRemove ??= []).Add(peer);
                    }

                    continue;
                }

                if (peer.Current is not null && now >= peer.NextWelcomeAt)
                {
                    SendWelcome(peer, now);
                }
            }

            if (unconfirmedToRemove is not null)
            {
                for (int i = 0; i < unconfirmedToRemove.Count; i++)
                {
                    Peer peer = unconfirmedToRemove[i];
                    ctx.Handshakes.CancelFor(peer);
                    peer.DropSessions(ctx.Sessions, now);
                    network.Peers.Remove(peer.Id);
                    if (peer.PriorTombstone is { } prior)
                    {
                        network.Tombstones[peer.Id] = prior;
                    }

                    topologyDirty = true;
                }
            }
        }

        if (topologyDirty)
        {
            ctx.TopologyChanged(tagKeysChanged: indexDirty);
        }
        else if (indexDirty)
        {
            ctx.RefreshTagIndex();
        }
    }

    public void Dispose()
    {
        foreach (PendingInvite invite in _invites.Values)
        {
            invite.ZeroSecret();
        }

        _invites.Clear();
    }

    private void RemoveInvite(ulong inviteId)
    {
        if (_invites.Remove(inviteId, out PendingInvite? invite))
        {
            invite.ZeroSecret();
            ctx.RefreshTagIndex();
        }
    }

    private void SendWelcome(Peer peer, long now)
    {
        MeshNetwork network = peer.Network;
        Span<byte> method = stackalloc byte[2];
        int methodLength = ControlMessages.WriteJoinMethod(method, peer.WelcomePending?.ExpectedJoinerId is not null);
        ctx.Sender.Send(peer, method[..methodLength]);

        var welcome = new WelcomeMessage(network.Id, network.Name, network.Psk, network.SubnetBase, peer.Record.VirtualIp);
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteWelcome(buffer, welcome);
        try
        {
            ctx.Sender.Send(peer, buffer[..length]);
        }
        finally
        {
            Scratch.Zero(buffer[..length]);
        }

        peer.WelcomeAttempts++;
        peer.NextWelcomeAt = now + ctx.Timings.WelcomeRetryMs;
    }

    private void Punch(PendingInvite invite)
    {
        ctx.Connections.SendPunches(invite.InviteId, invite.Secret, invite.JoinerCandidates);
    }
}
