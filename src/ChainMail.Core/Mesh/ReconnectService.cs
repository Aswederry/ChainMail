using System.Security.Cryptography;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Resources;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Reconnect codes, for networks whose members can no longer find each other because their addresses
/// changed while they were apart. Making a code asks STUN for our public address and keeps our router's
/// mapping alive while the code is valid. Using one adds the sender's addresses to their member entry, sends
/// them punch packets (which open our router toward them and, if theirs lets it through, tell them where we
/// are) and retries the handshake at once. Any member may do either; nothing here admits anyone new.
/// </summary>
internal sealed class ReconnectService(MeshContext ctx)
{
    private MeshTimings T => ctx.Timings;

    /// <summary>Networks we've made a code for, and until when our mapping must be kept alive (node clock).</summary>
    private readonly Dictionary<NetworkId, long> _offers = new();

    private readonly List<Target> _targets = [];
    private long _nextStunRefresh;

    private sealed class Target
    {
        public required MeshNetwork Network { get; init; }
        public required NodeId PeerId { get; init; }
        public required byte[] Key { get; init; }
        public required ulong Tag { get; init; }
        public required IPv4Endpoint[] Endpoints { get; init; }
        public required long Until { get; init; }
        public required TaskCompletionSource<bool> Done { get; init; }

        /// <summary>Earlier attempts for the same member, which this one replaced: they end with its result.</summary>
        public List<TaskCompletionSource<bool>> Replaced { get; } = [];
        public long NextPunch { get; set; }
    }

    /// <summary>Makes a code that any other member of the network can use to reach this computer.</summary>
    public async Task<string> CreateCodeAsync(NetworkId networkId, CancellationToken cancellationToken)
    {
        lock (ctx.Sync)
        {
            RequireNetwork(networkId);
        }

        IPv4Endpoint[] candidates = await ctx.Candidates.GatherForInviteAsync(cancellationToken).ConfigureAwait(false);
        lock (ctx.Sync)
        {
            MeshNetwork network = RequireNetwork(networkId);
            _offers[networkId] = MeshContext.Now + (long)T.InviteLifetime.TotalMilliseconds;
            ctx.Log.Info(Loc.F(CoreStrings.Reconnect_Created, network.Name, (int)T.InviteLifetime.TotalMinutes));
            return Encode(network, network.Psk, candidates);
        }
    }

    /// <summary>Starts reaching the member who made <paramref name="text"/>; the handle carries our own code to send back.</summary>
    public async Task<ReconnectHandle> UseCodeAsync(string text, CancellationToken cancellationToken)
    {
        (NetworkId networkId, NodeId from) = ReconnectCode.PeekHeader(text);
        lock (ctx.Sync)
        {
            Check(networkId, from, text, out _, out _);
        }

        IPv4Endpoint[] ours = await ctx.Candidates.GatherForInviteAsync(cancellationToken).ConfigureAwait(false);
        lock (ctx.Sync)
        {
            ReconnectCode code = Check(networkId, from, text, out MeshNetwork network, out byte[] key);
            Peer peer = network.Peers[from];
            IPv4Endpoint[] endpoints = code.Candidates.Where(ctx.IsValidCandidate).Distinct().ToArray();
            peer.Paths.AddHints(endpoints);

            long now = MeshContext.Now;
            List<TaskCompletionSource<bool>> replaced = [];
            _targets.RemoveAll(t =>
            {
                bool same = t.Network == network && t.PeerId == from;
                if (same)
                {
                    replaced.Add(t.Done);
                    replaced.AddRange(t.Replaced);
                }

                return same;
            });

            var done = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            if (peer.IsAlive(now, T.SessionTimeoutMs))
            {
                done.TrySetResult(true);
                replaced.ForEach(static d => d.TrySetResult(true));
            }
            else
            {
                Target target;
                _targets.Add(target = new Target
                {
                    Network = network,
                    PeerId = from,
                    Key = key,
                    Tag = NetworkTagFor(network, key),
                    Endpoints = endpoints,
                    Until = now + T.ReconnectPunchDurationMs,
                    Done = done,
                });
                target.Replaced.AddRange(replaced);

                // Try at once and quickly, whichever side would normally wait for the other.
                peer.HandshakeAttempts = 0;
                peer.NextHandshakeAt = now;
                peer.DisconnectedAt = Math.Min(peer.DisconnectedAt, now - T.InitiateGraceMs);
                _nextStunRefresh = Math.Min(_nextStunRefresh, now + T.StunKeepaliveMs);
            }

            ctx.Log.Info(Loc.F(CoreStrings.Reconnect_Used, peer.Record.Name, network.Name));
            return new ReconnectHandle(network.Id, network.Name, from, peer.Record.Name, Encode(network, key, ours), done.Task, () => Cancel(done));
        }
    }

    public void Tick(long now)
    {
        bool keepMapping = false;
        List<NetworkId>? expired = null;
        foreach ((NetworkId id, long until) in _offers)
        {
            if (now >= until || !ctx.Networks.TryGetValue(id, out MeshNetwork? offered) || AllConnected(offered, now))
            {
                (expired ??= []).Add(id); // expired, gone, or everyone is back: no more STUN for it
            }
            else
            {
                keepMapping = true;
            }
        }

        if (expired is not null)
        {
            foreach (NetworkId id in expired)
            {
                _offers.Remove(id);
            }
        }

        for (int i = _targets.Count - 1; i >= 0; i--)
        {
            Target target = _targets[i];
            if (!ctx.Networks.TryGetValue(target.Network.Id, out MeshNetwork? network) || network != target.Network ||
                !network.Peers.TryGetValue(target.PeerId, out Peer? peer))
            {
                Finish(i, false);
                continue;
            }

            if (peer.IsAlive(now, T.SessionTimeoutMs))
            {
                Finish(i, true);
                continue;
            }

            if (now >= target.Until)
            {
                Finish(i, false);
                continue;
            }

            keepMapping = true;
            if (now >= target.NextPunch)
            {
                target.NextPunch = now + T.InvitePunchIntervalMs;
                ctx.Connections.SendPunches(target.Tag, target.Key, target.Endpoints);
            }
        }

        // The address in our code (or the one they'll see us punch from) only stays valid while our router
        // keeps the mapping, which STUN traffic refreshes.
        if (keepMapping && now >= _nextStunRefresh)
        {
            _nextStunRefresh = now + T.StunKeepaliveMs;
            ctx.Candidates.RefreshStunInBackground();
        }
    }

    private bool AllConnected(MeshNetwork network, long now)
    {
        foreach (Peer peer in network.PeerArray)
        {
            if (!peer.IsAlive(now, T.SessionTimeoutMs))
            {
                return false;
            }
        }

        return true;
    }

    private void Finish(int index, bool connected)
    {
        Target target = _targets[index];
        _targets.RemoveAt(index);
        target.Done.TrySetResult(connected);
        target.Replaced.ForEach(d => d.TrySetResult(connected));
        if (connected)
        {
            ctx.Log.Info(Loc.F(CoreStrings.Reconnect_Connected, target.Network.Peers.TryGetValue(target.PeerId, out Peer? peer) ? peer.Record.Name : "", target.Network.Name));
        }
    }

    private void Cancel(TaskCompletionSource<bool> done)
    {
        lock (ctx.Sync)
        {
            _targets.RemoveAll(t => t.Done == done);
        }

        done.TrySetCanceled();
    }

    private MeshNetwork RequireNetwork(NetworkId networkId)
    {
        if (ctx.PausedNetworks.TryGetValue(networkId, out MeshNetwork? paused))
        {
            throw new InvalidOperationException(Loc.F(CoreStrings.Reconnect_NetworkOff, paused.Name));
        }

        if (!ctx.Networks.TryGetValue(networkId, out MeshNetwork? network) || network.IsJoining || network.Psk.Length == 0)
        {
            throw new InvalidOperationException(CoreStrings.Reconnect_NotMember);
        }

        return network;
    }

    /// <summary>
    /// Verifies a code for a network we're in, from a member we know. A member who missed a key change
    /// signs with the key they still have, which is accepted only from members known when it was replaced.
    /// </summary>
    private ReconnectCode Check(NetworkId networkId, NodeId from, string text, out MeshNetwork network, out byte[] key)
    {
        network = RequireNetwork(networkId);
        if (from == ctx.Me)
        {
            throw new InvalidOperationException(CoreStrings.Reconnect_Own);
        }

        if (!network.Peers.ContainsKey(from) || network.IsRemoved(from))
        {
            throw new InvalidOperationException(Loc.F(CoreStrings.Reconnect_UnknownMember, network.Name));
        }

        byte[] senderKey = network.Peers[from].Record.StaticKey;
        ReconnectCode? code = TryDecode(text, network.Psk, senderKey);
        key = network.Psk;
        if (code is null && network.OldKeyMembers.Contains(from))
        {
            foreach ((byte[] oldKey, _) in network.OldKeys)
            {
                if ((code = TryDecode(text, oldKey, senderKey)) is not null)
                {
                    key = oldKey;
                    break;
                }
            }
        }

        if (code is null || code.NetworkId != networkId || code.From != from)
        {
            throw new InvalidOperationException(Loc.F(CoreStrings.Reconnect_KeyMismatch, network.Name));
        }

        DateTimeOffset utcNow = DateTimeOffset.UtcNow;
        if (code.IsExpired(utcNow))
        {
            throw new InvalidOperationException(CoreStrings.Reconnect_Expired);
        }

        // Codes are valid for InviteLifetime; one claiming much longer wasn't made by ChainMail.
        if (code.ExpiresAt > utcNow + T.InviteLifetime + MaxClockSkew)
        {
            throw new InvalidOperationException(Loc.F(CoreStrings.Reconnect_KeyMismatch, network.Name));
        }

        return code;
    }

    private static readonly TimeSpan MaxClockSkew = TimeSpan.FromMinutes(10);

    private static ReconnectCode? TryDecode(string text, byte[] key, byte[] senderKey)
    {
        try
        {
            return ReconnectCode.Decode(text, key, senderKey);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private string Encode(MeshNetwork network, byte[] key, IPv4Endpoint[] candidates)
    {
        if (candidates.Length == 0)
        {
            ctx.Log.Warn(CoreStrings.Invite_NoAddresses);
        }

        return new ReconnectCode
        {
            NetworkId = network.Id,
            From = ctx.Me,
            ExpiresAt = DateTimeOffset.UtcNow + T.InviteLifetime,
            Candidates = candidates,
        }.Encode(key, ctx.Identity);
    }

    /// <summary>The punch tag the other member checks against: our current key's, or that of the older key they still use.</summary>
    private static ulong NetworkTagFor(MeshNetwork network, byte[] key)
    {
        if (CryptographicOperations.FixedTimeEquals(key, network.Psk))
        {
            return network.PskTag;
        }

        foreach ((byte[] oldKey, ulong tag) in network.OldKeys)
        {
            if (oldKey == key)
            {
                return tag;
            }
        }

        return network.PskTag;
    }
}

/// <summary>A reconnect code being used: who it reaches, and our own code to send back if they can't be reached.</summary>
public sealed class ReconnectHandle
{
    private readonly Action _cancel;

    internal ReconnectHandle(NetworkId networkId, string networkName, NodeId memberId, string memberName, string replyCode, Task<bool> completion, Action cancel)
    {
        NetworkId = networkId;
        NetworkName = networkName;
        MemberId = memberId;
        MemberName = memberName;
        ReplyCode = replyCode;
        Completion = completion;
        _cancel = cancel;
    }

    public NetworkId NetworkId { get; }

    public string NetworkName { get; }

    public NodeId MemberId { get; }

    public string MemberName { get; }

    /// <summary>This computer's own reconnect code for the network, for the other member to paste if they can't be reached directly.</summary>
    public string ReplyCode { get; }

    /// <summary>True once connected to the member; false if they couldn't be reached in time.</summary>
    public Task<bool> Completion { get; }

    public void Cancel() => _cancel();
}
