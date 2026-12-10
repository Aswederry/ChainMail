using System.Security.Cryptography;
using ChainMail.Core.Resources;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Keeps each network's policy (owner, admins, removed members, invite rule) and spreads changes.
/// A new version is accepted only if it validly follows the current one; a member that falls behind
/// asks for the versions it missed. When two admins change the policy at the same moment, both pick
/// the same winner, and the loser makes its change again on top of it.
/// </summary>
internal sealed class PolicyService(MeshContext ctx) : IDisposable
{
    private const long RequestCooldownMs = 5_000;
    private const int MaxStashedKeys = 8;
    private const int MaxStashedKeysPerPeer = 2;

    private readonly Dictionary<NetworkId, PendingChange> _pending = new();
    private readonly Dictionary<NodeId, long> _lastRequestAt = new();
    private readonly List<(string Network, string By)> _removals = [];
    private readonly Dictionary<ulong, StashedKey> _stashedKeys = new();
    private readonly Dictionary<NetworkId, long> _lastKeyRequestAt = new();
    private readonly Dictionary<(NetworkId, NodeId), long> _answeredRequestAt = new();

    private readonly record struct StashedKey(byte[] Key, NodeId From, long Sequence);
    private long _stashSequence;

    /// <summary>Our own latest change, made again if a competing change with the same number wins.</summary>
    private sealed record PendingChange(ulong Version, byte[] Signature, Func<NetworkPolicy, NetworkPolicy> Change, byte[]? NewKey)
    {
        public void ZeroKey()
        {
            if (NewKey is not null)
            {
                CryptographicOperations.ZeroMemory(NewKey);
            }
        }
    }

    /// <summary>Networks this computer was removed from since the last call: (network name, removed by).</summary>
    public List<(string Network, string By)> TakeRemovals()
    {
        var taken = new List<(string, string)>(_removals);
        _removals.Clear();
        return taken;
    }

    /// <summary>The first policy of a network created here: we're its owner.</summary>
    public void StartOwned(MeshNetwork network, byte[] ownerNonce)
    {
        var first = new NetworkPolicy
        {
            Version = 1,
            OwnerKey = ctx.Identity.PublicKey.ToArray(),
            OwnerNonce = ownerNonce,
            KeyTag = network.PskTag,
        };
        network.AddPolicy(first.Sign(ctx.Identity, network.Id));
    }

    /// <summary>
    /// Makes a change and tells everyone. <paramref name="change"/> receives a copy of the current policy
    /// with the next version number. Throws if this computer may not make it. Call under the lock.
    /// </summary>
    /// <param name="newKey">A new network key, when the change sets its tag (a removal).</param>
    public void Change(MeshNetwork network, Func<NetworkPolicy, NetworkPolicy> change, byte[]? newKey = null)
    {
        NetworkPolicy current = network.Policy ?? FirstForOldNetwork(network);
        NetworkPolicy next = change(current with { Version = current.Version + 1 }).Sign(ctx.Identity, network.Id);
        if (!NetworkPolicy.MayFollow(current, next))
        {
            throw new InvalidOperationException(CoreStrings.Policy_NotAllowed);
        }

        if (_pending.TryGetValue(network.Id, out PendingChange? previousPending))
        {
            previousPending.ZeroKey();
        }

        _pending[network.Id] = new PendingChange(next.Version, next.Signature, change, newKey?.ToArray());
        Adopt(network, next, from: null, newKey);
    }

    public void SendTo(Peer peer)
    {
        if (!peer.Network.IsJoining && peer.Network.Policy is { } policy)
        {
            Send(peer, policy);
        }
    }

    public void OnPolicy(Peer from, ReadOnlySpan<byte> body)
    {
        MeshNetwork network = from.Network;
        if (network.IsJoining || !ControlMessages.TryReadPolicy(body, network.Id, out NetworkPolicy? next))
        {
            return;
        }

        NetworkPolicy? current = network.Policy;
        if (current is null)
        {
            // The first policy we see: from the owner (reading it proved the owner created the network), or
            // from the member who let us in. A policy without an owner could come from any member, so a
            // newcomer takes it only from its inviter; members from before 0.4 had no inviter recorded,
            // and there every member was an admin.
            bool trusted = next.HasOwner
                ? next.Signer == next.Owner || from.Id == network.JoinedVia
                : from.Id == network.JoinedVia || (network.JoinedVia == default && network.Peers.ContainsKey(next.Signer));
            if (trusted)
            {
                Adopt(network, next, from);
            }

            return;
        }

        if (next.HasOwner != current.HasOwner)
        {
            // Only the network's creator can prove ownership, so an owner's policy replaces policies without one.
            if (next.HasOwner && next.Signer == next.Owner)
            {
                network.ForgetPolicies();
                Adopt(network, next, from);
            }

            return;
        }

        if (current.SameAs(next, network.Id) || RollsBackKey(network, current, next))
        {
            return;
        }

        if (next.Version == current.Version + 1)
        {
            if (NetworkPolicy.MayFollow(current, next))
            {
                Adopt(network, next, from);
            }

            return;
        }

        if (next.Version > current.Version + 1)
        {
            // The owner can be believed outright; anyone else needs the versions in between.
            if (NetworkPolicy.MayReplace(current, next))
            {
                Adopt(network, next, from);
            }
            else
            {
                Request(from, current.Version);
            }

            return;
        }

        if (next.Version == current.Version)
        {
            // Two changes with the same number: the lower hash wins everywhere.
            // For pre-0.4 ownerless v1 policies there is no v0 in history; accept a competing v1 from any member.
            NetworkPolicy? previous = network.PolicyAt(current.Version - 1);
            bool validTie = previous is not null
                ? NetworkPolicy.MayFollow(previous, next)
                : current.Version == 1 && !current.HasOwner && !next.HasOwner &&
                  NetworkPolicy.IsWellFormed(next) &&
                  (next.Signer == ctx.Me || (network.Peers.ContainsKey(next.Signer) && !network.IsRemoved(next.Signer)));
            if (validTie &&
                next.Hash(network.Id).AsSpan().SequenceCompareTo(current.Hash(network.Id)) < 0)
            {
                Adopt(network, next, from);
                RedoLostChange(network);
            }
            else
            {
                Send(from, current);
            }

            return;
        }

        Send(from, current); // they're behind
    }

    /// <summary>A key change back to a retired key, which removed members may know.</summary>
    private static bool RollsBackKey(MeshNetwork network, NetworkPolicy current, NetworkPolicy next) =>
        next.KeyEpoch > current.KeyEpoch && network.OldKeyByTag(next.KeyTag) is not null;

    public void OnPolicyRequest(Peer from, ReadOnlySpan<byte> body)
    {
        if (from.Network.IsJoining || from.Network.IsRemoved(from.Id) || !ControlMessages.TryReadPolicyRequest(body, out ulong have))
        {
            return;
        }

        // Answering sends a lot for a little: at most once per member per cooldown.
        long now = MeshContext.Now;
        var peerKey = (from.Network.Id, from.Id);
        if (_answeredRequestAt.TryGetValue(peerKey, out long last) && now - last < RequestCooldownMs)
        {
            return;
        }

        if (_answeredRequestAt.Count > 1024)
        {
            _answeredRequestAt.Clear();
        }

        _answeredRequestAt[peerKey] = now;

        foreach (NetworkPolicy policy in from.Network.PolicyHistory)
        {
            if (policy.Version > have)
            {
                Send(from, policy);
            }
        }
    }

    /// <summary>A network from before 0.4 gets its first policy: everyone known becomes an admin.</summary>
    private NetworkPolicy FirstForOldNetwork(MeshNetwork network)
    {
        NodeId[] admins = network.Peers.Values
            .Where(p => !p.Record.HasLeft)
            .Select(p => p.Id)
            .Prepend(ctx.Me)
            .Take(NetworkPolicy.MaxAdmins)
            .ToArray();
        return new NetworkPolicy { Version = 0, Admins = admins, KeyTag = network.PskTag };
    }

    private void Adopt(MeshNetwork network, NetworkPolicy next, Peer? from, byte[]? newKey = null)
    {
        NetworkPolicy? previous = network.PolicyAt(next.Version - 1) ?? network.Policy;
        network.AddPolicy(next);
        ctx.MarkDirty();
        LogChanges(network, previous, next);

        foreach (Peer peer in network.Peers.Values)
        {
            if (peer != from)
            {
                Send(peer, next, onlyIfAlive: true);
            }
        }

        if (next.IsRemoved(ctx.Me))
        {
            string by = NameOf(network, next.Signer);
            ctx.Log.Warn(Loc.F(CoreStrings.Policy_YouWereRemoved, network.Name, by));
            _removals.Add((network.Name, by));
            if (_pending.Remove(network.Id, out PendingChange? dropped))
            {
                dropped.ZeroKey();
            }

            ctx.DropNetwork(network);
            return;
        }

        long now = MeshContext.Now;
        foreach (Peer peer in network.Peers.Values.Where(p => next.IsRemoved(p.Id)).ToList())
        {
            ctx.Gossip.RemoveRemovedMember(network, peer, now);
        }

        bool keyChanged;
        if (newKey is not null)
        {
            network.ChangeKey(newKey, MembersOf(network));
            keyChanged = true;
        }
        else
        {
            keyChanged = EnsureKey(network, next, from);
        }

        ctx.TopologyChanged(tagKeysChanged: true);
        if (keyChanged)
        {
            AfterKeyChange(network, now);
        }
    }

    /// <summary>Sends the current key to a member (inside its encrypted session), if it's in good standing.</summary>
    public void SendKey(Peer peer)
    {
        MeshNetwork network = peer.Network;
        if (network.IsJoining || network.IsRemoved(peer.Id) || network.Psk.Length != ControlMessages.PskSize ||
            network.Policy is not { } policy || policy.KeyTag != network.PskTag)
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteKeyUpdate(buffer, network.PskTag, network.Psk);
        ctx.Sender.Send(peer, buffer[..length]);
        System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer[..length]);
    }

    public void OnKeyRequest(Peer from, ReadOnlySpan<byte> body)
    {
        if (ControlMessages.TryReadKeyRequest(body, out ulong tag) && tag == from.Network.PskTag && from.Record.IsSigned)
        {
            SendKey(from);
        }
    }

    public void OnKeyUpdate(Peer from, ReadOnlySpan<byte> body)
    {
        MeshNetwork network = from.Network;
        if (network.IsJoining || network.IsRemoved(from.Id) ||
            !ControlMessages.TryReadKeyUpdate(body, out ulong tag, out ReadOnlySpan<byte> psk) ||
            MeshNetwork.ComputeTag(psk) != tag || tag == network.PskTag)
        {
            return;
        }

        if (network.Policy?.KeyTag != tag)
        {
            // The policy naming this key hasn't arrived yet.
            // Cap per-peer entries and evict only the single oldest entry so a flood can't wipe legitimate keys.
            if (_stashedKeys.TryGetValue(tag, out StashedKey existing))
            {
                CryptographicOperations.ZeroMemory(existing.Key);
            }
            else
            {
                int fromPeerCount = 0;
                ulong oldestFromPeer = 0;
                long oldestFromPeerSeq = long.MaxValue;
                foreach (KeyValuePair<ulong, StashedKey> kv in _stashedKeys)
                {
                    if (kv.Value.From == from.Id)
                    {
                        fromPeerCount++;
                        if (kv.Value.Sequence < oldestFromPeerSeq)
                        {
                            oldestFromPeerSeq = kv.Value.Sequence;
                            oldestFromPeer = kv.Key;
                        }
                    }
                }

                if (fromPeerCount >= MaxStashedKeysPerPeer && _stashedKeys.Remove(oldestFromPeer, out StashedKey evictedPeerKey))
                {
                    CryptographicOperations.ZeroMemory(evictedPeerKey.Key);
                }
                else if (_stashedKeys.Count >= MaxStashedKeys)
                {
                    ulong oldestTag = 0;
                    long oldestSeq = long.MaxValue;
                    foreach (KeyValuePair<ulong, StashedKey> kv in _stashedKeys)
                    {
                        if (kv.Value.Sequence < oldestSeq)
                        {
                            oldestSeq = kv.Value.Sequence;
                            oldestTag = kv.Key;
                        }
                    }

                    if (_stashedKeys.Remove(oldestTag, out StashedKey evictedOldest))
                    {
                        CryptographicOperations.ZeroMemory(evictedOldest.Key);
                    }
                }
            }

            _stashedKeys[tag] = new StashedKey(psk.ToArray(), from.Id, ++_stashSequence);
            return;
        }

        network.ChangeKey(psk, MembersOf(network));
        ctx.TopologyChanged(tagKeysChanged: true);
        ctx.MarkDirty();
        AfterKeyChange(network, MeshContext.Now);
    }

    /// <summary>Makes the key the policy names current, if we have it; otherwise asks for it. Returns whether the key changed.</summary>
    private bool EnsureKey(MeshNetwork network, NetworkPolicy policy, Peer? from)
    {
        if (policy.KeyTag == 0 || policy.KeyTag == network.PskTag)
        {
            return false;
        }

        if (network.OldKeyByTag(policy.KeyTag) is { } earlier)
        {
            network.ChangeKey(earlier, MembersOf(network));
            return true;
        }

        if (_stashedKeys.Remove(policy.KeyTag, out StashedKey stashed))
        {
            network.ChangeKey(stashed.Key, MembersOf(network));
            CryptographicOperations.ZeroMemory(stashed.Key);
            return true;
        }

        long now = MeshContext.Now;
        if (_lastKeyRequestAt.TryGetValue(network.Id, out long last) && now - last < RequestCooldownMs)
        {
            return false;
        }

        _lastKeyRequestAt[network.Id] = now;
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteKeyRequest(buffer, policy.KeyTag);
        foreach (Peer peer in network.Peers.Values)
        {
            if ((from is null || peer == from) && peer.IsAlive(now, ctx.Timings.SessionTimeoutMs))
            {
                ctx.Sender.Send(peer, buffer[..length]);
            }
        }

        return false;
    }

    /// <summary>
    /// After a key change: hand the key to everyone connected, and disconnect members whose ChainMail
    /// can't receive it (they reconnect once updated).
    /// </summary>
    private void AfterKeyChange(MeshNetwork network, long now)
    {
        ctx.Log.Info(Loc.F(CoreStrings.Key_Changed, network.Name));
        foreach (Peer peer in network.Peers.Values.ToList())
        {
            if (!peer.IsAlive(now, ctx.Timings.SessionTimeoutMs))
            {
                continue;
            }

            peer.SessionOnOldKey = true; // its session predates the new key
            if (!ctx.Connections.CutOffIfKeyless(peer, now))
            {
                SendKey(peer);
            }
        }
    }

    /// <summary>Members who may reconnect with an earlier key: everyone known, minus the removed.</summary>
    private static IEnumerable<NodeId> MembersOf(MeshNetwork network) =>
        network.Peers.Keys.Where(id => !network.IsRemoved(id)).ToList();

    public void Dispose()
    {
        ForgetStashedKeys();
        foreach (PendingChange pending in _pending.Values)
        {
            pending.ZeroKey();
        }

        _pending.Clear();
    }

    private void ForgetStashedKeys()
    {
        foreach (StashedKey entry in _stashedKeys.Values)
        {
            CryptographicOperations.ZeroMemory(entry.Key);
        }

        _stashedKeys.Clear();
    }

    private void RedoLostChange(MeshNetwork network)
    {
        if (!_pending.TryGetValue(network.Id, out PendingChange? pending))
        {
            return;
        }

        NetworkPolicy? kept = network.PolicyAt(pending.Version);
        if (kept is not null && kept.Signature.AsSpan().SequenceEqual(pending.Signature))
        {
            return; // ours won
        }

        _pending.Remove(network.Id);
        try
        {
            Change(network, pending.Change, pending.NewKey);
        }
        catch (InvalidOperationException ex)
        {
            ctx.Log.Warn(ex.Message); // no longer allowed after the other change
        }
        finally
        {
            pending.ZeroKey();
        }
    }

    private void LogChanges(MeshNetwork network, NetworkPolicy? previous, NetworkPolicy next)
    {
        if (previous is null)
        {
            return;
        }

        string by = NameOf(network, next.Signer);
        foreach (NodeId id in next.Removed.Where(r => !previous.IsRemoved(r)))
        {
            ctx.Log.Info(Loc.F(CoreStrings.Policy_MemberRemoved, network.Name, by, NameOf(network, id)));
        }

        foreach (NodeId id in next.Admins.Where(a => previous.RoleOf(a) == MemberRole.Member))
        {
            ctx.Log.Info(Loc.F(CoreStrings.Policy_AdminAdded, network.Name, by, NameOf(network, id)));
        }

        foreach (NodeId id in previous.Admins.Where(a => next.RoleOf(a) == MemberRole.Member && !next.IsRemoved(a)))
        {
            ctx.Log.Info(Loc.F(CoreStrings.Policy_AdminDropped, network.Name, by, NameOf(network, id)));
        }

        if (next.InvitesAdminsOnly != previous.InvitesAdminsOnly)
        {
            ctx.Log.Info(Loc.F(next.InvitesAdminsOnly ? CoreStrings.Policy_InvitesAdminsOnly : CoreStrings.Policy_InvitesEveryone, network.Name, by));
        }
    }

    private string NameOf(MeshNetwork network, NodeId id) =>
        id == ctx.Me ? ctx.DisplayName
        : network.Peers.TryGetValue(id, out Peer? peer) ? Log.SanitizeText(peer.DisplayName)
        : id.ToShortString();

    private void Request(Peer from, ulong have)
    {
        long now = MeshContext.Now;
        if (_lastRequestAt.TryGetValue(from.Id, out long last) && now - last < RequestCooldownMs)
        {
            return;
        }

        if (_lastRequestAt.Count > 512)
        {
            _lastRequestAt.Clear();
        }

        _lastRequestAt[from.Id] = now;
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WritePolicyRequest(buffer, have);
        ctx.Sender.Send(from, buffer[..length]);
    }

    private void Send(Peer peer, NetworkPolicy policy, bool onlyIfAlive = false)
    {
        if (onlyIfAlive && !peer.IsAlive(MeshContext.Now, ctx.Timings.SessionTimeoutMs))
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WritePolicy(buffer, policy);
        ctx.Sender.Send(peer, buffer[..length]);
    }
}
