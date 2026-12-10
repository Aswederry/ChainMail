using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Resources;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Spreads signed membership records through the mesh: every member periodically sends the records
/// it knows to the peers it's connected to, and newer validly signed versions replace older ones.
/// Also shares who is directly connected to whom, which is how relays get picked.
/// </summary>
internal sealed class GossipService(MeshContext ctx)
{
    private readonly List<MemberRecord> _rosterScratch = new();
    private readonly List<NodeId> _neighborsScratch = new();
    private readonly List<int> _neighborRttScratch = new();
    private readonly List<MemberRecord> _pushScratch = new();
    private long _nextRoster;
    private long _nextNeighbors;
    private long _nextCandidateRefresh;
    private bool _neighborsDirty;

    private MeshTimings T => ctx.Timings;

    public void Tick(long now)
    {
        if (now >= _nextCandidateRefresh)
        {
            _nextCandidateRefresh = now + T.CandidateRefreshMs;
            RefreshOwnCandidates();
        }

        if (now >= _nextRoster)
        {
            _nextRoster = now + T.GossipIntervalMs;
            Span<byte> digest = stackalloc byte[ControlMessages.RosterDigestSize];
            foreach (MeshNetwork network in ctx.Networks.Values)
            {
                if (network.IsJoining || network.Peers.Count == 0)
                {
                    continue;
                }

                bool built = false;
                foreach (Peer peer in network.Peers.Values)
                {
                    if (peer.IsAlive(now, T.SessionTimeoutMs))
                    {
                        if (!built)
                        {
                            network.FillAllRecords(_rosterScratch);
                            ComputeDigest(network, _rosterScratch, digest);
                            built = true;
                        }

                        if (peer.ProtocolVersion >= RosterDigestProtocol)
                        {
                            // Usually all that's needed: members that know the same answer nothing.
                            SendDigest(peer, digest, wantYours: false);
                        }
                        else
                        {
                            SendFull(peer, _rosterScratch, now);
                        }
                    }
                }
            }
        }

        if (_neighborsDirty || now >= _nextNeighbors)
        {
            _neighborsDirty = false;
            _nextNeighbors = now + T.NeighborsIntervalMs;
            foreach (MeshNetwork network in ctx.Networks.Values)
            {
                if (network.IsJoining || network.Peers.Count == 0)
                {
                    continue;
                }

                bool built = false;
                foreach (Peer peer in network.Peers.Values)
                {
                    if (peer.IsAlive(now, T.SessionTimeoutMs))
                    {
                        if (!built)
                        {
                            FillNeighbors(network, now);
                            built = true;
                        }

                        SendNeighbors(peer);
                    }
                }
            }
        }
    }

    public void MarkNeighborsChanged() => _neighborsDirty = true;

    public void OnPeerConnected(Peer peer)
    {
        if (peer.Network.IsJoining)
        {
            return;
        }

        SendRoster(peer);
        ctx.Policies.SendTo(peer);
        FillNeighbors(peer.Network, MeshContext.Now);
        SendNeighbors(peer);
        _neighborsDirty = true;
    }

    /// <summary>How long a public address that nobody has confirmed since is still advertised.</summary>
    private static readonly TimeSpan KeepPublicFor = TimeSpan.FromDays(1);

    /// <summary>The public address(es) last seen, and when; saved so they survive a restart.</summary>
    public IPv4Endpoint[] LastPublic { get; private set; } = [];

    public DateTimeOffset? LastPublicAt { get; private set; }

    /// <summary>Restores what was saved. Call under the node lock, before <see cref="RefreshOwnCandidates"/>.</summary>
    public void RememberPublic(IPv4Endpoint[] endpoints, DateTimeOffset? at)
    {
        LastPublic = endpoints.Length > 0 && at is not null ? endpoints : [];
        LastPublicAt = LastPublic.Length > 0 ? at : null;
    }

    public void RefreshOwnCandidates()
    {
        IPv4Endpoint[] current = ctx.Candidates.GetCurrent();
        IPv4Endpoint[] seenPublic = Array.FindAll(current, static e => e.IsPublicUnicast);
        DateTimeOffset utcNow = DateTimeOffset.UtcNow;
        if (seenPublic.Length > 0)
        {
            bool changed = !seenPublic.AsSpan().SequenceEqual(LastPublic);
            LastPublic = seenPublic;
            if (changed || LastPublicAt is null || utcNow - LastPublicAt > TimeSpan.FromHours(1))
            {
                LastPublicAt = utcNow;
                ctx.MarkDirty();
            }
        }

        IPv4Endpoint[] remembered = LastPublicAt is { } at && utcNow - at < KeepPublicFor ? LastPublic : [];
        foreach (MeshNetwork network in ctx.Networks.Values)
        {
            if (network.IsJoining)
            {
                continue;
            }

            IPv4Endpoint[] candidates = KeepLastPublic(current, remembered);
            if (!network.Self.Candidates.AsSpan().SequenceEqual(candidates))
            {
                UpdateSelf(network, r => r with { Candidates = candidates });
            }
        }
    }

    /// <summary>
    /// Until a member or STUN tells us our public address again (after a restart, or after a long time with
    /// nobody connected), keeps advertising the last one we knew instead of dropping it. Otherwise members
    /// would save a record with only LAN addresses, and could no longer find us if we were the one they had to
    /// reach. A stale address costs one wasted packet per attempt; a missing one can lose the network.
    /// Kept for at most a day without confirmation, which also bounds what a member could make stick by
    /// reporting a false address.
    /// </summary>
    internal static IPv4Endpoint[] KeepLastPublic(IPv4Endpoint[] current, IPv4Endpoint[] remembered)
    {
        if (Array.Exists(current, static e => e.IsPublicUnicast) || !Array.Exists(remembered, static e => e.IsPublicUnicast))
        {
            return current;
        }

        var combined = new List<IPv4Endpoint>(MemberRecord.MaxCandidates);
        foreach (IPv4Endpoint endpoint in remembered)
        {
            if (endpoint.IsPublicUnicast && combined.Count < KeptPublicAddresses)
            {
                combined.Add(endpoint);
            }
        }

        foreach (IPv4Endpoint endpoint in current)
        {
            if (combined.Count < MemberRecord.MaxCandidates && !combined.Contains(endpoint))
            {
                combined.Add(endpoint);
            }
        }

        return combined.ToArray();
    }

    /// <summary>As many as <c>CandidateGatherer</c> advertises when it knows fresh ones.</summary>
    private const int KeptPublicAddresses = 2;

    /// <summary>Changes our own record in a network, bumps its version, signs it, and tells connected peers.</summary>
    public void UpdateSelf(MeshNetwork network, Func<MemberRecord, MemberRecord> change)
    {
        MemberRecord updated = change(network.Self) with { Version = MemberVersions.Next(network.Self.Version) };
        updated = updated.Sign(ctx.Identity, network.Id);
        network.Self = updated;
        PushSingleRecord(network, updated);
        ctx.MarkDirty();
    }

    public void PushSingleRecord(MeshNetwork network, MemberRecord record, Peer? exclude = null)
    {
        if (!record.IsSigned)
        {
            return;
        }

        _pushScratch.Clear();
        _pushScratch.Add(record);
        long now = MeshContext.Now;
        foreach (Peer peer in network.Peers.Values)
        {
            if (peer != exclude && peer.IsAlive(now, T.SessionTimeoutMs))
            {
                SendRecords(peer, _pushScratch);
            }
        }
    }

    public void PushRecords(MeshNetwork network, IReadOnlyList<MemberRecord> records, Peer? exclude = null)
    {
        _pushScratch.Clear();
        for (int i = 0; i < records.Count; i++)
        {
            if (records[i].IsSigned)
            {
                _pushScratch.Add(records[i]);
            }
        }

        if (_pushScratch.Count == 0)
        {
            return;
        }

        long now = MeshContext.Now;
        foreach (Peer peer in network.Peers.Values)
        {
            if (peer != exclude && peer.IsAlive(now, T.SessionTimeoutMs))
            {
                SendRecords(peer, _pushScratch);
            }
        }
    }

    public void SendRoster(Peer peer)
    {
        if (!peer.Network.IsJoining)
        {
            peer.Network.FillAllRecords(_rosterScratch);
            SendRecords(peer, _rosterScratch);
            peer.LastFullRosterAt = MeshContext.Now;
        }
    }

    /// <summary>First protocol that understands <see cref="MessageKind.RosterDigest"/>.</summary>
    public const ushort RosterDigestProtocol = 5;

    /// <summary>
    /// A member's fingerprint of the network's records and rules. If ours differs, it gets our full list and
    /// rules, and (unless it asked for them) is asked for its own, so both end up with everything.
    /// </summary>
    public void OnRosterDigest(Peer from, ReadOnlySpan<byte> body)
    {
        if (!ControlMessages.TryReadRosterDigest(body, out bool wantYours, out ReadOnlySpan<byte> theirs))
        {
            return;
        }

        MeshNetwork network = from.Network;
        network.FillAllRecords(_rosterScratch);
        Span<byte> ours = stackalloc byte[ControlMessages.RosterDigestSize];
        ComputeDigest(network, _rosterScratch, ours);
        bool differs = !ours.SequenceEqual(theirs);
        if (!differs && !wantYours)
        {
            return;
        }

        long now = MeshContext.Now;
        if (now - from.LastFullRosterAt < FullRosterMinIntervalMs)
        {
            return; // sent very recently; the next round catches anything left
        }

        SendFull(from, _rosterScratch, now);
        if (differs && !wantYours)
        {
            SendDigest(from, ours, wantYours: true);
        }
    }

    /// <summary>Shortest time between two full lists to one member, whatever it asks.</summary>
    private const long FullRosterMinIntervalMs = 1_000;

    /// <summary>How many full lists this node has sent in place of a fingerprint (for tests).</summary>
    internal int FullRostersSent { get; private set; }

    private void SendFull(Peer peer, List<MemberRecord> records, long now)
    {
        FullRostersSent++;
        SendRecords(peer, records);
        ctx.Policies.SendTo(peer);
        peer.LastFullRosterAt = now;
    }

    private void SendDigest(Peer peer, ReadOnlySpan<byte> digest, bool wantYours)
    {
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteRosterDigest(buffer, digest, wantYours);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    /// <summary>
    /// A fingerprint of every record (by member and version; a record's contents change only with its version)
    /// and of the current network rules. Members holding the same records and rules compute the same value.
    /// </summary>
    internal static void ComputeDigest(MeshNetwork network, List<MemberRecord> records, Span<byte> destination)
    {
        records.Sort(static (a, b) => a.Id.CompareTo(b.Id) is var byId and not 0 ? byId : a.Version.CompareTo(b.Version));
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("ChainMail-RosterDigest-v1"u8);
        Span<byte> entry = stackalloc byte[NodeId.Size + 8];
        network.Id.Write(entry);
        hash.AppendData(entry[..NetworkId.Size]);
        foreach (MemberRecord record in records)
        {
            record.Id.Write(entry);
            BinaryPrimitives.WriteUInt64LittleEndian(entry[NodeId.Size..], record.Version);
            hash.AppendData(entry);
        }

        if (network.Policy is { } policy)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(entry, policy.Version);
            hash.AppendData(entry[..8]);
            hash.AppendData(policy.Signature);
        }

        Span<byte> full = stackalloc byte[32];
        hash.GetHashAndReset(full);
        full[..ControlMessages.RosterDigestSize].CopyTo(destination);
    }

    public void OnRoster(Peer from, ReadOnlySpan<byte> body)
    {
        MeshNetwork network = from.Network;
        if (network.IsJoining)
        {
            return;
        }

        List<MemberRecord>? records = ControlMessages.TryReadRoster(body, network.Id, network.KnownRecordLookup);
        if (records is null)
        {
            return;
        }

        bool changed = false;
        ulong selfLeapfrogVersion = 0;
        List<MemberRecord>? newlySigned = null;
        for (int i = 0; i < records.Count; i++)
        {
            changed |= Merge(network, records[i], from, ref selfLeapfrogVersion, ref newlySigned);
        }

        if (selfLeapfrogVersion > 0 && !network.IsJoining)
        {
            network.Self = network.Self with { Version = Math.Max(network.Self.Version, selfLeapfrogVersion) };
            UpdateSelf(network, r => r);
        }

        if (changed)
        {
            ResolveAddressClash(network);
            ctx.TopologyChanged();
        }

        if (newlySigned is not null)
        {
            PushRecords(network, newlySigned, exclude: from);
        }
    }

    public void OnNeighbors(Peer from, ReadOnlySpan<byte> body)
    {
        if (from.Network.IsJoining)
        {
            return;
        }

        if (body.Length == 1 && body[0] == 0)
        {
            from.ClearNeighbors();
            return;
        }

        if (ControlMessages.TryReadNeighbors(body, from.GetOrCreateNeighbors()))
        {
            from.GetOrCreateNeighborRtt().Clear(); // an older member: neighbors without pings
        }
    }

    public void OnNeighborLatency(Peer from, ReadOnlySpan<byte> body)
    {
        if (!from.Network.IsJoining)
        {
            ControlMessages.TryReadNeighborLatency(body, from.GetOrCreateNeighbors(), from.GetOrCreateNeighborRtt());
        }
    }

    /// <summary>
    /// A handshake with valid network key from a member we haven't heard of yet (gossip can lag).
    /// They hold the key, so they're a member; their signed record arrives by gossip shortly.
    /// </summary>
    public Peer? AdmitMemberForHandshake(MeshNetwork network, NodeId id, byte[] staticKey)
    {
        if (network.Peers.TryGetValue(id, out Peer? existing))
        {
            return existing;
        }

        if (network.Tombstones.ContainsKey(id) || network.IsRemoved(id) || network.Peers.Count >= MeshNetwork.MaxPeers)
        {
            return null;
        }

        var record = new MemberRecord { Id = id, StaticKey = staticKey, Name = "", VirtualIp = 0, Version = 0 };
        var peer = new Peer(network, record, MeshContext.Now);
        network.Peers[id] = peer;
        ctx.TopologyChanged();
        return peer;
    }

    public void RemovePeer(MeshNetwork network, Peer peer, MemberRecord tombstone, long now)
    {
        ctx.Handshakes.CancelFor(peer);
        ctx.Invites.RemoveForPeer(peer);
        peer.DropSessions(ctx.Sessions, now);
        peer.ClearNeighbors();
        network.Peers.Remove(peer.Id);
        StoreTombstone(network, tombstone);
        foreach (Peer other in network.Peers.Values)
        {
            if (other.Paths.Relay == peer)
            {
                other.Paths.Relay = null;
            }
        }

        ctx.Log.Info(Loc.F(CoreStrings.Member_Left, network.Name, Log.SanitizeText(peer.DisplayName)));
    }

    /// <summary>An admin removed this member: disconnect and forget it (the policy keeps it out).</summary>
    public void RemoveRemovedMember(MeshNetwork network, Peer peer, long now)
    {
        ctx.Handshakes.CancelFor(peer);
        ctx.Invites.RemoveForPeer(peer);
        peer.DropSessions(ctx.Sessions, now);
        peer.ClearNeighbors();
        network.Peers.Remove(peer.Id);
        foreach (Peer other in network.Peers.Values)
        {
            if (other.Paths.Relay == peer)
            {
                other.Paths.Relay = null;
            }
        }

        MarkNeighborsChanged();
    }

    private bool Merge(
        MeshNetwork network,
        MemberRecord record,
        Peer from,
        ref ulong selfLeapfrogVersion,
        ref List<MemberRecord>? newlySigned)
    {
        if (!record.IsSigned || !MemberVersions.IsAcceptable(record.Version) || network.IsRemoved(record.Id))
        {
            return false;
        }

        if (!record.HasLeft && !IPv4.IsValidHostInSubnet(record.VirtualIp, network.SubnetBase))
        {
            return false;
        }

        long now = MeshContext.Now;
        if (record.Id == ctx.Me)
        {
            // Fast reference check for cached identical self record returned by KnownRecordLookup.
            if (ReferenceEquals(record, network.Self))
            {
                return false;
            }

            // Only leapfrog if a higher version or conflicting same-version copy of our own record circulates.
            if (!network.IsJoining &&
                (record.Version > network.Self.Version ||
                 (record.Version == network.Self.Version && !record.Equals(network.Self))))
            {
                selfLeapfrogVersion = Math.Max(selfLeapfrogVersion, record.Version);
            }

            return false;
        }

        if (network.Peers.TryGetValue(record.Id, out Peer? peer))
        {
            if (ReferenceEquals(record, peer.Record) || record.Version <= peer.Record.Version)
            {
                // Re-invited peer whose clock lags its prior tombstone: send the tombstone back so it leapfrogs.
                if (!peer.Record.IsSigned && !record.HasLeft && peer.PriorTombstone is { } prior && record.Id == from.Id)
                {
                    _pushScratch.Clear();
                    _pushScratch.Add(prior);
                    SendRecords(from, _pushScratch);
                }

                return false;
            }

            if (record.HasLeft)
            {
                RemovePeer(network, peer, record, now);
                return true;
            }

            bool wasUnsigned = !peer.Record.IsSigned;
            peer.Record = record;
            peer.Paths.SetRecordCandidates(ctx.FilterValidCandidates(record.Candidates));
            peer.PriorTombstone = null;
            if (wasUnsigned)
            {
                (newlySigned ??= []).Add(record);
            }

            return true;
        }

        if (network.Tombstones.TryGetValue(record.Id, out MemberRecord? tombstone) &&
            (ReferenceEquals(record, tombstone) || tombstone.Version >= record.Version))
        {
            return false;
        }

        if (record.HasLeft)
        {
            StoreTombstone(network, record);
            return true;
        }

        if (network.Peers.Count >= MeshNetwork.MaxPeers)
        {
            return false;
        }

        network.Tombstones.Remove(record.Id);
        var added = new Peer(network, record, now);
        added.Paths.SetRecordCandidates(ctx.FilterValidCandidates(record.Candidates));
        network.Peers[record.Id] = added;
        if (!network.IsJoining)
        {
            string display = record.Name.Length > 0 ? Log.SanitizeText(record.Name) : record.Id.ToShortString();
            ctx.Log.Info(Loc.F(CoreStrings.Member_Learned, network.Name, display, ctx.Describe(record.VirtualIp), Log.SanitizeText(from.DisplayName)));
        }

        return true;
    }

    private static void StoreTombstone(MeshNetwork network, MemberRecord tombstone)
    {
        if (!network.Tombstones.ContainsKey(tombstone.Id) && network.Tombstones.Count >= MeshNetwork.MaxTombstones)
        {
            NodeId oldest = default;
            ulong oldestVersion = ulong.MaxValue;
            foreach (KeyValuePair<NodeId, MemberRecord> kv in network.Tombstones)
            {
                if (kv.Value.Version <= oldestVersion)
                {
                    oldestVersion = kv.Value.Version;
                    oldest = kv.Key;
                }
            }

            network.Tombstones.Remove(oldest);
        }

        network.Tombstones[tombstone.Id] = tombstone;
    }

    /// <summary>If a member with a lower id holds our address (two invites raced), we move to a new one.</summary>
    private void ResolveAddressClash(MeshNetwork network)
    {
        if (network.IsJoining)
        {
            return;
        }

        bool clash = false;
        foreach (Peer peer in network.Peers.Values)
        {
            if (peer.Id < ctx.Me && !peer.Record.HasLeft && peer.Record.VirtualIp == network.MyIp)
            {
                clash = true;
                break;
            }
        }

        if (!clash)
        {
            return;
        }

        uint previous = network.MyIp;
        uint next = AddressAllocator.AllocateHost(network, ctx.Me);
        ctx.RemoveAdapterAddress(network);
        network.MyIp = next;
        ctx.ApplyAdapterAddress(network);
        UpdateSelf(network, r => r with { VirtualIp = next });
        ctx.Log.Warn(Loc.F(CoreStrings.Member_AddressMoved, network.Name, IPv4.Format(previous), IPv4.Format(next)));
    }

    /// <summary>First protocol that understands <see cref="MessageKind.NeighborLatency"/>.</summary>
    public const ushort NeighborLatencyProtocol = 5;

    private void FillNeighbors(MeshNetwork network, long now)
    {
        _neighborsScratch.Clear();
        _neighborRttScratch.Clear();
        foreach (Peer peer in network.Peers.Values)
        {
            if (peer.IsAlive(now, T.SessionTimeoutMs) && peer.Paths.IsDirectActive(now, T.DirectPathTimeoutMs))
            {
                _neighborsScratch.Add(peer.Id);
                _neighborRttScratch.Add(peer.SmoothedRttMs);
            }
        }
    }

    /// <summary>Sends what <see cref="FillNeighbors"/> collected, with pings to members who understand them.</summary>
    private void SendNeighbors(Peer peer)
    {
        Span<byte> buffer = Scratch.Build;
        int length = peer.ProtocolVersion >= NeighborLatencyProtocol
            ? ControlMessages.WriteNeighborLatency(buffer, _neighborsScratch, _neighborRttScratch)
            : ControlMessages.WriteNeighbors(buffer, _neighborsScratch);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    private void SendRecords(Peer peer, IReadOnlyList<MemberRecord> records)
    {
        int next = 0;
        while (next < records.Count)
        {
            Span<byte> buffer = Scratch.Build;
            int length = ControlMessages.WriteRoster(buffer, records, ref next);
            ctx.Sender.Send(peer, buffer[..length]);
        }
    }
}
