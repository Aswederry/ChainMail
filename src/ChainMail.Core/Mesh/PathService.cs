using ChainMail.Core.Resources;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Finds and keeps the best path to each peer. Sessions often start through a relay (or on whatever
/// address answered first); this service then probes every candidate address while asking the
/// peer to probe us back at the same moment ("call me maybe"), which punches through both routers.
/// The first probe that gets through switches the path to direct.
/// </summary>
internal sealed class PathService(MeshContext ctx)
{
    private MeshTimings T => ctx.Timings;

    public void OnPeerConnected(Peer peer, long now)
    {
        peer.ProbeRound = 0;
        peer.NextProbeAt = now + 200;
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
                bool direct = peer.Paths.IsDirectActive(now, T.DirectPathTimeoutMs);
                if (!direct)
                {
                    if (peer.Paths.Relay is { } activeRelay &&
                        IsUsableRelay(activeRelay, peer, now))
                    {
                        long stallWindow = Math.Max(3_000, T.PingIntervalMs * 2);
                        if (now - peer.RelaySelectedAt >= stallWindow &&
                            now - peer.LastRelayedReceive >= stallWindow)
                        {
                            // Relay appears to be dropping traffic; penalize it and rotate.
                            peer.PenalizeRelay(activeRelay.Id, now + 60_000);
                            peer.Paths.Relay = null;
                        }
                    }

                    Peer? selected = SelectRelay(peer, now);
                    if (!ReferenceEquals(selected, peer.Paths.Relay))
                    {
                        peer.Paths.Relay = selected;
                        peer.RelaySelectedAt = now;
                    }
                }

                bool alive = peer.IsAlive(now, T.SessionTimeoutMs);
                ReportPathChange(network, peer, alive, direct);
                if (alive && !direct && now >= peer.NextProbeAt)
                {
                    Probe(peer, now);
                    SendCallMeMaybe(peer);
                    peer.ProbeRound++;
                    peer.NextProbeAt = now + (peer.ProbeRound < T.ProbeFastRounds ? T.ProbeFastIntervalMs : T.ProbeSlowIntervalMs);
                }
            }
        }
    }

    /// <summary>A relay is changed for a faster one only if that saves at least this much, or a fifth.</summary>
    private const int SwitchMarginMs = 10;

    /// <summary>...and only after the current one has carried traffic this long, so routes don't flap.</summary>
    private const long MinRelayTimeMs = 15_000;

    /// <summary>
    /// Best member to relay through: connected directly to us and (by its own report) to the target, with the
    /// lowest ping over the whole route (us to it, plus it to the target). Keeps the current relay unless
    /// another is clearly faster.
    /// </summary>
    public Peer? SelectRelay(Peer target, long now)
    {
        Peer? best = null;
        Peer? fallback = null;
        int bestCost = int.MaxValue;
        int fallbackCost = int.MaxValue;
        foreach (Peer candidate in target.Network.Peers.Values)
        {
            if (candidate == target || !IsUsableRelay(candidate, target, now))
            {
                continue;
            }

            int cost = RouteCostMs(candidate, target);
            if (target.IsRelayPenalized(candidate.Id, now))
            {
                if (cost < fallbackCost || fallback is null)
                {
                    (fallback, fallbackCost) = (candidate, cost);
                }
            }
            else if (cost < bestCost || best is null)
            {
                (best, bestCost) = (candidate, cost);
            }
        }

        Peer? current = target.Paths.Relay;
        if (current is not null && current != best && IsUsableRelay(current, target, now) && !target.IsRelayPenalized(current.Id, now))
        {
            int currentCost = RouteCostMs(current, target);
            bool clearlyFaster = best is not null && bestCost < UnknownCost &&
                                 bestCost + Math.Max(SwitchMarginMs, currentCost / 5) < currentCost;
            if (!clearlyFaster || now - target.RelaySelectedAt < MinRelayTimeMs)
            {
                return current;
            }
        }

        return best ?? fallback;
    }

    private const int UnknownCost = 1_000_000;

    /// <summary>
    /// Estimated round trip through <paramref name="relay"/>: our ping to it plus its ping to the target. A relay
    /// that doesn't report pings (an older version) counts its leg as long as ours, as earlier versions assumed.
    /// </summary>
    internal static int RouteCostMs(Peer relay, Peer target)
    {
        int toRelay = relay.SmoothedRttMs;
        if (toRelay < 0)
        {
            return UnknownCost;
        }

        int onward = relay.NeighborRttMs(target.Id);
        return toRelay + (onward >= 0 ? onward : toRelay);
    }

    public void OnCallMeMaybe(Peer peer, ReadOnlySpan<byte> body)
    {
        if (peer.Network.IsJoining)
        {
            return;
        }

        IPv4Endpoint[]? candidates = ControlMessages.TryReadCallMeMaybe(body);
        if (candidates is null)
        {
            return;
        }

        IPv4Endpoint[] valid = ctx.FilterValidCandidates(candidates);
        if (valid.Length > 0)
        {
            peer.Paths.AddHints(valid);
        }

        long now = MeshContext.Now;
        if (now - peer.LastProbeBurst > 1500)
        {
            Probe(peer, now, valid);
        }
    }

    private bool IsUsableRelay(Peer relay, Peer target, long now) =>
        relay.IsAlive(now, T.SessionTimeoutMs) &&
        ctx.Sender.CanRelayThrough(relay, now) &&
        relay.Neighbors.Contains(target.Id);

    private void Probe(Peer peer, long now, ReadOnlySpan<IPv4Endpoint> extraCandidates = default)
    {
        peer.LastProbeBurst = now;
        ulong nonce = (ulong)RandomNumberGenerator.GetInt32(int.MaxValue);
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteProbe(buffer, MessageKind.Probe, nonce);
        Span<IPv4Endpoint> targets = stackalloc IPv4Endpoint[10];
        int count = peer.Paths.FillCandidates(targets);
        for (int i = 0; i < extraCandidates.Length && count < targets.Length; i++)
        {
            IPv4Endpoint endpoint = extraCandidates[i];
            bool dup = false;
            for (int j = 0; j < count; j++)
            {
                if (targets[j] == endpoint)
                {
                    dup = true;
                    break;
                }
            }

            if (!dup)
            {
                targets[count++] = endpoint;
            }
        }

        for (int i = 0; i < count; i++)
        {
            IPv4Endpoint endpoint = targets[i];
            if (ctx.IsValidCandidate(endpoint))
            {
                ctx.Sender.SendTo(peer, buffer[..length], endpoint);
            }
        }
    }

    private void SendCallMeMaybe(Peer peer)
    {
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteCallMeMaybe(buffer, ctx.Candidates.GetCurrent());
        ctx.Sender.Send(peer, buffer[..length]);
    }

    private void ReportPathChange(MeshNetwork network, Peer peer, bool alive, bool direct)
    {
        PathKind kind = !alive ? PathKind.None : direct ? PathKind.Direct : PathKind.Relayed;
        if (kind == peer.LastReportedPath)
        {
            return;
        }

        PathKind previous = peer.LastReportedPath;
        peer.LastReportedPath = kind;
        if (kind == PathKind.Direct && previous == PathKind.Relayed)
        {
            ctx.Log.Info(Loc.F(CoreStrings.Path_DirectLog, network.Name, peer.DisplayName, peer.Paths.Direct));
        }
        else if (kind == PathKind.Relayed)
        {
            ctx.Log.Info(peer.Paths.Relay is { } relay
                ? Loc.F(CoreStrings.Path_RelayedLog, network.Name, peer.DisplayName, relay.DisplayName)
                : Loc.F(CoreStrings.Path_RelayedLogUnknown, network.Name, peer.DisplayName));
        }
    }
}
