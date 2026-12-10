using ChainMail.Core.Buffers;
using ChainMail.Core.Nat;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Keeps track of how this computer's router behaves (from STUN answers and what members see) and tells
/// connected members, so that a connection check on their side can explain why a direct connection fails.
/// Only this one value is shared, never addresses.
/// </summary>
internal sealed class NatInfoService(MeshContext ctx)
{
    private const long ObservationWindowMs = 10 * 60_000;
    private const long RefreshIntervalMs = 5_000;

    private long _nextRefresh;

    /// <summary>The last behaviour that could be told; it stays known when observations age out.</summary>
    public NatBehavior Current { get; private set; }

    public void Tick(long now)
    {
        if (now >= _nextRefresh)
        {
            _nextRefresh = now + RefreshIntervalMs;
            Refresh();
        }
    }

    /// <summary>Re-reads the observations and tells members if the answer changed. Call under the node lock.</summary>
    public NatBehavior Refresh()
    {
        // STUN only: members' reports would let one member make us look symmetric to every network.
        NatBehavior seen = ctx.PublicAddresses.Classify(ObservationWindowMs, stunOnly: true);
        if (seen != NatBehavior.Unknown && seen != Current)
        {
            Current = seen;
            long now = MeshContext.Now;
            foreach (MeshNetwork network in ctx.Networks.Values)
            {
                foreach (Peer peer in network.PeerArray)
                {
                    if (peer.IsAlive(now, ctx.Timings.SessionTimeoutMs))
                    {
                        SendTo(peer);
                    }
                }
            }
        }

        return Current;
    }

    public void SendTo(Peer peer)
    {
        if (Current == NatBehavior.Unknown)
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteNatInfo(buffer, Current);
        ctx.Sender.Send(peer, buffer[..length]);
    }
}
