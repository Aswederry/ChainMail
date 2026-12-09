using ChainMail.Core.Buffers;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Passes packets between two members of the same network that can't reach each other directly.
/// The relayed packets are sealed end-to-end for the destination, so the relay only sees sizes and timing.
/// </summary>
internal sealed class RelayService(MeshContext ctx)
{
    private long _relayedBytes;

    public long RelayedBytes => Interlocked.Read(ref _relayedBytes);

    /// <summary>Handles a RelayForward from <paramref name="from"/> (receive thread, no lock held).</summary>
    public void Forward(Peer from, ReadOnlySpan<byte> body)
    {
        if (from.Network.IsJoining || body.Length <= NodeId.Size + 4)
        {
            return;
        }

        NodeId destination = NodeId.Read(body);
        ReadOnlySpan<byte> packet = body[NodeId.Size..];
        if (!IsAllowedInnerPacket(packet))
        {
            return;
        }

        if (!from.TryConsumeRelayQuota(packet.Length, Environment.TickCount64))
        {
            return;
        }

        if (!from.Network.TryGetPeerLockFree(destination, out Peer? target) || target is null || target == from)
        {
            return;
        }

        Span<byte> envelope = Scratch.Build;
        int header = ControlMessages.WriteRelayHeader(envelope, MessageKind.RelayDeliver, from.Id);
        packet.CopyTo(envelope[header..]);
        if (ctx.Sender.SendDirectOnly(target, envelope[..(header + packet.Length)], Scratch.Seal))
        {
            Interlocked.Add(ref _relayedBytes, packet.Length);
        }
    }

    private static bool IsAllowedInnerPacket(ReadOnlySpan<byte> packet) =>
        !packet.IsEmpty &&
        packet[0] is PacketType.Transport or PacketType.HandshakeInit or PacketType.HandshakeResponse or PacketType.Punch;
}
