using ChainMail.Core.Buffers;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Dispatches decrypted control messages. Frequent, self-contained ones (ping, probe, relay) are
/// answered on the receive thread without the node lock; everything that changes state takes it.
/// </summary>
internal sealed class ControlMessageHandler(MeshContext ctx)
{
    /// <summary>Tests: ignore protocol 3 messages, as ChainMail 0.3 and earlier do.</summary>
    internal bool IgnoreProtocol3ForTests { get; set; }

    public void Handle(Peer peer, ReadOnlySpan<byte> payload, PacketOrigin origin, int depth)
    {
        var kind = (MessageKind)payload[0];
        if (IgnoreProtocol3ForTests && kind >= MessageKind.Policy)
        {
            return;
        }

        ReadOnlySpan<byte> body = payload[1..];
        switch (kind)
        {
            case MessageKind.Ping:
                HandlePing(peer, body, origin);
                return;
            case MessageKind.Probe:
                if (!peer.Network.IsJoining)
                {
                    HandleProbe(peer, body, origin);
                }

                return;
            case MessageKind.ProbeAck:
                return; // The receive path already recorded the working direct endpoint.
            case MessageKind.RelayForward:
                if (depth == 0 && origin.IsDirect && !peer.Network.IsJoining)
                {
                    ctx.Relay.Forward(peer, body);
                }

                return;
            case MessageKind.RelayDeliver:
                if (depth == 0 && origin.IsDirect && !peer.Network.IsJoining && body.Length > NodeId.Size)
                {
                    NodeId from = NodeId.Read(body);
                    ctx.Dispatcher.HandlePacket(body[NodeId.Size..], PacketOrigin.ViaRelay(peer, from), depth: 1);
                }

                return;
        }

        lock (ctx.Sync)
        {
            switch (kind)
            {
                case MessageKind.Pong:
                    HandlePong(peer, body, origin);
                    break;
                case MessageKind.Welcome:
                    ctx.Joins.OnWelcome(peer, body);
                    break;
                case MessageKind.Shares:
                    ctx.Shares.OnShares(peer, body);
                    break;
                case MessageKind.NatInfo:
                    peer.Nat = ControlMessages.ReadNatInfo(body);
                    break;
                case MessageKind.Chat:
                    ctx.Chat.OnChat(peer, body);
                    break;
                case MessageKind.JoinMethod:
                    ctx.Joins.OnJoinMethod(peer, body);
                    break;
                case MessageKind.WelcomeAck:
                    ctx.Invites.OnWelcomeAck(peer);
                    break;
                case MessageKind.Roster:
                    if (!peer.Network.IsJoining)
                    {
                        ctx.Gossip.OnRoster(peer, body);
                    }

                    break;
                case MessageKind.Neighbors:
                    if (!peer.Network.IsJoining)
                    {
                        ctx.Gossip.OnNeighbors(peer, body);
                    }

                    break;
                case MessageKind.RosterDigest:
                    if (!peer.Network.IsJoining)
                    {
                        ctx.Gossip.OnRosterDigest(peer, body);
                    }

                    break;
                case MessageKind.NeighborLatency:
                    if (!peer.Network.IsJoining)
                    {
                        ctx.Gossip.OnNeighborLatency(peer, body);
                    }

                    break;
                case MessageKind.Hello:
                    ctx.Connections.OnHello(peer, body);
                    break;
                case MessageKind.Policy:
                    ctx.Policies.OnPolicy(peer, body);
                    break;
                case MessageKind.PolicyRequest:
                    ctx.Policies.OnPolicyRequest(peer, body);
                    break;
                case MessageKind.KeyRequest:
                    ctx.Policies.OnKeyRequest(peer, body);
                    break;
                case MessageKind.KeyUpdate:
                    ctx.Policies.OnKeyUpdate(peer, body);
                    break;
                case MessageKind.CallMeMaybe:
                    if (!peer.Network.IsJoining)
                    {
                        ctx.Paths.OnCallMeMaybe(peer, body);
                    }

                    break;
            }
        }
    }

    private void HandlePing(Peer peer, ReadOnlySpan<byte> body, PacketOrigin origin)
    {
        if (!ControlMessages.TryReadPing(body, out long timestamp))
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        IPv4Endpoint observed = origin.IsDirect ? origin.Endpoint : default;
        int length = ControlMessages.WritePong(buffer, timestamp, observed);
        if (origin.IsDirect)
        {
            ctx.Sender.SendTo(peer, buffer[..length], origin.Endpoint);
        }
        else
        {
            ctx.Sender.Send(peer, buffer[..length]);
        }
    }

    private void HandlePong(Peer peer, ReadOnlySpan<byte> body, PacketOrigin origin)
    {
        if (!ControlMessages.TryReadPong(body, out long token, out IPv4Endpoint observed))
        {
            return;
        }

        if (!peer.TryConsumePing(token, out long sentAt))
        {
            return;
        }

        long rtt = Math.Max(0, MeshContext.Now - sentAt);
        if (rtt < 60_000)
        {
            peer.AddRttSample((int)rtt);
        }

        if (!peer.Network.IsJoining && origin.IsDirect && observed.IsPublicUnicast)
        {
            ctx.PublicAddresses.Report(observed, peer.PublicAddressSourceKey, PublicAddressSource.Peer);
        }
    }

    private void HandleProbe(Peer peer, ReadOnlySpan<byte> body, PacketOrigin origin)
    {
        if (!origin.IsDirect || !ControlMessages.TryReadProbe(body, out ulong nonce))
        {
            return;
        }

        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteProbe(buffer, MessageKind.ProbeAck, nonce);
        ctx.Sender.SendTo(peer, buffer[..length], origin.Endpoint);
    }
}
