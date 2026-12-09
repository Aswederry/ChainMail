using ChainMail.Core.Resources;
using ChainMail.Core.Buffers;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Transport;

namespace ChainMail.Core.Mesh;

/// <summary>Where a received packet came from: straight off the wire, or unwrapped from a relay member.</summary>
internal readonly struct PacketOrigin
{
    private PacketOrigin(IPv4Endpoint endpoint, Peer? relay, NodeId relayedFrom)
    {
        Endpoint = endpoint;
        Relay = relay;
        RelayedFrom = relayedFrom;
    }

    public IPv4Endpoint Endpoint { get; }

    public Peer? Relay { get; }

    /// <summary>The original sender, as stated by the relay.</summary>
    public NodeId RelayedFrom { get; }

    public bool IsDirect => Relay is null;

    public static PacketOrigin Direct(IPv4Endpoint endpoint) => new(endpoint, null, default);

    public static PacketOrigin ViaRelay(Peer relay, NodeId from) => new(default, relay, from);

    public override string ToString() => IsDirect ? Endpoint.ToString() : Loc.F(CoreStrings.Path_RelayedThrough, Relay!.DisplayName);
}

/// <summary>
/// Seals payloads for a peer and sends them along its best path. Never allocates. Callers build
/// payloads in <see cref="Scratch.Build"/> (or pass memory they own); this class uses
/// <see cref="Scratch.Seal"/> and <see cref="Scratch.Wrap"/>.
/// </summary>
internal sealed class PacketSender(UdpTransport transport, MeshTimings timings)
{
    public bool SendRaw(ReadOnlySpan<byte> datagram, IPv4Endpoint to) => transport.Send(datagram, to);

    /// <summary>Sends over the peer's current session: direct if that path is alive, else via a relay member.</summary>
    public bool Send(Peer peer, ReadOnlySpan<byte> plaintext)
    {
        Session? session = peer.Current;
        if (session is null)
        {
            return false;
        }

        long now = Environment.TickCount64;
        PeerPaths paths = peer.Paths;
        IPv4Endpoint direct = paths.Direct;
        if (!direct.IsEmpty && paths.IsDirectActive(now, timings.DirectPathTimeoutMs))
        {
            return SealAndSend(session, plaintext, direct, Scratch.Seal);
        }

        Peer? relay = paths.Relay;
        if (relay is not null && CanRelayThrough(relay, now))
        {
            return SendViaRelay(session, peer.Id, plaintext, relay);
        }

        // Nothing confirmed: try the last direct endpoint anyway.
        return !direct.IsEmpty && SealAndSend(session, plaintext, direct, Scratch.Seal);
    }

    /// <summary>Sends over the current session to a specific endpoint (path probes and their replies).</summary>
    public bool SendTo(Peer peer, ReadOnlySpan<byte> plaintext, IPv4Endpoint endpoint)
    {
        Session? session = peer.Current;
        return session is not null && SealAndSend(session, plaintext, endpoint, Scratch.Seal);
    }

    /// <summary>Sends only if there's a live direct path. Used for relay traffic, which must not be relayed again.</summary>
    public bool SendDirectOnly(Peer peer, ReadOnlySpan<byte> plaintext, Span<byte> sealBuffer)
    {
        Session? session = peer.Current;
        long now = Environment.TickCount64;
        if (session is null || !peer.Paths.IsDirectActive(now, timings.DirectPathTimeoutMs))
        {
            return false;
        }

        return SealAndSend(session, plaintext, peer.Paths.Direct, sealBuffer);
    }

    /// <summary>Asks <paramref name="relay"/> to pass an unencrypted-envelope packet (a handshake) on to <paramref name="destination"/>.</summary>
    public bool SendOuterViaRelay(Peer relay, NodeId destination, ReadOnlySpan<byte> packet)
    {
        Span<byte> envelope = Scratch.Seal;
        int header = ControlMessages.WriteRelayHeader(envelope, MessageKind.RelayForward, destination);
        packet.CopyTo(envelope[header..]);
        return SendDirectOnly(relay, envelope[..(header + packet.Length)], Scratch.Wrap);
    }

    public bool CanRelayThrough(Peer relay, long now) =>
        relay.Current is not null && relay.Paths.IsDirectActive(now, timings.DirectPathTimeoutMs);

    private bool SendViaRelay(Session session, NodeId destination, ReadOnlySpan<byte> plaintext, Peer relay)
    {
        // The inner packet is sealed end-to-end for the destination; the relay can't read it.
        Span<byte> envelope = Scratch.Seal;
        int header = ControlMessages.WriteRelayHeader(envelope, MessageKind.RelayForward, destination);
        int sealedLength = session.Seal(plaintext, envelope[header..]);
        return sealedLength > 0 && SendDirectOnly(relay, envelope[..(header + sealedLength)], Scratch.Wrap);
    }

    private bool SealAndSend(Session session, ReadOnlySpan<byte> plaintext, IPv4Endpoint to, Span<byte> buffer)
    {
        int length = session.Seal(plaintext, buffer);
        return length > 0 && transport.Send(buffer[..length], to);
    }
}
