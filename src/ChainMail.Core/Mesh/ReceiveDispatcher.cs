using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Crypto;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Transport;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Entry point for every datagram (UDP receive thread). Decrypts transport packets into native
/// buffers, hands IP packets to the data plane and control messages to the control handler.
/// </summary>
internal sealed class ReceiveDispatcher(MeshContext ctx) : IDatagramHandler, IDisposable
{
    // One plaintext buffer per nesting level: level 1 is lazily allocated only if relayed traffic arrives.
    private readonly NativeBuffer _plain0 = new(Scratch.Size);
    private NativeBuffer? _plain1;
    private int _refs = 1; // 1 while alive; incremented during OnDatagram so native buffers never UAF on Dispose.

    public void OnDatagram(ReadOnlySpan<byte> datagram, IPv4Endpoint from)
    {
        if (datagram.Length < 4 || !TryAcquireRef())
        {
            return;
        }

        try
        {
            // Fast-path: 99.9%+ of datagrams are encrypted transport packets (0xC3, disjoint from STUN's 0x00..0x3F).
            if (datagram[0] == PacketType.Transport)
            {
                HandleTransport(datagram, PacketOrigin.Direct(from), depth: 0);
                return;
            }

            if (StunMessage.IsStun(datagram))
            {
                ctx.Stun.OnPacket(datagram, from);
                return;
            }

            HandlePacket(datagram, PacketOrigin.Direct(from), depth: 0);
        }
        finally
        {
            ReleaseRef();
        }
    }

    public void HandlePacket(ReadOnlySpan<byte> packet, PacketOrigin origin, int depth)
    {
        if (packet.IsEmpty)
        {
            return;
        }

        switch (packet[0])
        {
            case PacketType.Transport:
                HandleTransport(packet, origin, depth);
                break;
            case PacketType.HandshakeInit:
                ctx.Handshakes.OnInit(packet, origin);
                break;
            case PacketType.HandshakeResponse:
                ctx.Handshakes.OnResponse(packet, origin);
                break;
            case PacketType.Punch when origin.IsDirect:
                ctx.Connections.OnPunch(packet, origin.Endpoint);
                break;
        }
    }

    private void HandleTransport(ReadOnlySpan<byte> packet, PacketOrigin origin, int depth)
    {
        if (packet.Length < TransportCipher.Overhead)
        {
            return;
        }

        uint index = BinaryPrimitives.ReadUInt32LittleEndian(packet[4..]);
        if (!ctx.Sessions.TryGet(index, out Session? session))
        {
            return;
        }

        long now = Environment.TickCount64;
        if (session.IsExpired(now, ctx.Timings.RejectAfterMs))
        {
            return;
        }

        Peer peer = session.Peer;
        if (!origin.IsDirect && (origin.Relay!.Network != peer.Network || origin.RelayedFrom != peer.Id))
        {
            return;
        }

        Span<byte> plaintext = depth == 0 ? _plain0.Span : (_plain1 ??= new NativeBuffer(Scratch.Size)).Span;
        if (!session.Cipher.TryOpen(packet, plaintext, out int length))
        {
            return;
        }

        if (session.IsPendingConfirmation)
        {
            ctx.Handshakes.ConfirmPendingSession(session, origin, now);
        }

        peer.MarkReceive(now, packet.Length);
        if (origin.IsDirect)
        {
            peer.Paths.OnDirectReceive(origin.Endpoint, now, ctx);
        }
        else
        {
            peer.MarkRelayedReceive(now);
        }

        if (length == 0)
        {
            return;
        }

        ReadOnlySpan<byte> payload = plaintext[..length];
        if ((payload[0] >> 4) == 4)
        {
            ctx.DataPlane.DeliverInbound(peer, payload);
            return;
        }

        // Messages carrying a network key are wiped once handled.
        bool isWelcome = payload[0] is (byte)MessageKind.Welcome or (byte)MessageKind.KeyUpdate;
        try
        {
            ctx.Control.Handle(peer, payload, origin, depth);
        }
        finally
        {
            if (isWelcome)
            {
                CryptographicOperations.ZeroMemory(plaintext[..length]);
            }
        }
    }

    public void Dispose()
    {
        // Only decrement the initial owner reference once.
        if (Interlocked.Exchange(ref _disposeCalled, 1) != 0)
        {
            return;
        }

        ReleaseRef();
    }

    private int _disposeCalled;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private bool TryAcquireRef()
    {
        while (true)
        {
            int current = Volatile.Read(ref _refs);
            if (current <= 0)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _refs, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private void ReleaseRef()
    {
        if (Interlocked.Decrement(ref _refs) == 0)
        {
            _plain0.Dispose();
            _plain1?.Dispose();
        }
    }
}
