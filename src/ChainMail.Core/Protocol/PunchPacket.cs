using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Model;

namespace ChainMail.Core.Protocol;

/// <summary>
/// Authenticated hole-punching packet: [0]=0xC4, [1..4)=0, [4..12)=tag, [12..28)=sender node id,
/// [28..44)=16-byte truncated HMAC-SHA256 keyed by the network PSK or invite secret.
/// </summary>
internal static class PunchPacket
{
    public const int HeaderSize = 28;
    public const int MacSize = 16;
    public const int Size = HeaderSize + MacSize;

    private static ReadOnlySpan<byte> MacDomain => "ChainMail-Punch-v2"u8;

    public static int Write(Span<byte> destination, ulong tag, NodeId senderId, ReadOnlySpan<byte> key)
    {
        if (destination.Length < Size)
        {
            throw new ArgumentException($"Destination must be at least {Size} bytes.", nameof(destination));
        }

        if (key.Length != ControlMessages.PskSize)
        {
            throw new ArgumentException($"Punch MAC key must be {ControlMessages.PskSize} bytes.", nameof(key));
        }

        Span<byte> packet = destination[..Size];
        packet.Clear();
        packet[0] = PacketType.Punch;
        BinaryPrimitives.WriteUInt64LittleEndian(packet[4..], tag);
        senderId.Write(packet[12..]);

        Span<byte> digest = stackalloc byte[32];
        try
        {
            ComputeMac(key, packet[..HeaderSize], digest);
            digest[..MacSize].CopyTo(packet.Slice(HeaderSize, MacSize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
        }

        return Size;
    }

    public static bool TryReadHeader(ReadOnlySpan<byte> packet, out ulong tag, out NodeId senderId)
    {
        tag = 0;
        senderId = default;
        if (packet.Length != Size || packet[0] != PacketType.Punch || packet[1] != 0 || packet[2] != 0 || packet[3] != 0)
        {
            return false;
        }

        tag = BinaryPrimitives.ReadUInt64LittleEndian(packet[4..]);
        senderId = NodeId.Read(packet[12..]);
        return true;
    }

    public static bool Verify(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> key)
    {
        if (packet.Length != Size || packet[0] != PacketType.Punch || packet[1] != 0 || packet[2] != 0 || packet[3] != 0 || key.Length != ControlMessages.PskSize)
        {
            return false;
        }

        Span<byte> digest = stackalloc byte[32];
        try
        {
            ComputeMac(key, packet[..HeaderSize], digest);
            return CryptographicOperations.FixedTimeEquals(digest[..MacSize], packet.Slice(HeaderSize, MacSize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private static void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> header, Span<byte> destination)
    {
        Span<byte> combined = stackalloc byte[MacDomain.Length + HeaderSize];
        try
        {
            MacDomain.CopyTo(combined);
            header.CopyTo(combined[MacDomain.Length..]);
            HMACSHA256.HashData(key, combined, destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
        }
    }
}
