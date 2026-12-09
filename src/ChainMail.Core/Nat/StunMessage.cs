using System.Buffers.Binary;
using ChainMail.Core.Net;

namespace ChainMail.Core.Nat;

/// <summary>Minimal RFC 5389 STUN: build a Binding Request, parse the mapped address from a success response.</summary>
internal static class StunMessage
{
    public const uint MagicCookie = 0x2112A442;
    public const int HeaderSize = 20;
    public const int TransactionIdSize = 12;

    private const ushort BindingRequest = 0x0001;
    private const ushort BindingSuccess = 0x0101;
    private const ushort AttrMappedAddress = 0x0001;
    private const ushort AttrXorMappedAddress = 0x0020;

    public static bool IsStun(ReadOnlySpan<byte> datagram) =>
        datagram.Length >= HeaderSize &&
        (datagram[0] & 0xC0) == 0 &&
        BinaryPrimitives.ReadUInt32BigEndian(datagram[4..]) == MagicCookie;

    public static int WriteBindingRequest(Span<byte> destination, ReadOnlySpan<byte> transactionId)
    {
        if (destination.Length < HeaderSize)
        {
            throw new ArgumentException("Destination buffer too small for STUN header.", nameof(destination));
        }

        if (transactionId.Length != TransactionIdSize)
        {
            throw new ArgumentException("STUN transaction ID must be 12 bytes.", nameof(transactionId));
        }

        BinaryPrimitives.WriteUInt16BigEndian(destination, BindingRequest);
        BinaryPrimitives.WriteUInt16BigEndian(destination[2..], 0);
        BinaryPrimitives.WriteUInt32BigEndian(destination[4..], MagicCookie);
        transactionId.CopyTo(destination[8..HeaderSize]);
        return HeaderSize;
    }

    public static bool TryParseBindingSuccess(ReadOnlySpan<byte> datagram, Span<byte> transactionId, out IPv4Endpoint mapped)
    {
        mapped = default;
        if (transactionId.Length < TransactionIdSize ||
            !IsStun(datagram) ||
            BinaryPrimitives.ReadUInt16BigEndian(datagram) != BindingSuccess)
        {
            return false;
        }

        int length = BinaryPrimitives.ReadUInt16BigEndian(datagram[2..]);
        if ((length & 3) != 0 || HeaderSize + length != datagram.Length)
        {
            return false;
        }

        datagram.Slice(8, TransactionIdSize).CopyTo(transactionId);
        ReadOnlySpan<byte> attributes = datagram.Slice(HeaderSize, length);
        IPv4Endpoint? plain = null;
        while (attributes.Length > 0)
        {
            if (attributes.Length < 4)
            {
                return false;
            }

            ushort type = BinaryPrimitives.ReadUInt16BigEndian(attributes);
            int valueLength = BinaryPrimitives.ReadUInt16BigEndian(attributes[2..]);
            int padded = (valueLength + 3) & ~3;
            if (4 + valueLength > attributes.Length || 4 + padded > attributes.Length)
            {
                return false;
            }

            ReadOnlySpan<byte> value = attributes.Slice(4, valueLength);
            bool isIPv4 = valueLength == 8 && value[0] == 0 && value[1] == 0x01;
            if (type == AttrXorMappedAddress && isIPv4)
            {
                ushort port = (ushort)(BinaryPrimitives.ReadUInt16BigEndian(value[2..]) ^ (MagicCookie >> 16));
                uint address = BinaryPrimitives.ReadUInt32BigEndian(value[4..]) ^ MagicCookie;
                var endpoint = new IPv4Endpoint(address, port);
                if (!endpoint.IsPublicUnicast)
                {
                    return false;
                }

                mapped = endpoint;
                return true;
            }

            if (type == AttrMappedAddress && isIPv4)
            {
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(value[2..]);
                uint address = BinaryPrimitives.ReadUInt32BigEndian(value[4..]);
                var endpoint = new IPv4Endpoint(address, port);
                if (endpoint.IsPublicUnicast)
                {
                    plain = endpoint;
                }
            }

            attributes = attributes[(4 + padded)..];
        }

        if (plain is { } p)
        {
            mapped = p;
            return true;
        }

        return false;
    }
}
