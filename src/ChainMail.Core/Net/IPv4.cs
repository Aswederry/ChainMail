using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace ChainMail.Core.Net;

/// <summary>Helpers for IPv4 addresses held as host-order <see cref="uint"/> (10.0.0.1 == 0x0A000001).</summary>
public static class IPv4
{
    public const uint LimitedBroadcast = 0xFFFFFFFF;

    public static string Format(uint address)
    {
        Span<char> buffer = stackalloc char[15];
        TryFormat(address, buffer, out int written);
        return new string(buffer[..written]);
    }

    /// <summary>Formats an IPv4 address into <paramref name="destination"/> without allocating.</summary>
    public static bool TryFormat(uint address, Span<char> destination, out int charsWritten)
    {
        int pos = 0;
        if (!TryWriteOctet((byte)(address >> 24), destination, ref pos) || pos >= destination.Length)
        {
            charsWritten = 0;
            return false;
        }

        destination[pos++] = '.';
        if (!TryWriteOctet((byte)(address >> 16), destination, ref pos) || pos >= destination.Length)
        {
            charsWritten = 0;
            return false;
        }

        destination[pos++] = '.';
        if (!TryWriteOctet((byte)(address >> 8), destination, ref pos) || pos >= destination.Length)
        {
            charsWritten = 0;
            return false;
        }

        destination[pos++] = '.';
        if (!TryWriteOctet((byte)address, destination, ref pos))
        {
            charsWritten = 0;
            return false;
        }

        charsWritten = pos;
        return true;
    }

    private static bool TryWriteOctet(byte value, Span<char> destination, ref int pos)
    {
        if (value >= 100)
        {
            if (pos + 3 > destination.Length)
            {
                return false;
            }

            destination[pos++] = (char)('0' + (value / 100));
            destination[pos++] = (char)('0' + ((value / 10) % 10));
            destination[pos++] = (char)('0' + (value % 10));
            return true;
        }

        if (value >= 10)
        {
            if (pos + 2 > destination.Length)
            {
                return false;
            }

            destination[pos++] = (char)('0' + (value / 10));
            destination[pos++] = (char)('0' + (value % 10));
            return true;
        }

        if (pos + 1 > destination.Length)
        {
            return false;
        }

        destination[pos++] = (char)('0' + value);
        return true;
    }

    /// <summary>Strictly parses a canonical dotted-quad IPv4 address (no octal, hex, shorthand, or single-integer forms).</summary>
    public static bool TryParse(string? text, out uint address)
    {
        address = 0;
        if (text is null)
        {
            return false;
        }

        return TryParse(text.AsSpan().Trim(), out address);
    }

    /// <summary>Strictly parses a canonical dotted-quad IPv4 address span.</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out uint address)
    {
        address = 0;
        if (text.Length is < 7 or > 15)
        {
            return false;
        }

        uint result = 0;
        int pos = 0;
        for (int octet = 0; octet < 4; octet++)
        {
            int start = pos;
            int value = 0;
            while (pos < text.Length && text[pos] != '.')
            {
                char c = text[pos];
                if (c is < '0' or > '9')
                {
                    return false;
                }

                value = (value * 10) + (c - '0');
                pos++;
                if (pos - start > 3 || value > 255)
                {
                    return false;
                }
            }

            int digits = pos - start;
            if (digits == 0 || (digits > 1 && text[start] == '0'))
            {
                return false;
            }

            result = (result << 8) | (uint)value;

            if (octet < 3)
            {
                if (pos >= text.Length || text[pos] != '.')
                {
                    return false;
                }

                pos++;
            }
            else if (pos != text.Length)
            {
                return false;
            }
        }

        address = result;
        return true;
    }

    public static uint FromIPAddress(IPAddress ip)
    {
        Span<byte> bytes = stackalloc byte[4];
        if (!ip.TryWriteBytes(bytes, out int written) || written != 4)
        {
            throw new ArgumentException("Not an IPv4 address.", nameof(ip));
        }

        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    public static IPAddress ToIPAddress(uint address)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, address);
        return new IPAddress(bytes);
    }

    public static bool IsUnspecified(uint address) => (address >> 24) == 0;

    public static bool IsMulticast(uint address) => (address >> 28) == 0xE;

    public static bool IsReserved(uint address) => (address >> 28) == 0xF;

    public static bool IsLoopback(uint address) => (address >> 24) == 127;

    public static bool IsLinkLocal(uint address) => (address >> 16) == 0xA9FE;

    /// <summary>RFC 1918 private LAN ranges: 10/8, 172.16/12, 192.168/16.</summary>
    public static bool IsRfc1918(uint address) =>
        (address >> 24) == 10 ||
        (address >> 20) == 0xAC1 ||
        (address >> 16) == 0xC0A8;

    /// <summary>RFC 6598 Shared Address Space (CGNAT): 100.64/10.</summary>
    public static bool IsCgnat(uint address) => (address >> 22) == 0x191;

    /// <summary>IANA documentation, benchmarking, and special-purpose ranges not globally routable.</summary>
    public static bool IsDocumentationOrSpecial(uint address) =>
        (address & 0xFFFFFF00) == 0xC0000000 || // 192.0.0.0/24 IETF protocol assignments
        (address & 0xFFFFFF00) == 0xC0000200 || // 192.0.2.0/24 TEST-NET-1
        (address & 0xFFFFFF00) == 0xC0586300 || // 192.88.99.0/24 deprecated 6to4 relay
        (address & 0xFFFE0000) == 0xC6120000 || // 198.18.0.0/15 benchmarking
        (address & 0xFFFFFF00) == 0xC6336400 || // 198.51.100.0/24 TEST-NET-2
        (address & 0xFFFFFF00) == 0xCB007100;   // 203.0.113.0/24 TEST-NET-3

    /// <summary>RFC 1918, CGNAT (100.64/10), loopback and link-local ranges: addresses that aren't reachable from the internet.</summary>
    public static bool IsPrivate(uint address) =>
        IsRfc1918(address) ||
        IsCgnat(address) ||
        IsLoopback(address) ||
        IsLinkLocal(address);

    /// <summary>True only for globally routable unicast IPv4 addresses.</summary>
    public static bool IsPublicUnicast(uint address) =>
        !IsUnspecified(address) &&
        !IsPrivate(address) &&
        !IsMulticast(address) &&
        !IsReserved(address) &&
        !IsDocumentationOrSpecial(address);

    /// <summary>True only for RFC 1918 LAN addresses (excludes loopback, link-local, CGNAT, multicast, broadcast).</summary>
    public static bool IsUsableLan(uint address) => IsRfc1918(address);

    /// <summary>True if <paramref name="subnetBase"/> is a valid ChainMail /16 subnet (10.64.0.0/16–10.254.0.0/16, low 16 bits zero).</summary>
    public static bool IsValidChainMailSubnet(uint subnetBase) =>
        (subnetBase & 0x0000FFFF) == 0 &&
        (subnetBase >> 24) == 10 &&
        ((subnetBase >> 16) & 0xFF) is >= 64 and <= 254;

    /// <summary>True if <paramref name="ip"/> is a valid host address (host bits 1..0xFFFE) within <paramref name="subnetBase"/>.</summary>
    public static bool IsValidHostInSubnet(uint ip, uint subnetBase) =>
        IsValidChainMailSubnet(subnetBase) &&
        (ip & 0xFFFF0000) == subnetBase &&
        (ip & 0x0000FFFF) is >= 1 and <= 0xFFFE;
}
