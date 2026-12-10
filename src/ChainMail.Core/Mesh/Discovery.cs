using System.Buffers.Binary;

namespace ChainMail.Core.Mesh;

/// <summary>
/// Rules for LAN discovery traffic (UDP broadcast and multicast) crossing ChainMail. Works on IPv4 packets
/// whose header the caller has already checked.
/// </summary>
internal static class Discovery
{
    /// <summary>
    /// Windows' own name and service discovery, which it sends on every adapter: multicast DNS (5353), LLMNR
    /// (5355), SSDP (1900), WS-Discovery (3702), NetBIOS (137, 138) and DHCP (67, 68). None of it is a game,
    /// it costs every member traffic all day, and it tells them this computer's name and services.
    /// </summary>
    public static bool IsSystemChatter(ReadOnlySpan<byte> packet, int headerLength)
    {
        if (IsLaterFragment(packet) || packet.Length < headerLength + 4)
        {
            return false;
        }

        ushort sourcePort = BinaryPrimitives.ReadUInt16BigEndian(packet[headerLength..]);
        ushort destinationPort = BinaryPrimitives.ReadUInt16BigEndian(packet[(headerLength + 2)..]);
        return destinationPort is 5353 or 5355 or 1900 or 3702 or 137 or 138 or 67 or 68 ||
               sourcePort is 67 or 68;
    }

    /// <summary>
    /// Copies <paramref name="packet"/> into <paramref name="destination"/> with a new source address, fixing
    /// the IP and UDP checksums. Returns the length, or 0 if it doesn't fit.
    /// </summary>
    public static int CopyWithSource(ReadOnlySpan<byte> packet, int headerLength, uint newSource, Span<byte> destination) =>
        CopyWithAddresses(packet, headerLength, newSource, BinaryPrimitives.ReadUInt32BigEndian(packet[16..]), destination);

    /// <summary>As <see cref="CopyWithSource"/>, also changing the destination address.</summary>
    public static int CopyWithAddresses(ReadOnlySpan<byte> packet, int headerLength, uint newSource, uint newDestination, Span<byte> destination)
    {
        if (packet.Length > destination.Length)
        {
            return 0;
        }

        packet.CopyTo(destination);
        Span<byte> copy = destination[..packet.Length];
        uint oldSource = BinaryPrimitives.ReadUInt32BigEndian(copy[12..]);
        uint oldDestination = BinaryPrimitives.ReadUInt32BigEndian(copy[16..]);
        BinaryPrimitives.WriteUInt32BigEndian(copy[12..], newSource);
        BinaryPrimitives.WriteUInt32BigEndian(copy[16..], newDestination);

        copy[10] = 0;
        copy[11] = 0;
        BinaryPrimitives.WriteUInt16BigEndian(copy[10..], InternetChecksum(copy[..headerLength]));

        // The UDP checksum covers the source address too. Zero means "none", which stays as it is.
        if (!IsLaterFragment(copy) && copy.Length >= headerLength + 8)
        {
            Span<byte> field = copy[(headerLength + 6)..];
            ushort checksum = BinaryPrimitives.ReadUInt16BigEndian(field);
            if (checksum != 0)
            {
                checksum = AdjustChecksum(checksum, oldSource, newSource);
                checksum = AdjustChecksum(checksum, oldDestination, newDestination);
                BinaryPrimitives.WriteUInt16BigEndian(field, checksum == 0 ? (ushort)0xFFFF : checksum);
            }
        }

        return packet.Length;
    }

    /// <summary>Only the first fragment of a split packet carries the UDP header.</summary>
    private static bool IsLaterFragment(ReadOnlySpan<byte> packet) =>
        (BinaryPrimitives.ReadUInt16BigEndian(packet[6..]) & 0x1FFF) != 0;

    internal static ushort InternetChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        int i = 0;
        for (; i + 1 < data.Length; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data[i..]);
        }

        if (i < data.Length)
        {
            sum += (uint)(data[i] << 8);
        }

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    /// <summary>Updates a checksum for one changed 32-bit field (RFC 1624).</summary>
    private static ushort AdjustChecksum(ushort checksum, uint oldValue, uint newValue)
    {
        uint sum = (ushort)~checksum;
        sum += (uint)(ushort)~(oldValue >> 16) + (ushort)~(oldValue & 0xFFFF);
        sum += (newValue >> 16) + (newValue & 0xFFFF);
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }
}
