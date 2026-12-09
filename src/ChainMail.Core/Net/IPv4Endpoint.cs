using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;

namespace ChainMail.Core.Net;

/// <summary>
/// Compact, allocation-free IPv4 address and port. Packs into a <see cref="ulong"/> so it can be
/// published to other threads with a single atomic write.
/// </summary>
public readonly struct IPv4Endpoint : IEquatable<IPv4Endpoint>, ISpanFormattable
{
    public const int WireSize = 6;

    public IPv4Endpoint(uint address, ushort port)
    {
        Address = address;
        Port = port;
    }

    public uint Address { get; }
    public ushort Port { get; }

    public bool IsEmpty => Address == 0 || Port == 0;

    public bool IsValid => Address != 0 && Port != 0;

    public bool IsPrivate => IPv4.IsPrivate(Address);

    public bool IsPublicUnicast => IsValid && IPv4.IsPublicUnicast(Address);

    public bool IsUsableLan => IsValid && IPv4.IsUsableLan(Address);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public ulong Pack() => ((ulong)Address << 16) | Port;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static IPv4Endpoint Unpack(ulong packed) => new((uint)(packed >> 16), (ushort)packed);

    public static IPv4Endpoint FromIPEndPoint(IPEndPoint endPoint) =>
        new(IPv4.FromIPAddress(endPoint.Address), (ushort)endPoint.Port);

    public IPEndPoint ToIPEndPoint() => new(IPv4.ToIPAddress(Address), Port);

    public void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, Address);
        BinaryPrimitives.WriteUInt16BigEndian(destination[4..], Port);
    }

    public static IPv4Endpoint Read(ReadOnlySpan<byte> source) =>
        new(BinaryPrimitives.ReadUInt32BigEndian(source), BinaryPrimitives.ReadUInt16BigEndian(source[4..]));

    /// <summary>Fills an IPv4 <see cref="SocketAddress"/> (sockaddr_in) in place.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void WriteTo(SocketAddress socketAddress)
    {
        if (socketAddress.Family != AddressFamily.InterNetwork || socketAddress.Size < 8)
        {
            throw new ArgumentException("SocketAddress must be an IPv4 address of at least 8 bytes.", nameof(socketAddress));
        }

        Span<byte> buffer = socketAddress.Buffer.Span;
        BinaryPrimitives.WriteUInt16BigEndian(buffer[2..], Port);
        BinaryPrimitives.WriteUInt32BigEndian(buffer[4..], Address);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static IPv4Endpoint FromSocketAddress(SocketAddress socketAddress)
    {
        if (socketAddress.Family != AddressFamily.InterNetwork || socketAddress.Size < 8)
        {
            return default;
        }

        ReadOnlySpan<byte> buffer = socketAddress.Buffer.Span;
        return new IPv4Endpoint(BinaryPrimitives.ReadUInt32BigEndian(buffer[4..]), BinaryPrimitives.ReadUInt16BigEndian(buffer[2..]));
    }

    /// <summary>Strictly parses "a.b.c.d:port" with a canonical IPv4 address and non-zero port (1..65535).</summary>
    public static bool TryParse(string? text, out IPv4Endpoint endpoint)
    {
        endpoint = default;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        ReadOnlySpan<char> span = text.AsSpan().Trim();
        int colon = span.IndexOf(':');
        if (colon <= 0 || colon != span.LastIndexOf(':') || colon == span.Length - 1)
        {
            return false;
        }

        ReadOnlySpan<char> ipPart = span[..colon];
        ReadOnlySpan<char> portPart = span[(colon + 1)..];
        if (!IPv4.TryParse(ipPart, out uint address) || address == 0)
        {
            return false;
        }

        if (!ushort.TryParse(portPart, NumberStyles.None, CultureInfo.InvariantCulture, out ushort port) || port == 0)
        {
            return false;
        }

        if (portPart.Length > 1 && portPart[0] == '0')
        {
            return false;
        }

        endpoint = new IPv4Endpoint(address, port);
        return true;
    }

    public bool Equals(IPv4Endpoint other) => Address == other.Address && Port == other.Port;
    public override bool Equals(object? obj) => obj is IPv4Endpoint other && Equals(other);
    public override int GetHashCode() => Pack().GetHashCode();
    public static bool operator ==(IPv4Endpoint a, IPv4Endpoint b) => a.Equals(b);
    public static bool operator !=(IPv4Endpoint a, IPv4Endpoint b) => !a.Equals(b);

    public bool TryFormat(Span<char> destination, out int charsWritten, ReadOnlySpan<char> format = default, IFormatProvider? provider = null)
    {
        if (!IPv4.TryFormat(Address, destination, out int ipLen) || ipLen >= destination.Length)
        {
            charsWritten = 0;
            return false;
        }

        destination[ipLen] = ':';
        if (!Port.TryFormat(destination[(ipLen + 1)..], out int portLen, default, CultureInfo.InvariantCulture))
        {
            charsWritten = 0;
            return false;
        }

        charsWritten = ipLen + 1 + portLen;
        return true;
    }

    public string ToString(string? format, IFormatProvider? formatProvider) => ToString();

    public override string ToString()
    {
        Span<char> buffer = stackalloc char[21]; // "255.255.255.255:65535"
        TryFormat(buffer, out int written);
        return new string(buffer[..written]);
    }
}
