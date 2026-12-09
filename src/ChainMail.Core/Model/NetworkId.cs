using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ChainMail.Core.Model;

/// <summary>Random 128-bit identifier of a ChainMail network.</summary>
public readonly struct NetworkId : IEquatable<NetworkId>
{
    public const int Size = 16;

    private readonly ulong _hi;
    private readonly ulong _lo;

    public NetworkId(ulong hi, ulong lo)
    {
        _hi = hi;
        _lo = lo;
    }

    public bool IsEmpty => _hi == 0 && _lo == 0;

    public static NetworkId NewRandom()
    {
        Span<byte> bytes = stackalloc byte[Size];
        RandomNumberGenerator.Fill(bytes);
        return Read(bytes);
    }

    public static NetworkId Read(ReadOnlySpan<byte> source) =>
        new(BinaryPrimitives.ReadUInt64BigEndian(source), BinaryPrimitives.ReadUInt64BigEndian(source[8..]));

    public void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination, _hi);
        BinaryPrimitives.WriteUInt64BigEndian(destination[8..], _lo);
    }

    public static NetworkId Parse(string hex)
    {
        if (hex is null)
        {
            throw new FormatException("A network id is 32 hex characters.");
        }

        byte[] bytes = Convert.FromHexString(hex);
        if (bytes.Length != Size)
        {
            throw new FormatException("A network id is 32 hex characters.");
        }

        return Read(bytes);
    }

    public bool Equals(NetworkId other) => _hi == other._hi && _lo == other._lo;
    public override bool Equals(object? obj) => obj is NetworkId other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_hi, _lo);
    public static bool operator ==(NetworkId a, NetworkId b) => a.Equals(b);
    public static bool operator !=(NetworkId a, NetworkId b) => !a.Equals(b);

    public override string ToString()
    {
        Span<byte> bytes = stackalloc byte[Size];
        Write(bytes);
        return Convert.ToHexStringLower(bytes);
    }
}
