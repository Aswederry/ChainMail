using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Crypto;

namespace ChainMail.Core.Model;

/// <summary>128-bit identifier of a node: the first 16 bytes of SHA-256 of its static public key.</summary>
public readonly struct NodeId : IEquatable<NodeId>, IComparable<NodeId>
{
    public const int Size = 16;

    private readonly ulong _hi;
    private readonly ulong _lo;

    public NodeId(ulong hi, ulong lo)
    {
        _hi = hi;
        _lo = lo;
    }

    public bool IsEmpty => _hi == 0 && _lo == 0;

    public static NodeId FromPublicKey(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != P256.PublicKeySize)
        {
            throw new ArgumentException($"Public key must be {P256.PublicKeySize} bytes.", nameof(publicKey));
        }

        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(publicKey, hash);
        return Read(hash);
    }

    public static NodeId Read(ReadOnlySpan<byte> source) =>
        new(BinaryPrimitives.ReadUInt64BigEndian(source), BinaryPrimitives.ReadUInt64BigEndian(source[8..]));

    public void Write(Span<byte> destination)
    {
        BinaryPrimitives.WriteUInt64BigEndian(destination, _hi);
        BinaryPrimitives.WriteUInt64BigEndian(destination[8..], _lo);
    }

    public static NodeId Parse(string hex)
    {
        if (hex is null)
        {
            throw new FormatException("A node id is 32 hex characters.");
        }

        byte[] bytes = Convert.FromHexString(hex);
        if (bytes.Length != Size)
        {
            throw new FormatException("A node id is 32 hex characters.");
        }

        return Read(bytes);
    }

    public bool Equals(NodeId other) => _hi == other._hi && _lo == other._lo;
    public override bool Equals(object? obj) => obj is NodeId other && Equals(other);
    public override int GetHashCode() => HashCode.Combine(_hi, _lo);

    public int CompareTo(NodeId other)
    {
        int c = _hi.CompareTo(other._hi);
        return c != 0 ? c : _lo.CompareTo(other._lo);
    }

    public static bool operator ==(NodeId a, NodeId b) => a.Equals(b);
    public static bool operator !=(NodeId a, NodeId b) => !a.Equals(b);
    public static bool operator <(NodeId a, NodeId b) => a.CompareTo(b) < 0;
    public static bool operator >(NodeId a, NodeId b) => a.CompareTo(b) > 0;

    public override string ToString()
    {
        Span<byte> bytes = stackalloc byte[Size];
        Write(bytes);
        return Convert.ToHexStringLower(bytes);
    }

    public string ToShortString()
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)(_hi >> 32));
        return Convert.ToHexStringLower(bytes);
    }
}
