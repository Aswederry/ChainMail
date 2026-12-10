using System.Buffers.Binary;
using System.Text;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

/// <summary>Sequential little-endian writer over a span. Messages are sized up front, so overflow is a bug and throws.</summary>
internal ref struct SpanWriter
{
    private readonly Span<byte> _buffer;
    private int _position;

    public SpanWriter(Span<byte> buffer)
    {
        _buffer = buffer;
        _position = 0;
    }

    public readonly int Position => _position;

    public readonly int Remaining => _buffer.Length - _position;

    public readonly Span<byte> Written => _buffer[.._position];

    public void U8(byte value) => Take(1)[0] = value;

    public void U16(ushort value) => BinaryPrimitives.WriteUInt16LittleEndian(Take(2), value);

    public void U32(uint value) => BinaryPrimitives.WriteUInt32LittleEndian(Take(4), value);

    public void U64(ulong value) => BinaryPrimitives.WriteUInt64LittleEndian(Take(8), value);

    public void Bytes(scoped ReadOnlySpan<byte> value) => value.CopyTo(Take(value.Length));

    public void Node(NodeId id) => id.Write(Take(NodeId.Size));

    public void Network(NetworkId id) => id.Write(Take(NetworkId.Size));

    public void Endpoint(IPv4Endpoint endpoint) => endpoint.Write(Take(IPv4Endpoint.WireSize));

    /// <summary>Writes a count byte followed by up to <paramref name="max"/> endpoints.</summary>
    public void Endpoints(IReadOnlyList<IPv4Endpoint> endpoints, int max)
    {
        int count = Math.Min(endpoints.Count, max);
        U8((byte)count);
        for (int i = 0; i < count; i++)
        {
            Endpoint(endpoints[i]);
        }
    }

    /// <summary>Writes a count byte followed by up to <paramref name="max"/> endpoints from a span.</summary>
    public void Endpoints(scoped ReadOnlySpan<IPv4Endpoint> endpoints, int max)
    {
        int count = Math.Min(endpoints.Length, max);
        U8((byte)count);
        for (int i = 0; i < count; i++)
        {
            Endpoint(endpoints[i]);
        }
    }

    /// <summary>Writes a length byte and UTF-8 text, truncated on a Unicode scalar boundary to fit <paramref name="maxBytes"/>.</summary>
    public void Text(string value, int maxBytes)
    {
        ArgumentNullException.ThrowIfNull(value);
        Text(value.AsSpan(), maxBytes);
    }

    /// <summary>Like <see cref="Text(ReadOnlySpan{char}, int)"/> with a two-byte length, for longer text such as chat.</summary>
    public void LongText(scoped ReadOnlySpan<char> value, int maxBytes)
    {
        maxBytes = Math.Clamp(maxBytes, 0, ushort.MaxValue);
        (int byteCount, int charCount) = Fit(value, maxBytes);
        Span<byte> destination = Take(2 + byteCount);
        BinaryPrimitives.WriteUInt16LittleEndian(destination, (ushort)byteCount);
        if (byteCount > 0 && Encoding.UTF8.GetBytes(value[..charCount], destination[2..]) != byteCount)
        {
            throw new InvalidOperationException("Unexpected UTF-8 byte count.");
        }
    }

    /// <summary>How much of the text fits in <paramref name="maxBytes"/> of UTF-8, cut between characters.</summary>
    private static (int Bytes, int Chars) Fit(scoped ReadOnlySpan<char> value, int maxBytes)
    {
        int byteCount = 0;
        int charCount = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            int runeBytes = rune.Utf8SequenceLength;
            if (byteCount + runeBytes > maxBytes)
            {
                break;
            }

            byteCount += runeBytes;
            charCount += rune.Utf16SequenceLength;
        }

        return (byteCount, charCount);
    }

    /// <summary>Writes a length byte and UTF-8 text, truncated on a Unicode scalar boundary to fit <paramref name="maxBytes"/>.</summary>
    public void Text(scoped ReadOnlySpan<char> value, int maxBytes)
    {
        maxBytes = Math.Clamp(maxBytes, 0, 255);

        int byteCount = 0;
        int charCount = 0;
        foreach (Rune rune in value.EnumerateRunes())
        {
            int runeBytes = rune.Utf8SequenceLength;
            if (byteCount + runeBytes > maxBytes)
            {
                break;
            }

            byteCount += runeBytes;
            charCount += rune.Utf16SequenceLength;
        }

        Span<byte> destination = Take(1 + byteCount);
        destination[0] = (byte)byteCount;
        if (byteCount > 0)
        {
            int written = Encoding.UTF8.GetBytes(value[..charCount], destination[1..]);
            if (written != byteCount)
            {
                throw new InvalidOperationException("Unexpected UTF-8 byte count.");
            }
        }
    }

    private Span<byte> Take(int count)
    {
        if (count < 0 || count > _buffer.Length - _position)
        {
            throw new InvalidOperationException("Message buffer too small.");
        }

        Span<byte> slice = _buffer.Slice(_position, count);
        _position += count;
        return slice;
    }
}
