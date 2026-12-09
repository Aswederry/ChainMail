using System.Buffers.Binary;
using System.Text;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

/// <summary>
/// Sequential little-endian reader for untrusted input. Never throws: reading past the end marks
/// the reader as failed and returns zeros, so callers check <see cref="Ok"/> once at the end.
/// </summary>
internal ref struct SpanReader
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly ReadOnlySpan<byte> _buffer;
    private int _position;
    private bool _failed;

    public SpanReader(ReadOnlySpan<byte> buffer)
    {
        _buffer = buffer;
        _position = 0;
        _failed = false;
    }

    public readonly bool Ok => !_failed;

    public readonly int Remaining => _failed ? 0 : _buffer.Length - _position;

    public byte U8()
    {
        ReadOnlySpan<byte> s = Take(1);
        return s.IsEmpty ? (byte)0 : s[0];
    }

    public ushort U16()
    {
        ReadOnlySpan<byte> s = Take(2);
        return s.Length == 2 ? BinaryPrimitives.ReadUInt16LittleEndian(s) : (ushort)0;
    }

    public uint U32()
    {
        ReadOnlySpan<byte> s = Take(4);
        return s.Length == 4 ? BinaryPrimitives.ReadUInt32LittleEndian(s) : 0;
    }

    public ulong U64()
    {
        ReadOnlySpan<byte> s = Take(8);
        return s.Length == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(s) : 0;
    }

    public ReadOnlySpan<byte> Bytes(int count) => Take(count);

    public NodeId Node()
    {
        ReadOnlySpan<byte> s = Take(NodeId.Size);
        return s.Length == NodeId.Size ? NodeId.Read(s) : default;
    }

    public NetworkId Network()
    {
        ReadOnlySpan<byte> s = Take(NetworkId.Size);
        return s.Length == NetworkId.Size ? NetworkId.Read(s) : default;
    }

    public IPv4Endpoint Endpoint()
    {
        ReadOnlySpan<byte> s = Take(IPv4Endpoint.WireSize);
        return s.Length == IPv4Endpoint.WireSize ? IPv4Endpoint.Read(s) : default;
    }

    public IPv4Endpoint[] Endpoints(int max)
    {
        int count = U8();
        if (_failed || count > max || count * IPv4Endpoint.WireSize > Remaining)
        {
            _failed = true;
            return [];
        }

        if (count == 0)
        {
            return [];
        }

        var result = new IPv4Endpoint[count];
        for (int i = 0; i < count; i++)
        {
            IPv4Endpoint ep = Endpoint();
            if (_failed || ep.Address == 0 || ep.Port == 0)
            {
                _failed = true;
                return [];
            }

            result[i] = ep;
        }

        return result;
    }

    public int EndpointsInto(scoped Span<IPv4Endpoint> destination, int max)
    {
        int count = U8();
        if (_failed || count > max || count > destination.Length || count * IPv4Endpoint.WireSize > Remaining)
        {
            _failed = true;
            return 0;
        }

        for (int i = 0; i < count; i++)
        {
            IPv4Endpoint ep = Endpoint();
            if (_failed || ep.Address == 0 || ep.Port == 0)
            {
                _failed = true;
                return 0;
            }

            destination[i] = ep;
        }

        return count;
    }

    public string Text(int maxBytes = 64)
    {
        int cappedMax = Math.Clamp(maxBytes, 0, 255);
        Span<char> chars = stackalloc char[cappedMax];
        int charCount = TextInto(chars, cappedMax);
        return _failed || charCount == 0 ? "" : new string(chars[..charCount]);
    }

    /// <summary>Reads text written by <see cref="SpanWriter.LongText"/>.</summary>
    public string LongText(int maxBytes)
    {
        int length = U16();
        if (_failed || length > maxBytes || length > Remaining)
        {
            _failed = true;
            return "";
        }

        char[] chars = new char[length];
        int count = Decode(Take(length), chars);
        return _failed || count == 0 ? "" : new string(chars, 0, count);
    }

    public int TextInto(scoped Span<char> destination, int maxBytes = 64)
    {
        int length = U8();
        if (_failed || length > maxBytes)
        {
            _failed = true;
            return 0;
        }

        return length == 0 ? 0 : Decode(Take(length), destination);
    }

    /// <summary>Strict UTF-8, with control and direction-changing characters dropped.</summary>
    private int Decode(ReadOnlySpan<byte> s, scoped Span<char> destination)
    {
        if (_failed || s.Length == 0)
        {
            return 0;
        }

        int decoded;
        try
        {
            decoded = StrictUtf8.GetChars(s, destination);
        }
        catch (Exception ex) when (ex is DecoderFallbackException or ArgumentException)
        {
            _failed = true;
            return 0;
        }

        int write = 0;
        for (int i = 0; i < decoded; i++)
        {
            char c = destination[i];
            if (!IsDisallowedChar(c))
            {
                destination[write++] = c;
            }
        }

        return write;
    }

    public ReadOnlySpan<byte> Rest()
    {
        if (_failed)
        {
            return ReadOnlySpan<byte>.Empty;
        }

        ReadOnlySpan<byte> rest = _buffer[_position..];
        _position = _buffer.Length;
        return rest;
    }

    internal static string SanitizeText(string text)
    {
        bool needsStrip = false;
        foreach (char c in text)
        {
            if (IsDisallowedChar(c))
            {
                needsStrip = true;
                break;
            }
        }

        if (!needsStrip)
        {
            return text;
        }

        if (text.Length <= 256)
        {
            Span<char> buf = stackalloc char[text.Length];
            int write = 0;
            foreach (char c in text)
            {
                if (!IsDisallowedChar(c))
                {
                    buf[write++] = c;
                }
            }

            return write == 0 ? "" : new string(buf[..write]);
        }

        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            if (!IsDisallowedChar(c))
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }

    private static bool IsDisallowedChar(char c) =>
        char.IsControl(c) ||
        c is '\u061C' or '\u200E' or '\u200F' ||
        c is >= '\u202A' and <= '\u202E' ||
        c is >= '\u2066' and <= '\u2069';

    private ReadOnlySpan<byte> Take(int count)
    {
        if (_failed || count < 0 || count > _buffer.Length - _position)
        {
            _failed = true;
            return ReadOnlySpan<byte>.Empty;
        }

        ReadOnlySpan<byte> slice = _buffer.Slice(_position, count);
        _position += count;
        return slice;
    }
}
