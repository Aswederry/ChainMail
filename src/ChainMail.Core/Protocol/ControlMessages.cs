using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

internal readonly record struct WelcomeMessage(NetworkId NetworkId, string NetworkName, byte[] Psk, uint SubnetBase, uint AssignedIp);

/// <summary>
/// Encoders and decoders for the control messages carried inside encrypted transport packets.
/// Writers return the encoded length; readers take the body (the bytes after the kind byte).
/// </summary>
internal static class ControlMessages
{
    public const int PskSize = 32;
    public const int RelayHeaderSize = 1 + NodeId.Size;

    public static int WritePing(Span<byte> destination, long timestamp)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Ping);
        w.U64((ulong)timestamp);
        return w.Position;
    }

    public static bool TryReadPing(ReadOnlySpan<byte> body, out long timestamp)
    {
        var r = new SpanReader(body);
        timestamp = (long)r.U64();
        return r.Ok && r.Remaining == 0;
    }

    /// <summary>Pong echoes the ping time and reports the endpoint the ping arrived from (empty if relayed).</summary>
    public static int WritePong(Span<byte> destination, long echoedTimestamp, IPv4Endpoint observed)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Pong);
        w.U64((ulong)echoedTimestamp);
        w.Endpoint(observed);
        return w.Position;
    }

    public static bool TryReadPong(ReadOnlySpan<byte> body, out long echoedTimestamp, out IPv4Endpoint observed)
    {
        var r = new SpanReader(body);
        echoedTimestamp = (long)r.U64();
        observed = r.Endpoint();
        return r.Ok && r.Remaining == 0;
    }

    public static int WriteWelcome(Span<byte> destination, in WelcomeMessage welcome)
    {
        if (welcome.Psk.Length != PskSize)
        {
            throw new ArgumentException($"Network PSK must be {PskSize} bytes.", nameof(welcome));
        }

        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Welcome);
        w.Network(welcome.NetworkId);
        w.Bytes(welcome.Psk);
        w.U32(welcome.SubnetBase);
        w.U32(welcome.AssignedIp);
        w.Text(welcome.NetworkName, 64);
        return w.Position;
    }

    public static bool TryReadWelcome(ReadOnlySpan<byte> body, out WelcomeMessage welcome)
    {
        var r = new SpanReader(body);
        NetworkId id = r.Network();
        byte[] psk = r.Bytes(PskSize).ToArray();
        uint subnet = r.U32();
        uint ip = r.U32();
        string name = r.Text(64);
        welcome = new WelcomeMessage(id, name, psk, subnet, ip);
        return r.Ok && r.Remaining == 0 && psk.Length == PskSize;
    }

    public const int MaxAppVersionBytes = 24;

    /// <summary>Sent on every new connection: our protocol range and app version (see <see cref="ProtocolInfo"/>).</summary>
    public static int WriteHello(Span<byte> destination)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Hello);
        w.U16(ProtocolInfo.Version);
        w.U16(ProtocolInfo.MinCompatible);
        w.Text(ProtocolInfo.AppVersion, MaxAppVersionBytes);
        return w.Position;
    }

    /// <summary>Later versions may append fields, so trailing bytes are allowed.</summary>
    public static bool TryReadHello(ReadOnlySpan<byte> body, out ushort version, out ushort minCompatible, out string appVersion)
    {
        var r = new SpanReader(body);
        version = r.U16();
        minCompatible = r.U16();
        appVersion = r.Text(MaxAppVersionBytes);
        return r.Ok && version > 0;
    }

    public static int WriteKindOnly(Span<byte> destination, MessageKind kind)
    {
        if (destination.Length < 1)
        {
            throw new InvalidOperationException("Message buffer too small.");
        }

        destination[0] = (byte)kind;
        return 1;
    }

    /// <summary>Writes as many records as fit, starting at <paramref name="next"/>, which is advanced.</summary>
    public static int WriteRoster(Span<byte> destination, IReadOnlyList<MemberRecord> records, ref int next)
    {
        var w = new SpanWriter(destination[..WireFormat.MaxControlMessage]);
        w.U8((byte)MessageKind.Roster);
        int countPosition = w.Position;
        w.U8(0);
        int count = 0;
        while (next < records.Count && count < 255 && w.Remaining >= MemberRecord.MaxEncodedSize)
        {
            records[next].Write(ref w);
            next++;
            count++;
        }

        destination[countPosition] = (byte)count;
        return w.Position;
    }

    public static List<MemberRecord>? TryReadRoster(
        ReadOnlySpan<byte> body,
        NetworkId networkId,
        Func<NodeId, MemberRecord?>? knownLookup = null)
    {
        var r = new SpanReader(body);
        int count = r.U8();
        if (!r.Ok)
        {
            return null;
        }

        if (count == 0)
        {
            return r.Remaining == 0 ? [] : null;
        }

        if (count * MemberRecord.MinEncodedSize > r.Remaining)
        {
            return null;
        }

        var records = new List<MemberRecord>(Math.Min(count, r.Remaining / MemberRecord.MinEncodedSize));
        for (int i = 0; i < count; i++)
        {
            if (!MemberRecord.Read(ref r, networkId, out MemberRecord? record, knownLookup))
            {
                return null;
            }

            records.Add(record);
        }

        return r.Ok && r.Remaining == 0 ? records : null;
    }

    public static int WriteNeighbors(Span<byte> destination, IReadOnlyList<NodeId> neighbors)
    {
        var w = new SpanWriter(destination[..WireFormat.MaxControlMessage]);
        w.U8((byte)MessageKind.Neighbors);
        int count = Math.Min(neighbors.Count, (WireFormat.MaxControlMessage - 2) / NodeId.Size);
        w.U8((byte)Math.Min(count, 255));
        for (int i = 0; i < count && i < 255; i++)
        {
            w.Node(neighbors[i]);
        }

        return w.Position;
    }

    public static HashSet<NodeId>? TryReadNeighbors(ReadOnlySpan<byte> body)
    {
        var r = new SpanReader(body);
        int count = r.U8();
        if (!r.Ok || r.Remaining != count * NodeId.Size)
        {
            return null;
        }

        var result = new HashSet<NodeId>(count);
        for (int i = 0; i < count; i++)
        {
            result.Add(r.Node());
        }

        return r.Ok && r.Remaining == 0 ? result : null;
    }

    /// <summary>Parses a Neighbors control message into an existing set without allocating a new <see cref="HashSet{T}"/>.</summary>
    public static bool TryReadNeighbors(ReadOnlySpan<byte> body, HashSet<NodeId> destination)
    {
        var r = new SpanReader(body);
        int count = r.U8();
        if (!r.Ok || r.Remaining != count * NodeId.Size)
        {
            return false;
        }

        destination.Clear();
        for (int i = 0; i < count; i++)
        {
            destination.Add(r.Node());
        }

        return r.Ok && r.Remaining == 0;
    }

    public static int WriteCallMeMaybe(Span<byte> destination, IReadOnlyList<IPv4Endpoint> candidates)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.CallMeMaybe);
        w.Endpoints(candidates, MemberRecord.MaxCandidates);
        return w.Position;
    }

    public static IPv4Endpoint[]? TryReadCallMeMaybe(ReadOnlySpan<byte> body)
    {
        var r = new SpanReader(body);
        IPv4Endpoint[] endpoints = r.Endpoints(MemberRecord.MaxCandidates);
        return r.Ok && r.Remaining == 0 ? endpoints : null;
    }

    public static int WriteProbe(Span<byte> destination, MessageKind kind, ulong nonce)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)kind);
        w.U64(nonce);
        return w.Position;
    }

    public static bool TryReadProbe(ReadOnlySpan<byte> body, out ulong nonce)
    {
        var r = new SpanReader(body);
        nonce = r.U64();
        return r.Ok && r.Remaining == 0;
    }

    /// <summary>Writes the 17-byte relay header (kind + node id); the packet follows directly after.</summary>
    public static int WriteRelayHeader(Span<byte> destination, MessageKind kind, NodeId node)
    {
        if (destination.Length < RelayHeaderSize)
        {
            throw new InvalidOperationException("Message buffer too small.");
        }

        destination[0] = (byte)kind;
        node.Write(destination[1..]);
        return RelayHeaderSize;
    }
}
