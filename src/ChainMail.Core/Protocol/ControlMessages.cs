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

    /// <summary>App versions longer than this are cut off for display; the wire allows up to 255 bytes.</summary>
    public const int MaxAppVersionChars = 24;

    private const byte HelloFlagHaveYours = 0x01;

    /// <summary>
    /// Sent on every new session: our protocol range and app version (see <see cref="ProtocolInfo"/>).
    /// <paramref name="haveYours"/> tells the peer its own Hello arrived, so it can stop resending.
    /// Layout: u16 version, u16 oldest compatible, text app version, u8 flags. Later versions may append fields.
    /// </summary>
    public static int WriteHello(Span<byte> destination, bool haveYours)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Hello);
        w.U16(ProtocolInfo.Version);
        w.U16(ProtocolInfo.MinCompatible);
        w.Text(ProtocolInfo.AppVersion, MaxAppVersionChars);
        w.U8(haveYours ? HelloFlagHaveYours : (byte)0);
        return w.Position;
    }

    /// <summary>Trailing bytes (fields added by later versions) are allowed.</summary>
    public static bool TryReadHello(ReadOnlySpan<byte> body, out ushort version, out ushort minCompatible, out string appVersion, out bool hasOurs)
    {
        var r = new SpanReader(body);
        version = r.U16();
        minCompatible = r.U16();
        appVersion = CleanVersionText(r.Text(255));
        byte flags = r.Ok && r.Remaining > 0 ? r.U8() : (byte)0;
        hasOurs = (flags & HelloFlagHaveYours) != 0;
        return r.Ok && version > 0 && minCompatible > 0 && minCompatible <= version;
    }

    /// <summary>Keeps only characters a version can contain ("0.2.0", "1.0.0-beta+3"), so a peer can't put text in the UI.</summary>
    private static string CleanVersionText(string text)
    {
        Span<char> kept = stackalloc char[MaxAppVersionChars];
        int count = 0;
        foreach (char c in text)
        {
            if (count == kept.Length)
            {
                break;
            }

            if (char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '+')
            {
                kept[count++] = c;
            }
        }

        return new string(kept[..count]);
    }

    public static int WritePolicy(Span<byte> destination, NetworkPolicy policy)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Policy);
        policy.Write(ref w);
        return w.Position;
    }

    public static bool TryReadPolicy(ReadOnlySpan<byte> body, NetworkId networkId, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out NetworkPolicy? policy)
    {
        var r = new SpanReader(body);
        return NetworkPolicy.TryRead(ref r, networkId, out policy) && r.Remaining == 0;
    }

    /// <summary>Asks for the policies after <paramref name="haveVersion"/>, to catch up on missed changes.</summary>
    public static int WritePolicyRequest(Span<byte> destination, ulong haveVersion)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.PolicyRequest);
        w.U64(haveVersion);
        return w.Position;
    }

    public static bool TryReadPolicyRequest(ReadOnlySpan<byte> body, out ulong haveVersion)
    {
        var r = new SpanReader(body);
        haveVersion = r.U64();
        return r.Ok && r.Remaining == 0;
    }

    /// <summary>Asks a member for the network key with this tag.</summary>
    public static int WriteKeyRequest(Span<byte> destination, ulong tag)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.KeyRequest);
        w.U64(tag);
        return w.Position;
    }

    public static bool TryReadKeyRequest(ReadOnlySpan<byte> body, out ulong tag)
    {
        var r = new SpanReader(body);
        tag = r.U64();
        return r.Ok && r.Remaining == 0;
    }

    /// <summary>The current network key, sent only inside an encrypted session to a member in good standing.</summary>
    public static int WriteKeyUpdate(Span<byte> destination, ulong tag, ReadOnlySpan<byte> psk)
    {
        if (psk.Length != PskSize)
        {
            throw new ArgumentException($"Network PSK must be {PskSize} bytes.", nameof(psk));
        }

        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.KeyUpdate);
        w.U64(tag);
        w.Bytes(psk);
        return w.Position;
    }

    public static bool TryReadKeyUpdate(ReadOnlySpan<byte> body, out ulong tag, out ReadOnlySpan<byte> psk)
    {
        var r = new SpanReader(body);
        tag = r.U64();
        psk = r.Bytes(PskSize);
        return r.Ok && r.Remaining == 0 && psk.Length == PskSize;
    }

    /// <summary>Inviter to joiner, with the welcome: whether the reply code was needed (1) or the joiner got through directly (0).</summary>
    public static int WriteJoinMethod(Span<byte> destination, bool usedReplyCode)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.JoinMethod);
        w.U8(usedReplyCode ? (byte)1 : (byte)0);
        return w.Position;
    }

    public static bool TryReadJoinMethod(ReadOnlySpan<byte> body, out bool usedReplyCode)
    {
        var r = new SpanReader(body);
        byte value = r.U8();
        usedReplyCode = value == 1;
        return r.Ok && r.Remaining == 0 && value <= 1;
    }

    public static int WriteShares(Span<byte> destination, IReadOnlyList<Sharing.SharedDevice> shares)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Shares);
        int count = Math.Min(shares.Count, Sharing.SharedDevice.MaxPerNetwork);
        w.U8((byte)count);
        for (int i = 0; i < count; i++)
        {
            w.U16(shares[i].Port);
            w.U8((byte)shares[i].Protocols);
            w.Text(shares[i].Name, Sharing.SharedDevice.MaxNameBytes);
        }

        return w.Position;
    }

    public static bool TryReadShares(ReadOnlySpan<byte> body, out List<Sharing.SharedDeviceInfo> shares)
    {
        var r = new SpanReader(body);
        int count = r.U8();
        // Minimum wire size per share: 2 (port) + 1 (protocols) + 1 (name length) + 1 (at least 1 name byte) = 5 bytes.
        if (!r.Ok || count > Sharing.SharedDevice.MaxPerNetwork || count * 5 > r.Remaining)
        {
            shares = [];
            return false;
        }

        if (count == 0)
        {
            shares = [];
            return r.Remaining == 0;
        }

        shares = new List<Sharing.SharedDeviceInfo>(count);
        for (int i = 0; i < count && r.Ok; i++)
        {
            ushort port = r.U16();
            var protocols = (Sharing.ShareProtocols)r.U8();
            string name = r.Text(Sharing.SharedDevice.MaxNameBytes);
            if (port == 0 ||
                protocols is Sharing.ShareProtocols.None ||
                (protocols & ~Sharing.ShareProtocols.Both) != 0 ||
                string.IsNullOrWhiteSpace(name))
            {
                return false;
            }

            // Reject duplicate port/protocol entries.
            for (int j = 0; j < shares.Count; j++)
            {
                if (shares[j].Port == port && (shares[j].Protocols & protocols) != 0)
                {
                    return false;
                }
            }

            shares.Add(new Sharing.SharedDeviceInfo(name, port, protocols));
        }

        return r.Ok && r.Remaining == 0;
    }

    /// <summary>The longest chat message, in UTF-8 bytes.</summary>
    public const int MaxChatBytes = 1000;

    public static int WriteNatInfo(Span<byte> destination, Nat.NatBehavior behavior)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.NatInfo);
        w.U8((byte)behavior);
        return w.Position;
    }

    /// <summary>Reads a NatInfo body; values this version doesn't know read as unknown. Extra bytes are left for later versions.</summary>
    public static Nat.NatBehavior ReadNatInfo(ReadOnlySpan<byte> body) =>
        body.Length >= 1 && body[0] <= (byte)Nat.NatBehavior.Symmetric ? (Nat.NatBehavior)body[0] : Nat.NatBehavior.Unknown;

    public static int WriteChat(Span<byte> destination, string text)
    {
        var w = new SpanWriter(destination);
        w.U8((byte)MessageKind.Chat);
        w.U8(0); // flags, for later
        w.LongText(text, MaxChatBytes);
        return w.Position;
    }

    public static bool TryReadChat(ReadOnlySpan<byte> body, out string text)
    {
        var r = new SpanReader(body);
        r.U8(); // flags: none defined yet
        text = r.LongText(MaxChatBytes);
        return r.Ok && r.Remaining == 0;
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

    public const int RosterDigestSize = 16;

    /// <summary>The fingerprint of what the sender knows; <paramref name="wantYours"/> asks for the full list back.</summary>
    public static int WriteRosterDigest(Span<byte> destination, ReadOnlySpan<byte> digest, bool wantYours)
    {
        var w = new SpanWriter(destination[..WireFormat.MaxControlMessage]);
        w.U8((byte)MessageKind.RosterDigest);
        w.U8(wantYours ? (byte)1 : (byte)0);
        w.Bytes(digest[..RosterDigestSize]);
        return w.Position;
    }

    public static bool TryReadRosterDigest(ReadOnlySpan<byte> body, out bool wantYours, out ReadOnlySpan<byte> digest)
    {
        wantYours = false;
        digest = default;
        if (body.Length != 1 + RosterDigestSize)
        {
            return false;
        }

        wantYours = (body[0] & 1) != 0;
        digest = body[1..];
        return true;
    }

    /// <summary>Unknown ping in a <see cref="MessageKind.NeighborLatency"/> entry.</summary>
    public const ushort UnknownRtt = ushort.MaxValue;

    /// <summary>Directly connected members with the sender's ping to each, in milliseconds.</summary>
    public static int WriteNeighborLatency(Span<byte> destination, IReadOnlyList<NodeId> neighbors, IReadOnlyList<int> rttMs)
    {
        var w = new SpanWriter(destination[..WireFormat.MaxControlMessage]);
        w.U8((byte)MessageKind.NeighborLatency);
        int count = Math.Min(Math.Min(neighbors.Count, 255), (WireFormat.MaxControlMessage - 2) / (NodeId.Size + 2));
        w.U8((byte)count);
        for (int i = 0; i < count; i++)
        {
            w.Node(neighbors[i]);
            int rtt = rttMs[i];
            w.U16(rtt is >= 0 and < UnknownRtt ? (ushort)rtt : UnknownRtt);
        }

        return w.Position;
    }

    public static bool TryReadNeighborLatency(ReadOnlySpan<byte> body, HashSet<NodeId> neighbors, Dictionary<NodeId, int> rttMs)
    {
        var r = new SpanReader(body);
        int count = r.U8();
        if (!r.Ok || r.Remaining != count * (NodeId.Size + 2))
        {
            return false;
        }

        neighbors.Clear();
        rttMs.Clear();
        for (int i = 0; i < count; i++)
        {
            NodeId id = r.Node();
            ushort rtt = r.U16();
            neighbors.Add(id);
            if (rtt != UnknownRtt)
            {
                rttMs[id] = rtt;
            }
        }

        return r.Ok;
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
