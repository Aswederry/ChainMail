using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class ProtocolTests
{
    [Fact]
    public void InviteCode_RoundTripsAndSurvivesChatFormatting()
    {
        using var inviter = StaticIdentity.Generate();
        var code = new InviteCode
        {
            NetworkId = NetworkId.NewRandom(),
            NetworkName = "Friday Minecraft ⛏",
            InviteId = 0x1122334455667788,
            Secret = RandomNumberGenerator.GetBytes(32),
            InviterStaticKey = inviter.PublicKey,
            InviterName = "Alex",
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 600),
            Candidates = [new IPv4Endpoint(0x5DB8D822, 37373), new IPv4Endpoint(0xC0A80107, 37373)],
        };

        string text = code.Encode();
        Assert.StartsWith(InviteCode.Prefix, text);
        Assert.Equal("CMI2-", InviteCode.Prefix);
        Assert.True(text.Length < 300, $"Invite code is {text.Length} chars");

        string pasted = "`" + text[..40] + "\r\n " + text[40..] + "`";
        Assert.True(InviteCode.TryDecode(pasted, out InviteCode? decoded));
        Assert.Equal(code.NetworkId, decoded.NetworkId);
        Assert.Equal(code.NetworkName, decoded.NetworkName);
        Assert.Equal(code.InviteId, decoded.InviteId);
        Assert.Equal(code.Secret, decoded.Secret);
        Assert.Equal(inviter.NodeId, decoded.InviterId);
        Assert.Equal(code.InviterName, decoded.InviterName);
        Assert.Equal(code.ExpiresAt, decoded.ExpiresAt);
        Assert.Equal(code.Candidates, decoded.Candidates);
    }

    [Fact]
    public void InviteCode_RejectsInvalidStaticKeyAndNegativeExpiry()
    {
        using var inviter = StaticIdentity.Generate();
        byte[] badKey = (byte[])inviter.PublicKey.Clone();
        badKey[63] ^= 0x01;

        var badKeyInvite = new InviteCode
        {
            NetworkId = NetworkId.NewRandom(),
            NetworkName = "Net",
            InviteId = 1,
            Secret = RandomNumberGenerator.GetBytes(32),
            InviterStaticKey = badKey,
            InviterName = "Alex",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(10),
            Candidates = [],
        };
        Assert.Throws<InvalidOperationException>(() => badKeyInvite.Encode());

        var negativeExpiry = new InviteCode
        {
            NetworkId = NetworkId.NewRandom(),
            NetworkName = "Net",
            InviteId = 1,
            Secret = RandomNumberGenerator.GetBytes(32),
            InviterStaticKey = inviter.PublicKey,
            InviterName = "Alex",
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds(-10),
            Candidates = [],
        };
        Assert.Throws<ArgumentOutOfRangeException>(() => negativeExpiry.Encode());

        // Craft a raw CMI2 payload with an off-curve static key and confirm TryDecode rejects it.
        var raw = new byte[256];
        var w = new SpanWriter(raw);
        w.U8(2);
        w.Network(NetworkId.NewRandom());
        w.U64(1);
        w.Bytes(RandomNumberGenerator.GetBytes(32));
        w.Bytes(badKey);
        w.U64((ulong)DateTimeOffset.UtcNow.AddMinutes(10).ToUnixTimeSeconds());
        w.Text("Net", 64);
        w.Text("Alex", MemberRecord.MaxNameBytes);
        w.Endpoints([], 8);
        string crafted = CodeFormat.Encode(InviteCode.Prefix, w.Written);
        Assert.False(InviteCode.TryDecode(crafted, out _));
    }

    [Fact]
    public void ReplyCode_HmacRoundTripsAndRejectsTamperingOrWrongSecret()
    {
        using var joiner = StaticIdentity.Generate();
        byte[] secret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize);
        byte[] wrongSecret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize);
        var reply = new ReplyCode
        {
            InviteId = 0x0102030405060708,
            JoinerId = joiner.NodeId,
            JoinerName = "Sam",
            Candidates = [new IPv4Endpoint(0x01020304, 5555)],
        };

        string encoded = ReplyCode.Encode(reply, secret);
        Assert.StartsWith("CMR2-", encoded);
        Assert.True(ReplyCode.TryPeekInviteId(encoded, out ulong peekedId));
        Assert.Equal(reply.InviteId, peekedId);

        Assert.True(ReplyCode.TryDecode(encoded, secret, out ReplyCode? decoded));
        Assert.Equal(reply.InviteId, decoded.InviteId);
        Assert.Equal(reply.JoinerId, decoded.JoinerId);
        Assert.Equal(reply.JoinerName, decoded.JoinerName);
        Assert.Equal(reply.Candidates, decoded.Candidates);

        // Wrong secret fails HMAC verification.
        Assert.False(ReplyCode.TryDecode(encoded, wrongSecret, out _));
        Assert.Throws<FormatException>(() => ReplyCode.Decode(encoded, wrongSecret));

        // Lowercase prefix still works.
        string lowerPrefix = encoded.ToLowerInvariant()[..5] + encoded[5..];
        Assert.True(ReplyCode.TryDecode(lowerPrefix, secret, out ReplyCode? decodedLower));
        Assert.Equal("Sam", decodedLower.JoinerName);
    }

    [Fact]
    public void Codes_ReportDamageAndSizeCapClearly()
    {
        using var joiner = StaticIdentity.Generate();
        byte[] secret = RandomNumberGenerator.GetBytes(InviteCode.SecretSize);
        string text = ReplyCode.Encode(
            new ReplyCode { InviteId = 5, JoinerId = joiner.NodeId, JoinerName = "Sam", Candidates = [new IPv4Endpoint(0x01020304, 5)] },
            secret);

        Assert.Throws<FormatException>(() => ReplyCode.Decode(text[..^3], secret));
        Assert.Throws<FormatException>(() => ReplyCode.Decode(text.Replace(text[10], text[10] == 'A' ? 'B' : 'A'), secret));
        Assert.Throws<FormatException>(() => InviteCode.Decode(text));
        Assert.Throws<FormatException>(() => InviteCode.Decode(null!));
        Assert.Throws<FormatException>(() => InviteCode.Decode(InviteCode.Prefix + new string('A', CodeFormat.MaxInputLength)));
    }

    [Fact]
    public void PunchPacket_HmacRoundTripsAndRejectsWrongKeyOrTampering()
    {
        using var sender = StaticIdentity.Generate();
        byte[] key = RandomNumberGenerator.GetBytes(ControlMessages.PskSize);
        byte[] wrongKey = RandomNumberGenerator.GetBytes(ControlMessages.PskSize);
        var buffer = new byte[64];

        int len = PunchPacket.Write(buffer, 0xAABBCCDDEEFF0011, sender.NodeId, key);
        Assert.Equal(PunchPacket.Size, len);

        ReadOnlySpan<byte> packet = buffer.AsSpan(0, len);
        Assert.True(PunchPacket.TryReadHeader(packet, out ulong tag, out NodeId senderId));
        Assert.Equal(0xAABBCCDDEEFF0011UL, tag);
        Assert.Equal(sender.NodeId, senderId);
        Assert.True(PunchPacket.Verify(packet, key));
        Assert.False(PunchPacket.Verify(packet, wrongKey));

        // Tampering with header or MAC invalidates verification.
        foreach (int pos in new[] { 4, 15, 30, 43 })
        {
            byte[] tampered = packet.ToArray();
            tampered[pos] ^= 0x01;
            Assert.False(PunchPacket.Verify(tampered, key));
        }
    }

    [Fact]
    public void Roster_SplitsAcrossMessagesAndRoundTrips()
    {
        NetworkId networkId = NetworkId.NewRandom();
        List<MemberRecord> records = Enumerable.Range(0, 20).Select(i =>
        {
            using var identity = StaticIdentity.Generate();
            return new MemberRecord
            {
                Id = identity.NodeId,
                StaticKey = identity.PublicKey,
                Name = $"Member {i}",
                VirtualIp = 0x0A640000u + (uint)i + 1,
                Version = (ulong)(1000 + i),
                Flags = i == 3 ? MemberFlags.Left : MemberFlags.None,
                Candidates = [new IPv4Endpoint(0x01020304, (ushort)(1000 + i))],
            }.Sign(identity, networkId);
        }).ToList();

        var decoded = new List<MemberRecord>();
        int next = 0;
        int messages = 0;
        var buffer = new byte[4096];
        while (next < records.Count)
        {
            int length = ControlMessages.WriteRoster(buffer, records, ref next);
            Assert.True(length <= WireFormat.MaxControlMessage);
            List<MemberRecord>? batch = ControlMessages.TryReadRoster(buffer.AsSpan(1, length - 1), networkId);
            Assert.NotNull(batch);
            decoded.AddRange(batch);
            messages++;
        }

        Assert.True(messages > 1);
        Assert.Equal(records.Count, decoded.Count);
        for (int i = 0; i < records.Count; i++)
        {
            Assert.Equal(records[i], decoded[i]);
        }
    }

    [Fact]
    public void Roster_RejectsTamperedCrossNetworkOrForgedRecords()
    {
        NetworkId netA = NetworkId.NewRandom();
        NetworkId netB = NetworkId.NewRandom();
        using var alice = StaticIdentity.Generate();
        using var mallory = StaticIdentity.Generate();

        MemberRecord signed = new MemberRecord
        {
            Id = alice.NodeId,
            StaticKey = alice.PublicKey,
            Name = "Alice",
            VirtualIp = 0x0A640001u,
            Version = 10,
            Candidates = [new IPv4Endpoint(0x01020304, 1234)],
        }.Sign(alice, netA);

        var buffer = new byte[2048];
        int next = 0;
        int length = ControlMessages.WriteRoster(buffer, [signed], ref next);
        ReadOnlySpan<byte> body = buffer.AsSpan(1, length - 1);

        // Valid for netA, rejected for netB (cross-network replay protection).
        Assert.NotNull(ControlMessages.TryReadRoster(body, netA));
        Assert.Null(ControlMessages.TryReadRoster(body, netB));

        // Trailing garbage byte is rejected.
        byte[] withTrailing = new byte[body.Length + 1];
        body.CopyTo(withTrailing);
        Assert.Null(ControlMessages.TryReadRoster(withTrailing, netA));

        // Flipping the Flags byte (e.g. forged Left eviction) breaks signature verification.
        byte[] forgedLeft = body.ToArray();
        // Offset in Roster body: count(1) + Id(16) + StaticKey(64) + Version(8) + VirtualIp(4) = 93 is Flags.
        forgedLeft[93] = (byte)MemberFlags.Left;
        Assert.Null(ControlMessages.TryReadRoster(forgedLeft, netA));

        // Flipping a signature byte is rejected.
        byte[] badSig = body.ToArray();
        badSig[^1] ^= 0x01;
        Assert.Null(ControlMessages.TryReadRoster(badSig, netA));

        // Mallory cannot sign a record claiming Alice's identity.
        var forgedRecord = signed with { Flags = MemberFlags.Left, Version = ulong.MaxValue };
        Assert.Throws<InvalidOperationException>(() => forgedRecord.Sign(mallory, netA));
    }

    [Fact]
    public void SpanWriter_Text_TruncatesWithoutSplittingSurrogatePairs()
    {
        // "🎮" is U+1F3AE: 2 UTF-16 chars (surrogate pair), 4 UTF-8 bytes.
        // "ab" (2 bytes) + "🎮" (4 bytes) = 6 bytes. With maxBytes = 5, "🎮" must be dropped cleanly, not corrupted to U+FFFD.
        var buf = new byte[32];
        var w = new SpanWriter(buf);
        w.Text("ab🎮", maxBytes: 5);

        var r = new SpanReader(w.Written);
        Assert.Equal("ab", r.Text(5));
        Assert.True(r.Ok);
        Assert.Equal(0, r.Remaining);

        // With maxBytes = 6, "ab🎮" fits intact.
        var w2 = new SpanWriter(buf);
        w2.Text("ab🎮", maxBytes: 6);
        var r2 = new SpanReader(w2.Written);
        Assert.Equal("ab🎮", r2.Text(6));
        Assert.True(r2.Ok);

        // Buffer too small throws InvalidOperationException cleanly without advancing Position.
        var tiny = new byte[3];
        var w3 = new SpanWriter(tiny);
        bool threw = false;
        try
        {
            w3.Text("abcd", maxBytes: 10);
        }
        catch (InvalidOperationException)
        {
            threw = true;
        }

        Assert.True(threw);
        Assert.Equal(0, w3.Position);
    }

    [Fact]
    public void SpanReader_Text_StripsControlAndBidiCharsAndEnforcesMaxBytes()
    {
        var buf = new byte[128];
        var w = new SpanWriter(buf);
        w.Text("Al\r\n\0\u001bice\u202EBob\u2066!", 64);

        var r = new SpanReader(w.Written);
        string sanitized = r.Text(64);
        Assert.True(r.Ok);
        Assert.Equal("AliceBob!", sanitized);

        // Exceeding maxBytes fails reader.
        var rTooLong = new SpanReader(w.Written);
        _ = rTooLong.Text(maxBytes: 4);
        Assert.False(rTooLong.Ok);

        // Invalid UTF-8 bytes fail reader.
        byte[] badUtf8 = [2, 0xFF, 0xFE];
        var rBadUtf8 = new SpanReader(badUtf8);
        _ = rBadUtf8.Text(10);
        Assert.False(rBadUtf8.Ok);
    }

    [Fact]
    public void SpanReader_Endpoints_RejectsZeroAddressOrZeroPort()
    {
        var buf = new byte[32];
        var w1 = new SpanWriter(buf);
        w1.Endpoints([new IPv4Endpoint(0, 1234)], 6);
        var r1 = new SpanReader(w1.Written);
        Assert.Empty(r1.Endpoints(6));
        Assert.False(r1.Ok);

        var w2 = new SpanWriter(buf);
        w2.Endpoints([new IPv4Endpoint(0x01020304, 0)], 6);
        var r2 = new SpanReader(w2.Written);
        Assert.Empty(r2.Endpoints(6));
        Assert.False(r2.Ok);
    }

    [Fact]
    public void Roster_KnownLookupFastPathReturnsCachedInstanceAndRejectsTampering()
    {
        NetworkId net = NetworkId.NewRandom();
        using var alice = StaticIdentity.Generate();
        MemberRecord signed = new MemberRecord
        {
            Id = alice.NodeId,
            StaticKey = alice.PublicKey,
            Name = "Alice",
            VirtualIp = 0x0A640001u,
            Version = 42,
            Candidates = [new IPv4Endpoint(0x01020304, 1234)],
        }.Sign(alice, net);

        var buffer = new byte[2048];
        int next = 0;
        int length = ControlMessages.WriteRoster(buffer, [signed], ref next);
        ReadOnlySpan<byte> body = buffer.AsSpan(1, length - 1);

        List<MemberRecord>? decoded = ControlMessages.TryReadRoster(body, net, id => id == signed.Id ? signed : null);
        Assert.NotNull(decoded);
        Assert.Single(decoded);
        Assert.True(ReferenceEquals(signed, decoded[0]));

        // Tampering any field bypasses the fast path and fails signature verification.
        byte[] tampered = body.ToArray();
        tampered[^1] ^= 0x01;
        Assert.Null(ControlMessages.TryReadRoster(tampered, net, id => id == signed.Id ? signed : null));
    }

    [Fact]
    public void Neighbors_SupportsInPlaceReadAndRejectsTruncated()
    {
        using var a = StaticIdentity.Generate();
        using var b = StaticIdentity.Generate();
        var buf = new byte[2048];
        int len = ControlMessages.WriteNeighbors(buf, [a.NodeId, b.NodeId]);
        ReadOnlySpan<byte> body = buf.AsSpan(1, len - 1);

        HashSet<NodeId>? allocated = ControlMessages.TryReadNeighbors(body);
        Assert.NotNull(allocated);
        Assert.True(allocated.SetEquals([a.NodeId, b.NodeId]));

        var reused = new HashSet<NodeId>();
        Assert.True(ControlMessages.TryReadNeighbors(body, reused));
        Assert.Equal(2, reused.Count);
        Assert.Contains(a.NodeId, reused);
        Assert.Contains(b.NodeId, reused);

        // Truncated packet claiming 255 entries is rejected immediately.
        Assert.Null(ControlMessages.TryReadNeighbors([255, 0]));
        Assert.False(ControlMessages.TryReadNeighbors([255, 0], reused));
    }

    [Fact]
    public void Model_ParseRejectsNullAndFromPublicKeyChecksLength()
    {
        Assert.Throws<FormatException>(() => NetworkId.Parse(null!));
        Assert.Throws<FormatException>(() => NodeId.Parse(null!));
        Assert.Throws<ArgumentException>(() => NodeId.FromPublicKey(new byte[32]));

        using var id = StaticIdentity.Generate();
        Assert.Equal(id.NodeId.ToString()[..8], id.NodeId.ToShortString());
    }

    [Fact]
    public void Stun_ParsesXorMappedAddress()
    {
        byte[] transactionId = RandomNumberGenerator.GetBytes(12);
        var response = new byte[32];
        BinaryPrimitives.WriteUInt16BigEndian(response, 0x0101);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2), 12);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(4), StunMessage.MagicCookie);
        transactionId.CopyTo(response, 8);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(20), 0x0020);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(22), 8);
        response[25] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(26), (ushort)(40000 ^ 0x2112));
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(28), 0x5DB8D822u ^ StunMessage.MagicCookie);

        Assert.True(StunMessage.IsStun(response));
        var parsedId = new byte[12];
        Assert.True(StunMessage.TryParseBindingSuccess(response, parsedId, out IPv4Endpoint mapped));
        Assert.Equal(transactionId, parsedId);
        Assert.Equal(new IPv4Endpoint(0x5DB8D822, 40000), mapped);
        Assert.Equal("93.184.216.34:40000", mapped.ToString());
    }

    [Fact]
    public void Endpoint_PacksAndClassifies()
    {
        Assert.True(IPv4Endpoint.TryParse("192.168.1.20:37373", out IPv4Endpoint lan));
        Assert.True(lan.IsPrivate);
        Assert.Equal(lan, IPv4Endpoint.Unpack(lan.Pack()));
        Assert.True(IPv4Endpoint.TryParse("100.70.1.1:1", out IPv4Endpoint cgnat));
        Assert.True(cgnat.IsPrivate);
        Assert.True(IPv4Endpoint.TryParse("8.8.8.8:53", out IPv4Endpoint pub));
        Assert.False(pub.IsPrivate);
    }
}
