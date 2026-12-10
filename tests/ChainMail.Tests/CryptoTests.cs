using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Buffers;
using ChainMail.Core.Crypto;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class CryptoTests
{
    private static readonly byte[] Psk = RandomNumberGenerator.GetBytes(32);
    private const long FixedNowMs = 1_750_000_000_000L;

    [Fact]
    public void Handshake_ProducesMatchingTransportKeys()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();

        var (aliceKeys, bobKeys, initiatorStatic) = RunHandshake(alice, bob, Psk, Psk);

        Assert.Equal(alice.PublicKey, initiatorStatic);
        using var aliceCipher = new TransportCipher(aliceKeys.Send, aliceKeys.Receive);
        using var bobCipher = new TransportCipher(bobKeys.Send, bobKeys.Receive);
        AssertRoundTrip(aliceCipher, bobCipher, "hello bob"u8);
        AssertRoundTrip(bobCipher, aliceCipher, "hello alice"u8);
    }

    [Fact]
    public void Handshake_FailsWithWrongPsk()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        using var initiator = new HandshakeInitiator(alice, bob.PublicKey, Psk);
        var init = new byte[256];
        int length = initiator.WriteInit(init, 7, 42, (ulong)FixedNowMs);

        Assert.False(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, length), RandomNumberGenerator.GetBytes(32), out _, FixedNowMs));
    }

    [Fact]
    public void Handshake_FailsForWrongResponder()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        using var mallory = StaticIdentity.Generate();
        using var initiator = new HandshakeInitiator(alice, bob.PublicKey, Psk);
        var init = new byte[256];
        int length = initiator.WriteInit(init, 7, 42, (ulong)FixedNowMs);

        Assert.False(HandshakeResponder.TryReadInit(mallory, init.AsSpan(0, length), Psk, out _, FixedNowMs));
    }

    [Fact]
    public void Handshake_RejectsTamperedMessages()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        using var initiator = new HandshakeInitiator(alice, bob.PublicKey, Psk);
        var init = new byte[256];
        int length = initiator.WriteInit(init, 7, 42, (ulong)FixedNowMs);

        // Every byte after the header is covered by the transcript or the AEAD.
        foreach (int position in new[] { 4, 20, 100, 170 })
        {
            byte[] copy = init.AsSpan(0, length).ToArray();
            copy[position] ^= 0x01;
            Assert.False(HandshakeResponder.TryReadInit(bob, copy, Psk, out _, FixedNowMs));
        }

        Assert.True(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, length), Psk, out var response, FixedNowMs));
        using (response)
        {
            var reply = new byte[256];
            int replyLength = response.WriteResponse(reply, 9, out _);
            reply[50] ^= 0x01;
            Assert.False(initiator.TryReadResponse(reply.AsSpan(0, replyLength), out _, out _));
        }
    }

    [Fact]
    public void Handshake_EnforcesTimestampSkewWindow()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        var init = new byte[256];

        // Stale timestamp beyond MaxTimestampSkewMs is rejected.
        using (var stale = new HandshakeInitiator(alice, bob.PublicKey, Psk))
        {
            int len = stale.WriteInit(init, 1, 42, (ulong)(FixedNowMs - HandshakeResponder.MaxTimestampSkewMs - 1));
            Assert.False(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, len), Psk, out _, FixedNowMs));
        }

        // Far-future timestamp beyond MaxTimestampSkewMs is rejected.
        using (var future = new HandshakeInitiator(alice, bob.PublicKey, Psk))
        {
            int len = future.WriteInit(init, 2, 42, (ulong)(FixedNowMs + HandshakeResponder.MaxTimestampSkewMs + 1));
            Assert.False(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, len), Psk, out _, FixedNowMs));
        }

        // ulong.MaxValue timestamp lockout attack is rejected.
        using (var maxTs = new HandshakeInitiator(alice, bob.PublicKey, Psk))
        {
            int len = maxTs.WriteInit(init, 3, 42, ulong.MaxValue);
            Assert.False(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, len), Psk, out _, FixedNowMs));
        }

        // Timestamp at exact boundary is accepted.
        using (var edge = new HandshakeInitiator(alice, bob.PublicKey, Psk))
        {
            int len = edge.WriteInit(init, 4, 42, (ulong)(FixedNowMs - HandshakeResponder.MaxTimestampSkewMs));
            Assert.True(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, len), Psk, out var resp, FixedNowMs));
            resp.Dispose();
        }
    }

    [Fact]
    public void Handshake_EnforcesSingleUseAndPskLengthAndReceiverIndex()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();

        Assert.Throws<ArgumentException>(() => new HandshakeInitiator(alice, bob.PublicKey, ReadOnlySpan<byte>.Empty));
        Assert.Throws<ArgumentException>(() => new HandshakeInitiator(alice, bob.PublicKey, new byte[16]));

        using var initiator = new HandshakeInitiator(alice, bob.PublicKey, Psk);
        var init = new byte[256];
        int initLen = initiator.WriteInit(init, 7, 42, (ulong)FixedNowMs);

        // Calling WriteInit twice would risk nonce reuse and must throw.
        Assert.Throws<InvalidOperationException>(() => initiator.WriteInit(init, 8, 42, (ulong)FixedNowMs));

        // Short PSK on responder returns false.
        Assert.False(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, initLen), ReadOnlySpan<byte>.Empty, out _, FixedNowMs));

        Assert.True(HandshakeResponder.TryReadInit(bob, init.AsSpan(0, initLen), Psk, out var response, FixedNowMs));
        var reply = new byte[256];
        int replyLen = response.WriteResponse(reply, 9, out _);

        // WriteResponse disposes and enforces single-use.
        Assert.Throws<ObjectDisposedException>(() => response.WriteResponse(reply, 10, out _));

        // Mismatched receiverIndex is rejected.
        byte[] wrongIndexReply = reply.AsSpan(0, replyLen).ToArray();
        BinaryPrimitives.WriteUInt32LittleEndian(wrongIndexReply.AsSpan(8), 999);
        Assert.False(initiator.TryReadResponse(wrongIndexReply, out _, out _));

        // Genuine response succeeds once, then single-use prevents replay.
        Assert.True(initiator.TryReadResponse(reply.AsSpan(0, replyLen), out uint responderIndex, out _));
        Assert.Equal(9u, responderIndex);
        Assert.False(initiator.TryReadResponse(reply.AsSpan(0, replyLen), out _, out _));
    }

    [Fact]
    public void P256_RejectsInvalidCurvePoints()
    {
        using var local = StaticIdentity.Generate();
        Assert.True(P256.IsValidPublicKey(local.PublicKey));

        // All zeros (not on P-256).
        byte[] zeros = new byte[64];
        Assert.False(P256.IsValidPublicKey(zeros));

        // Off-curve point (flip a bit of a valid point).
        byte[] offCurve = (byte[])local.PublicKey.Clone();
        offCurve[63] ^= 0x01;
        Assert.False(P256.IsValidPublicKey(offCurve));

        // Coordinate >= p (all 0xFF).
        byte[] outOfField = new byte[64];
        Array.Fill(outOfField, (byte)0xFF);
        Assert.False(P256.IsValidPublicKey(outOfField));

        // Wrong lengths.
        Assert.False(P256.IsValidPublicKey(new byte[32]));
        Assert.False(P256.IsValidPublicKey(new byte[65]));

        // NIST P-256 standard generator G (FIPS 186-4) must be valid.
        byte[] generatorG = Convert.FromHexString(
            "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296" +
            "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5");
        Assert.True(P256.IsValidPublicKey(generatorG));

        // Exact prime p as X or Y coordinate must be rejected (x >= p / y >= p).
        byte[] xEqualsP = (byte[])generatorG.Clone();
        Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF").CopyTo(xEqualsP, 0);
        Assert.False(P256.IsValidPublicKey(xEqualsP));

        byte[] yEqualsP = (byte[])generatorG.Clone();
        Convert.FromHexString("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF").CopyTo(yEqualsP, 32);
        Assert.False(P256.IsValidPublicKey(yEqualsP));

        // Flipping any byte across all limbs of a valid point must fail the curve check.
        foreach (int offset in new[] { 0, 7, 15, 23, 31, 32, 39, 47, 55, 63 })
        {
            byte[] flipped = (byte[])generatorG.Clone();
            flipped[offset] ^= 0x01;
            Assert.False(P256.IsValidPublicKey(flipped));
        }

        // Multiple freshly generated keys must all validate.
        for (int i = 0; i < 8; i++)
        {
            using var k = StaticIdentity.Generate();
            Assert.True(P256.IsValidPublicKey(k.PublicKey));
        }

        // Zero-allocation guarantee after JIT warmup.
        long before = GC.GetAllocatedBytesForCurrentThread();
        Assert.True(P256.IsValidPublicKey(generatorG));
        Assert.False(P256.IsValidPublicKey(offCurve));
        long after = GC.GetAllocatedBytesForCurrentThread();
        Assert.Equal(0, after - before);

        Span<byte> shared = stackalloc byte[32];
        Assert.False(P256.TryAgree(local.Key, offCurve, shared));
        Assert.Throws<CryptographicException>(() => new HandshakeInitiator(local, offCurve, Psk));
        Assert.Throws<CryptographicException>(() => StaticIdentity.Import(local.ExportPrivateKey(), offCurve));
    }

    [Fact]
    public void P256_SignAndVerify_RoundTripsAndRejectsTampering()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        ReadOnlySpan<byte> message = "ChainMail signed payload"u8;

        byte[] signature = alice.Sign(message);
        Assert.Equal(P256.SignatureSize, signature.Length);
        Assert.True(P256.Verify(alice.PublicKey, message, signature));
        Assert.False(P256.Verify(bob.PublicKey, message, signature));
        Assert.False(P256.Verify(alice.PublicKey, "ChainMail tampered payload"u8, signature));

        byte[] badSig = (byte[])signature.Clone();
        badSig[0] ^= 0x80;
        Assert.False(P256.Verify(alice.PublicKey, message, badSig));

        // Canonical low-s enforcement: Sign always emits low-s, and malleable high-s twin (n - s) is rejected.
        Assert.True(P256.IsCanonicalLowS(signature.AsSpan(32, 32)));
        byte[] nBytes = Convert.FromHexString("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
        var nBig = new System.Numerics.BigInteger(nBytes, isUnsigned: true, isBigEndian: true);
        var sBig = new System.Numerics.BigInteger(signature.AsSpan(32, 32), isUnsigned: true, isBigEndian: true);
        byte[] highS = (nBig - sBig).ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] malleableTwin = (byte[])signature.Clone();
        malleableTwin.AsSpan(32, 32).Clear();
        highS.CopyTo(malleableTwin.AsSpan(64 - highS.Length));
        Assert.False(P256.IsCanonicalLowS(malleableTwin.AsSpan(32, 32)));
        Assert.False(P256.Verify(alice.PublicKey, message, malleableTwin));

        // Cross-check BCrypt P256 signatures and ECDH against .NET BCL ECDsa / ECDiffieHellman.
        using ECDsa bclEcdsa = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = alice.PublicKey[..32], Y = alice.PublicKey[32..64] },
        });
        Assert.True(bclEcdsa.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        byte[] alicePriv = alice.ExportPrivateKey();
        byte[] bobPriv = bob.ExportPrivateKey();
        try
        {
            using ECDiffieHellman bclAlice = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = alice.PublicKey[..32], Y = alice.PublicKey[32..64] },
                D = alicePriv,
            });
            using ECDiffieHellman bclBob = ECDiffieHellman.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = bob.PublicKey[..32], Y = bob.PublicKey[32..64] },
                D = bobPriv,
            });
            byte[] expectedShared = bclAlice.DeriveKeyFromHash(bclBob.PublicKey, HashAlgorithmName.SHA256);
            Span<byte> actualShared = stackalloc byte[32];
            Assert.True(P256.TryAgree(alice.Key, bob.PublicKey, actualShared));
            Assert.Equal(expectedShared, actualShared.ToArray());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(alicePriv);
            CryptographicOperations.ZeroMemory(bobPriv);
        }
    }

    [Fact]
    public void Transport_RejectsReplaysButAcceptsReordering()
    {
        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        var (aliceKeys, bobKeys, _) = RunHandshake(alice, bob, Psk, Psk);
        using var sender = new TransportCipher(aliceKeys.Send, aliceKeys.Receive);
        using var receiver = new TransportCipher(bobKeys.Send, bobKeys.Receive);

        byte[][] packets = Enumerable.Range(0, 5).Select(i =>
        {
            var packet = new byte[64];
            int n = sender.Seal(1, [(byte)i, 2, 3], packet);
            return packet[..n];
        }).ToArray();

        var plain = new byte[64];
        Assert.True(receiver.TryOpen(packets[3], plain, out _));
        Assert.True(receiver.TryOpen(packets[0], plain, out _));
        Assert.True(receiver.TryOpen(packets[4], plain, out int len));
        Assert.Equal(3, len);
        Assert.Equal(4, plain[0]);
        Assert.False(receiver.TryOpen(packets[3], plain, out _));
        Assert.False(receiver.TryOpen(packets[0], plain, out _));
    }

    [Fact]
    public void Transport_EnforcesLimitsAndSafeDispose()
    {
        Assert.Equal(1UL << 24, TransportCipher.RekeyAfterMessages);
        Assert.Equal(1UL << 32, TransportCipher.RejectAfterMessages);

        using var alice = StaticIdentity.Generate();
        using var bob = StaticIdentity.Generate();
        var (aliceKeys, bobKeys, _) = RunHandshake(alice, bob, Psk, Psk);
        var sender = new TransportCipher(aliceKeys.Send, aliceKeys.Receive);
        var receiver = new TransportCipher(bobKeys.Send, bobKeys.Receive);

        // Counter at or above RejectAfterMessages is rejected by TryOpen before decrypt.
        var fakePacket = new byte[TransportCipher.Overhead + 4];
        fakePacket[0] = PacketType.Transport;
        BinaryPrimitives.WriteUInt64LittleEndian(fakePacket.AsSpan(8), TransportCipher.RejectAfterMessages);
        Assert.False(receiver.TryOpen(fakePacket, new byte[16], out _));

        // Wrong packet type byte is rejected.
        var validPacket = new byte[TransportCipher.Overhead + 4];
        int validLen = sender.Seal(1, "test"u8, validPacket);
        Assert.True(validLen > 0);
        validPacket[0] = PacketType.HandshakeInit;
        Assert.False(receiver.TryOpen(validPacket.AsSpan(0, validLen), new byte[16], out _));

        // Disposing makes Seal return -1 and TryOpen return false without throwing.
        sender.Dispose();
        receiver.Dispose();
        Assert.Equal(-1, sender.Seal(1, "after"u8, validPacket));
        Assert.False(receiver.TryOpen(validPacket.AsSpan(0, validLen), new byte[16], out _));
    }

    [Fact]
    public void ReplayWindow_DropsCountersTooFarBehind()
    {
        var window = new ReplayWindow();
        Assert.True(window.TryMark(5));
        Assert.True(window.TryMark(3));
        Assert.False(window.TryMark(3));
        Assert.True(window.TryMark(5000));
        Assert.False(window.TryMark(10));      // fell out of the window
        Assert.True(window.TryMark(4000));     // still inside it
        Assert.False(window.TryMark(4000));
        Assert.True(window.TryMark(1_000_000));
        Assert.False(window.TryMark(5000));
    }

    [Fact]
    public void StaticIdentity_SurvivesExportAndImport()
    {
        using var original = StaticIdentity.Generate();
        byte[] privateKey = original.ExportPrivateKey();
        using var restored = StaticIdentity.Import(privateKey, original.PublicKey);
        CryptographicOperations.ZeroMemory(privateKey);
        Assert.Equal(original.NodeId, restored.NodeId);

        byte[] sig = restored.Sign("identity check"u8);
        Assert.True(P256.Verify(original.PublicKey, "identity check"u8, sig));

        using var peer = StaticIdentity.Generate();
        var (a, b, _) = RunHandshake(restored, peer, Psk, Psk);
        Assert.Equal(32, a.Send.Length);
        Assert.Equal(32, b.Send.Length);
    }

    [Fact]
    public void NativeBuffer_AtomicConcurrentDisposeAndZeroing()
    {
        var buffer = new NativeBuffer(256);
        // Newly allocated NativeBuffer is zero-initialized.
        Assert.All(buffer.Span.ToArray(), b => Assert.Equal(0, b));

        buffer.Span.Fill(0xAA);
        buffer.Zero();
        Assert.All(buffer.Span.ToArray(), b => Assert.Equal(0, b));

        // Concurrent Dispose calls must not double-free or throw.
        Parallel.For(0, 16, _ => buffer.Dispose());

        Assert.Throws<ObjectDisposedException>(() => _ = buffer.Span.Length);
    }

    [Fact]
    public void Scratch_CoalescedSlabIsNonOverlappingAndReleasable()
    {
        Assert.Equal(WireFormat.MaxDatagramSize, Scratch.Size);
        Assert.Equal(4096, Scratch.Size);

        Span<byte> build = Scratch.Build;
        Span<byte> seal = Scratch.Seal;
        Span<byte> wrap = Scratch.Wrap;
        Assert.Equal(Scratch.Size, build.Length);
        Assert.Equal(Scratch.Size, seal.Length);
        Assert.Equal(Scratch.Size, wrap.Length);
        Assert.False(build.Overlaps(seal));
        Assert.False(build.Overlaps(wrap));
        Assert.False(seal.Overlaps(wrap));

        build[0] = 0x11;
        seal[0] = 0x22;
        wrap[0] = 0x33;
        Assert.Equal(0x11, build[0]);
        Assert.Equal(0x22, seal[0]);
        Assert.Equal(0x33, wrap[0]);

        Scratch.ReleaseThreadBuffers();
        // Re-acquiring after release gives a fresh zeroed slab.
        Assert.Equal(0, Scratch.Build[0]);
        Scratch.ReleaseThreadBuffers();
    }

    private static (SessionKeys Initiator, SessionKeys Responder, byte[] InitiatorStatic) RunHandshake(
        StaticIdentity initiatorIdentity, StaticIdentity responderIdentity, byte[] initiatorPsk, byte[] responderPsk)
    {
        using var initiator = new HandshakeInitiator(initiatorIdentity, responderIdentity.PublicKey, initiatorPsk);
        var init = new byte[256];
        int initLength = initiator.WriteInit(init, 7, 42, (ulong)FixedNowMs);
        Assert.True(HandshakeResponder.TryReadInit(responderIdentity, init.AsSpan(0, initLength), responderPsk, out var response, FixedNowMs));
        using (response)
        {
            Assert.Equal(7u, response.InitiatorIndex);

            var reply = new byte[256];
            int replyLength = response.WriteResponse(reply, 9, out SessionKeys responderKeys);
            Assert.True(initiator.TryReadResponse(reply.AsSpan(0, replyLength), out uint responderIndex, out SessionKeys initiatorKeys));
            Assert.Equal(9u, responderIndex);
            return (initiatorKeys, responderKeys, response.InitiatorStatic);
        }
    }

    private static void AssertRoundTrip(TransportCipher from, TransportCipher to, ReadOnlySpan<byte> message)
    {
        var packet = new byte[message.Length + TransportCipher.Overhead];
        int length = from.Seal(123, message, packet);
        Assert.Equal(packet.Length, length);
        var plain = new byte[message.Length];
        Assert.True(to.TryOpen(packet, plain, out int plainLength));
        Assert.Equal(message.ToArray(), plain[..plainLength]);
    }
}
