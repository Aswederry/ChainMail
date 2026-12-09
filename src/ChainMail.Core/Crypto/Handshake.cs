using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Crypto;

/// <summary>Keys for one transport session, from this node's point of view.</summary>
internal readonly record struct SessionKeys(byte[] Send, byte[] Receive);

/*
 * Handshake v2 (Noise IKpsk2-like, 1 round trip), built from P-256 ECDH, HKDF-SHA256 and AES-256-GCM:
 *
 *   ck = h = SHA256("ChainMail_IKpsk2_P256_AESGCM_SHA256_v2"); h = H(h || S_r)
 *   Init (initiator -> responder), 184 bytes:
 *     [0]=0xC1 [4..8)=sender index [8..16)=psk tag [16..80)=E_i
 *     h = H(h || msg[0..80));  MixKeyAndHash(psk)
 *     k = MixKey(DH(e_i, S_r));  enc(S_i)               [80..160)
 *     k = MixKey(DH(s_i, S_r));  enc(timestamp_unix_ms) [160..184)
 *   Response (responder -> initiator), 92 bytes:
 *     [0]=0xC2 [4..8)=sender index [8..12)=receiver index [12..76)=E_r
 *     h = H(h || msg[0..76));  MixKey(DH(e_r, E_i));  MixKey(DH(e_r, S_i))
 *     k = MixKeyAndHash(psk);  enc(empty) [76..92)
 *   Transport keys = HKDF(ck, "transport").
 *
 * The psk is the 32-byte network key (or one-time invite secret), so only members can complete a handshake.
 * Both static keys are authenticated; the Unix-ms timestamp is freshness-bounded and monotonic to stop replays.
 */

/// <summary>Initiator side of the handshake. Holds the ephemeral key until the response arrives.</summary>
[SkipLocalsInit]
internal sealed class HandshakeInitiator : IDisposable
{
    private readonly StaticIdentity _local;
    private readonly byte[] _remoteStatic;
    private readonly byte[] _psk;
    private readonly P256Key _ephemeral;
    private SymmetricState? _state;
    private uint _senderIndex;
    private bool _initWritten;
    private bool _completed;
    private bool _disposed;

    public HandshakeInitiator(StaticIdentity local, byte[] remoteStatic, ReadOnlySpan<byte> psk)
    {
        if (psk.Length != ControlMessages.PskSize)
        {
            throw new ArgumentException($"PSK must be {ControlMessages.PskSize} bytes.", nameof(psk));
        }

        if (remoteStatic is null || !P256.IsValidPublicKey(remoteStatic))
        {
            throw new CryptographicException("The remote static key is invalid.");
        }

        _local = local;
        _remoteStatic = remoteStatic;
        _psk = psk.ToArray();
        _ephemeral = P256.Generate();
    }

    public int WriteInit(Span<byte> destination, uint senderIndex, ulong pskTag, ulong timestampUnixMs)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_initWritten)
        {
            throw new InvalidOperationException("Handshake Init has already been written.");
        }

        if (destination.Length < WireFormat.InitSize)
        {
            throw new ArgumentException($"Destination must be at least {WireFormat.InitSize} bytes.", nameof(destination));
        }

        _initWritten = true;
        _senderIndex = senderIndex;

        Span<byte> message = destination[..WireFormat.InitSize];
        message.Clear();
        message[0] = PacketType.HandshakeInit;
        BinaryPrimitives.WriteUInt32LittleEndian(message[4..], senderIndex);
        BinaryPrimitives.WriteUInt64LittleEndian(message[8..], pskTag);
        P256.ExportPublicKey(_ephemeral, message.Slice(16, P256.PublicKeySize));

        SymmetricState state = SymmetricState.Initialize(_remoteStatic);
        Span<byte> sharedEs = stackalloc byte[32];
        Span<byte> sharedSs = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        try
        {
            state.MixHash(message[..80]);
            state.MixKeyAndHash(_psk);

            // Compute both DH(e_i, S_r) and DH(s_i, S_r) with a single BCrypt import of S_r.
            if (!P256.TryAgreePair(_ephemeral, _local.Key, _remoteStatic, sharedEs, sharedSs, validateRemote: false))
            {
                throw new CryptographicException("The remote static key is invalid.");
            }

            state.MixKey(sharedEs, key);
            state.EncryptAndHash(key, _local.PublicKey, message.Slice(80, 80));

            state.MixKey(sharedSs, key);
            Span<byte> timestampBytes = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64LittleEndian(timestampBytes, timestampUnixMs);
            state.EncryptAndHash(key, timestampBytes, message.Slice(160, 24));
        }
        catch
        {
            state.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedEs);
            CryptographicOperations.ZeroMemory(sharedSs);
            CryptographicOperations.ZeroMemory(key);
        }

        _state = state;
        return WireFormat.InitSize;
    }

    public bool TryReadResponse(ReadOnlySpan<byte> message, out uint responderIndex, out SessionKeys keys)
    {
        responderIndex = 0;
        keys = default;
        if (_disposed || _completed || _state is null || message.Length != WireFormat.ResponseSize || message[0] != PacketType.HandshakeResponse)
        {
            return false;
        }

        if (BinaryPrimitives.ReadUInt32LittleEndian(message[8..]) != _senderIndex)
        {
            return false;
        }

        // Work on a copy so a forged response can't spoil the state for the genuine one.
        using SymmetricState state = _state.Clone();
        ReadOnlySpan<byte> remoteEphemeral = message.Slice(12, P256.PublicKeySize);
        state.MixHash(message[..76]);

        Span<byte> sharedEe = stackalloc byte[32];
        Span<byte> sharedSe = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        try
        {
            // Compute both DH(e_i, E_r) and DH(s_i, E_r) with a single BCrypt import of E_r.
            if (!P256.TryAgreePair(_ephemeral, _local.Key, remoteEphemeral, sharedEe, sharedSe))
            {
                return false;
            }

            state.MixKey(sharedEe);
            state.MixKey(sharedSe);
            state.MixKeyAndHash(_psk, key);
            if (!state.DecryptAndHash(key, message.Slice(76, 16), Span<byte>.Empty))
            {
                return false;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedEe);
            CryptographicOperations.ZeroMemory(sharedSe);
            CryptographicOperations.ZeroMemory(key);
        }

        var send = new byte[32];
        var receive = new byte[32];
        state.Split(send, receive);

        // Single-use: wipe handshake state immediately upon completing.
        _completed = true;
        _state.Dispose();
        _state = null;

        responderIndex = BinaryPrimitives.ReadUInt32LittleEndian(message[4..]);
        keys = new SessionKeys(send, receive);
        return true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _state?.Dispose();
        _state = null;
        _ephemeral.Dispose();
        CryptographicOperations.ZeroMemory(_psk);
    }
}

/// <summary>A validated Init message, ready to be answered. Dispose when finished or rejected.</summary>
[SkipLocalsInit]
internal sealed class HandshakeResponse : IDisposable
{
    private readonly SymmetricState _state;
    private readonly byte[] _initiatorEphemeral;
    private readonly byte[] _psk;
    private bool _written;
    private bool _disposed;

    internal HandshakeResponse(SymmetricState state, byte[] initiatorEphemeral, byte[] initiatorStatic, ulong timestamp, uint initiatorIndex, byte[] psk)
    {
        _state = state;
        _initiatorEphemeral = initiatorEphemeral;
        InitiatorStatic = initiatorStatic;
        Timestamp = timestamp;
        InitiatorIndex = initiatorIndex;
        _psk = psk;
    }

    public byte[] InitiatorStatic { get; }

    public ulong Timestamp { get; }

    public uint InitiatorIndex { get; }

    public int WriteResponse(Span<byte> destination, uint senderIndex, out SessionKeys keys)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_written)
        {
            throw new InvalidOperationException("Handshake Response has already been written.");
        }

        if (destination.Length < WireFormat.ResponseSize)
        {
            throw new ArgumentException($"Destination must be at least {WireFormat.ResponseSize} bytes.", nameof(destination));
        }

        _written = true;
        using P256Key ephemeral = P256.Generate();
        Span<byte> message = destination[..WireFormat.ResponseSize];
        message.Clear();
        message[0] = PacketType.HandshakeResponse;
        BinaryPrimitives.WriteUInt32LittleEndian(message[4..], senderIndex);
        BinaryPrimitives.WriteUInt32LittleEndian(message[8..], InitiatorIndex);
        P256.ExportPublicKey(ephemeral, message.Slice(12, P256.PublicKeySize));

        Span<byte> shared = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        try
        {
            _state.MixHash(message[..76]);
            if (!P256.TryAgreeValidated(ephemeral, _initiatorEphemeral, shared))
            {
                throw new CryptographicException("Initiator ephemeral key is invalid.");
            }

            _state.MixKey(shared);
            if (!P256.TryAgreeValidated(ephemeral, InitiatorStatic, shared))
            {
                throw new CryptographicException("Initiator static key is invalid.");
            }

            _state.MixKey(shared);
            _state.MixKeyAndHash(_psk, key);
            _state.EncryptAndHash(key, ReadOnlySpan<byte>.Empty, message.Slice(76, 16));

            var initiatorToResponder = new byte[32];
            var responderToInitiator = new byte[32];
            _state.Split(initiatorToResponder, responderToInitiator);
            keys = new SessionKeys(Send: responderToInitiator, Receive: initiatorToResponder);
            return WireFormat.ResponseSize;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(key);
            Dispose();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _state.Dispose();
        CryptographicOperations.ZeroMemory(_psk);
    }
}

[SkipLocalsInit]
internal static class HandshakeResponder
{
    /// <summary>Maximum allowed clock skew between initiator Init timestamp and local UTC wall clock (5 minutes).</summary>
    public const long MaxTimestampSkewMs = 5 * 60 * 1000;

    /// <summary>
    /// Validates an Init message against <paramref name="psk"/> and enforces bounded wall-clock freshness.
    /// Fails silently on anything wrong. Caller must dispose <paramref name="response"/>.
    /// </summary>
    public static bool TryReadInit(
        StaticIdentity local,
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> psk,
        [NotNullWhen(true)] out HandshakeResponse? response,
        long? nowUnixMs = null)
    {
        response = null;
        if (psk.Length != ControlMessages.PskSize || message.Length != WireFormat.InitSize || message[0] != PacketType.HandshakeInit)
        {
            return false;
        }

        SymmetricState state = SymmetricState.Initialize(local.PublicKey);
        ReadOnlySpan<byte> ephemeral = message.Slice(16, P256.PublicKeySize);
        Span<byte> shared = stackalloc byte[32];
        Span<byte> key = stackalloc byte[32];
        var initiatorStatic = new byte[P256.PublicKeySize];
        Span<byte> timestampBytes = stackalloc byte[8];
        bool succeeded = false;
        try
        {
            state.MixHash(message[..80]);
            state.MixKeyAndHash(psk);

            if (!P256.TryAgree(local.Key, ephemeral, shared))
            {
                return false;
            }

            state.MixKey(shared, key);
            if (!state.DecryptAndHash(key, message.Slice(80, 80), initiatorStatic))
            {
                return false;
            }

            if (!P256.TryAgree(local.Key, initiatorStatic, shared))
            {
                return false;
            }

            state.MixKey(shared, key);
            if (!state.DecryptAndHash(key, message.Slice(160, 24), timestampBytes))
            {
                return false;
            }

            ulong timestamp = BinaryPrimitives.ReadUInt64LittleEndian(timestampBytes);
            long now = nowUnixMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (now < 0 || timestamp > (ulong)long.MaxValue)
            {
                return false;
            }

            ulong nowU = (ulong)now;
            ulong diff = timestamp >= nowU ? timestamp - nowU : nowU - timestamp;
            if (diff > (ulong)MaxTimestampSkewMs)
            {
                return false;
            }

            response = new HandshakeResponse(
                state,
                ephemeral.ToArray(),
                initiatorStatic,
                timestamp,
                BinaryPrimitives.ReadUInt32LittleEndian(message[4..]),
                psk.ToArray());
            succeeded = true;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(shared);
            CryptographicOperations.ZeroMemory(key);
            if (!succeeded)
            {
                state.Dispose();
            }
        }
    }
}
