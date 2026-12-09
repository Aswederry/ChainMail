using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Crypto;

/// <summary>
/// AES-256-GCM transport encryption for one session.
/// Packet layout: [0]=0xC3, [4..8)=receiver index, [8..16)=counter, ciphertext, 16-byte tag.
/// The 16-byte header is authenticated as associated data; the nonce is 4 zero bytes + the counter.
/// Sealing may happen on several threads; opening only ever happens on the receive thread.
/// </summary>
[SkipLocalsInit]
internal sealed class TransportCipher : IDisposable
{
    public const int HeaderSize = 16;
    public const int TagSize = 16;
    public const int Overhead = HeaderSize + TagSize;

    /// <summary>Soft AES-256-GCM message threshold at which callers should trigger a session rekey (~16.7M packets).</summary>
    public const ulong RekeyAfterMessages = 1UL << 24;

    /// <summary>Hard AES-256-GCM invocation ceiling (NIST SP 800-38D).</summary>
    public const ulong RejectAfterMessages = 1UL << 32;

    private readonly AesGcm _send;
    private readonly AesGcm _receive;
    private readonly Lock _sendLock = new();
    private ReplayWindow _replay;
    private long _sendCounter = -1;
    private volatile bool _disposed;

    public TransportCipher(byte[] sendKey, byte[] receiveKey)
    {
        try
        {
            _send = new AesGcm(sendKey, TagSize);
            try
            {
                _receive = new AesGcm(receiveKey, TagSize);
            }
            catch
            {
                _send.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sendKey);
            CryptographicOperations.ZeroMemory(receiveKey);
        }
    }

    public ulong MessagesSent => (ulong)(Volatile.Read(ref _sendCounter) + 1);

    public bool NeedsRekey => MessagesSent >= RekeyAfterMessages;

    /// <summary>Seals <paramref name="plaintext"/> into <paramref name="destination"/>. Returns the packet size, or -1.</summary>
    public int Seal(uint receiverIndex, ReadOnlySpan<byte> plaintext, Span<byte> destination)
    {
        if (destination.Length < Overhead || plaintext.Length > destination.Length - Overhead)
        {
            return -1;
        }

        int total = plaintext.Length + Overhead;
        Span<byte> nonce = stackalloc byte[12];
        lock (_sendLock)
        {
            if (_disposed)
            {
                return -1;
            }

            ulong counter = (ulong)(_sendCounter + 1);
            if (counter >= RejectAfterMessages)
            {
                return -1;
            }

            Volatile.Write(ref _sendCounter, (long)counter);
            BinaryPrimitives.WriteUInt32LittleEndian(destination, PacketType.Transport);
            BinaryPrimitives.WriteUInt32LittleEndian(destination[4..], receiverIndex);
            BinaryPrimitives.WriteUInt64LittleEndian(destination[8..], counter);

            WriteNonce(nonce, counter);
            _send.Encrypt(
                nonce,
                plaintext,
                destination.Slice(HeaderSize, plaintext.Length),
                destination.Slice(HeaderSize + plaintext.Length, TagSize),
                destination[..HeaderSize]);
        }

        return total;
    }

    /// <summary>Authenticates and decrypts a transport packet, rejecting replays and counters above the AES-GCM ceiling.</summary>
    public bool TryOpen(ReadOnlySpan<byte> packet, Span<byte> plaintext, out int length)
    {
        length = 0;
        if (_disposed || packet.Length < Overhead || packet[0] != PacketType.Transport)
        {
            return false;
        }

        ulong counter = BinaryPrimitives.ReadUInt64LittleEndian(packet[8..]);
        if (counter >= RejectAfterMessages || !_replay.IsAcceptable(counter))
        {
            return false;
        }

        int bodyLength = packet.Length - Overhead;
        if (plaintext.Length < bodyLength)
        {
            return false;
        }

        Span<byte> nonce = stackalloc byte[12];
        WriteNonce(nonce, counter);
        try
        {
            _receive.Decrypt(
                nonce,
                packet.Slice(HeaderSize, bodyLength),
                packet.Slice(HeaderSize + bodyLength, TagSize),
                plaintext[..bodyLength],
                packet[..HeaderSize]);
        }
        catch (Exception ex) when (ex is CryptographicException or ObjectDisposedException)
        {
            return false;
        }

        _replay.MarkChecked(counter);
        length = bodyLength;
        return true;
    }

    public void Dispose()
    {
        lock (_sendLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _send.Dispose();
            _receive.Dispose();
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WriteNonce(Span<byte> nonce, ulong counter)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(nonce, 0);
        BinaryPrimitives.WriteUInt64LittleEndian(nonce[4..], counter);
    }
}
