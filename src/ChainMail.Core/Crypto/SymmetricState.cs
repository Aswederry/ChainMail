using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace ChainMail.Core.Crypto;

/// <summary>
/// Noise-style chaining key + transcript hash used while running the handshake.
/// Every key derived here encrypts exactly one message, so a zero nonce is safe.
/// </summary>
[SkipLocalsInit]
internal sealed class SymmetricState : IDisposable
{
    private static readonly byte[] InitialChainingKey = SHA256.HashData("ChainMail_IKpsk2_P256_AESGCM_SHA256_v2"u8);

    private readonly byte[] _chainingKey = new byte[32];
    private readonly byte[] _hash = new byte[32];

    private SymmetricState()
    {
    }

    public static SymmetricState Initialize(ReadOnlySpan<byte> responderStaticKey)
    {
        var state = new SymmetricState();
        InitialChainingKey.CopyTo(state._chainingKey, 0);
        InitialChainingKey.CopyTo(state._hash, 0);
        state.MixHash(responderStaticKey);
        return state;
    }

    public SymmetricState Clone()
    {
        var copy = new SymmetricState();
        _chainingKey.CopyTo(copy._chainingKey, 0);
        _hash.CopyTo(copy._hash, 0);
        return copy;
    }

    public void MixHash(ReadOnlySpan<byte> data)
    {
        if (data.Length <= 224)
        {
            Span<byte> combined = stackalloc byte[32 + data.Length];
            try
            {
                _hash.CopyTo(combined);
                data.CopyTo(combined[32..]);
                SHA256.HashData(combined, _hash);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combined);
            }

            return;
        }

        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(_hash);
        hash.AppendData(data);
        hash.GetHashAndReset(_hash);
    }

    public void MixKey(ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> discarded = stackalloc byte[32];
        try
        {
            MixKey(inputKeyMaterial, discarded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(discarded);
        }
    }

    public void MixKey(ReadOnlySpan<byte> inputKeyMaterial, Span<byte> key)
    {
        Span<byte> output = stackalloc byte[64];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, output, _chainingKey, ReadOnlySpan<byte>.Empty);
            output[..32].CopyTo(_chainingKey);
            output[32..].CopyTo(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>Noise Section 9.2 MixKeyAndHash for PSK mixing: derives (ck, temp_h, k) and absorbs temp_h into the transcript hash.</summary>
    public void MixKeyAndHash(ReadOnlySpan<byte> inputKeyMaterial)
    {
        Span<byte> discarded = stackalloc byte[32];
        try
        {
            MixKeyAndHash(inputKeyMaterial, discarded);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(discarded);
        }
    }

    /// <summary>Noise Section 9.2 MixKeyAndHash for PSK mixing: derives (ck, temp_h, k) and absorbs temp_h into the transcript hash.</summary>
    public void MixKeyAndHash(ReadOnlySpan<byte> inputKeyMaterial, Span<byte> key)
    {
        Span<byte> output = stackalloc byte[96];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, inputKeyMaterial, output, _chainingKey, ReadOnlySpan<byte>.Empty);
            output[..32].CopyTo(_chainingKey);
            MixHash(output.Slice(32, 32));
            output.Slice(64, 32).CopyTo(key);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    /// <summary>Encrypts into <paramref name="destination"/> (plaintext length + 16 tag bytes) with the transcript as associated data.</summary>
    public void EncryptAndHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> plaintext, Span<byte> destination)
    {
        Span<byte> nonce = stackalloc byte[12];
        nonce.Clear();
        using (var aead = new AesGcm(key, 16))
        {
            aead.Encrypt(nonce, plaintext, destination[..plaintext.Length], destination.Slice(plaintext.Length, 16), _hash);
        }

        MixHash(destination[..(plaintext.Length + 16)]);
    }

    public bool DecryptAndHash(ReadOnlySpan<byte> key, ReadOnlySpan<byte> ciphertext, Span<byte> plaintext)
    {
        if (ciphertext.Length < 16)
        {
            return false;
        }

        int length = ciphertext.Length - 16;
        Span<byte> nonce = stackalloc byte[12];
        nonce.Clear();
        try
        {
            using var aead = new AesGcm(key, 16);
            aead.Decrypt(nonce, ciphertext[..length], ciphertext[length..], plaintext[..length], _hash);
        }
        catch (CryptographicException)
        {
            return false;
        }

        MixHash(ciphertext);
        return true;
    }

    /// <summary>Derives the two transport keys: initiator→responder and responder→initiator.</summary>
    public void Split(Span<byte> initiatorToResponder, Span<byte> responderToInitiator)
    {
        Span<byte> output = stackalloc byte[64];
        try
        {
            HKDF.DeriveKey(HashAlgorithmName.SHA256, ReadOnlySpan<byte>.Empty, output, _chainingKey, "transport"u8);
            output[..32].CopyTo(initiatorToResponder);
            output[32..].CopyTo(responderToInitiator);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(output);
        }
    }

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(_chainingKey);
        CryptographicOperations.ZeroMemory(_hash);
    }
}
