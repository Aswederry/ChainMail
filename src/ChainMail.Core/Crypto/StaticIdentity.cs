using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using ChainMail.Core.Model;

namespace ChainMail.Core.Crypto;

/// <summary>A node's long-term P-256 key pair. The public key is its identity; the node id is derived from it.</summary>
[SkipLocalsInit]
public sealed class StaticIdentity : IDisposable
{
    private readonly P256Key _signer;
    private bool _disposed;

    private StaticIdentity(P256Key key, byte[] publicKey, P256Key signer)
    {
        Key = key;
        PublicKey = publicKey;
        _signer = signer;
        NodeId = NodeId.FromPublicKey(publicKey);
    }

    internal P256Key Key { get; }

    public byte[] PublicKey { get; }

    public NodeId NodeId { get; }

    public static StaticIdentity Generate()
    {
        P256Key key = P256.Generate();
        Span<byte> priv = stackalloc byte[P256.PrivateKeySize];
        try
        {
            var pub = new byte[P256.PublicKeySize];
            P256.ExportKeyPair(key, pub, priv);
            P256Key signer = P256.ImportEcdsaValidated(pub, priv);
            return new StaticIdentity(key, pub, signer);
        }
        catch
        {
            key.Dispose();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(priv);
        }
    }

    public static StaticIdentity Import(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
    {
        if (privateKey.Length != P256.PrivateKeySize || publicKey.Length != P256.PublicKeySize)
        {
            throw new CryptographicException("Stored identity key has the wrong size.");
        }

        if (!P256.IsValidPublicKey(publicKey))
        {
            throw new CryptographicException("Stored identity public key is invalid.");
        }

        P256Key key = P256.ImportValidated(publicKey, privateKey);
        try
        {
            P256Key signer = P256.ImportEcdsaValidated(publicKey, privateKey);
            return new StaticIdentity(key, publicKey.ToArray(), signer);
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Signs <paramref name="data"/> using ECDSA-SHA256 in 64-byte IEEE P1363 format.</summary>
    public byte[] Sign(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return P256.Sign(_signer, data);
    }

    public byte[] ExportPrivateKey()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var d = new byte[P256.PrivateKeySize];
        P256.ExportPrivateKey(Key, d);
        return d;
    }

    public void ExportPrivateKey(Span<byte> destination)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        P256.ExportPrivateKey(Key, destination);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _signer.Dispose();
        Key.Dispose();
    }
}
