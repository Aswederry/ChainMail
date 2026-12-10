using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ChainMail.Core.Crypto;

/// <summary>
/// Lightweight handle wrapper around an in-process Windows CNG BCrypt P-256 key handle.
/// Avoids the heavy NCrypt KSP layer used by <see cref="ECDiffieHellmanCng"/> / <see cref="ECDsaCng"/>.
/// </summary>
internal sealed class P256Key : IDisposable
{
    private readonly nint _handle;

    // One reference for the owner, one more for each native call in progress (like SafeHandle): the
    // handle is destroyed only when the last is released, never while bcrypt.dll is still using it.
    private int _references = 1;
    private int _disposed;

    internal P256Key(nint handle) => _handle = handle;

    /// <summary>
    /// The handle for one native call. Keeps the key alive and undestroyed until disposed:
    /// <c>using P256Key.Lease lease = key.Acquire();</c>
    /// </summary>
    internal Lease Acquire()
    {
        while (true)
        {
            int references = Volatile.Read(ref _references);
            ObjectDisposedException.ThrowIf(references == 0 || Volatile.Read(ref _disposed) != 0, this);
            if (Interlocked.CompareExchange(ref _references, references + 1, references) == references)
            {
                return new Lease(this);
            }
        }
    }

    internal readonly ref struct Lease(P256Key key)
    {
        public nint Handle => key._handle;

        public void Dispose() => key.Release();
    }

    ~P256Key() => DisposeCore();

    public void Dispose()
    {
        DisposeCore();
        GC.SuppressFinalize(this);
    }

    private void DisposeCore()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            Release(); // the owner's reference
        }
    }

    private void Release()
    {
        if (Interlocked.Decrement(ref _references) == 0 && _handle != 0)
        {
            P256.DestroyKeyHandle(_handle);
        }
    }
}

/// <summary>
/// NIST P-256 key agreement and ECDSA signing directly via in-process Windows CNG BCrypt (<c>bcrypt.dll</c>).
/// Zero third-party dependencies, NativeAOT-compatible, and avoids NCrypt KSP overhead and per-call allocations.
/// </summary>
[SkipLocalsInit]
internal static partial class P256
{
    public const int PublicKeySize = 64;
    public const int PrivateKeySize = 32;
    public const int SharedSecretSize = 32;
    public const int SignatureSize = 64;

    // BCRYPT_ECCKEY_BLOB magics (Windows SDK bcrypt.h)
    private const uint EcdhPublicP256Magic = 0x314B4345;  // 'ECK1'
    private const uint EcdhPrivateP256Magic = 0x324B4345; // 'ECK2'
    private const uint EcdsaPublicP256Magic = 0x31534345; // 'ECS1'
    private const uint EcdsaPrivateP256Magic = 0x32534345;// 'ECS2'
    private const int EccPublicBlobSize = 8 + PublicKeySize;                   // 72
    private const int EccPrivateBlobSize = 8 + PublicKeySize + PrivateKeySize; // 104

    private const uint KdfHashAlgorithm = 0x0;

    // NIST P-256 (secp256r1) prime p = 2^256 - 2^224 + 2^192 + 2^96 - 1 (little-endian 64-bit limbs).
    private const ulong P0 = 0xFFFFFFFF_FFFFFFFFUL;
    private const ulong P1 = 0x00000000_FFFFFFFFUL;
    private const ulong P2 = 0x00000000_00000000UL;
    private const ulong P3 = 0xFFFFFFFF_00000001UL;

    // Curve parameter b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B.
    private static readonly Field256 CurveP = new(P0, P1, P2, P3);
    private static readonly Field256 CurveB = new(
        0x3BCE3C3E_27D2604BUL,
        0x651D06B0_CC53B0F6UL,
        0xB3EBBD55_769886BCUL,
        0x5AC635D8_AA3A93E7UL);

    // NIST P-256 group order n and floor(n / 2) for canonical low-s ECDSA normalization (little-endian limbs).
    private const ulong N0 = 0xF3B9CAC2_FC632551UL;
    private const ulong N1 = 0xBCE6FAAD_A7179E84UL;
    private const ulong N2 = 0xFFFFFFFF_FFFFFFFFUL;
    private const ulong N3 = 0xFFFFFFFF_00000000UL;

    private const ulong HalfN0 = 0x79DCE561_7E3192A8UL;
    private const ulong HalfN1 = 0xDE737D56_D38BCF42UL;
    private const ulong HalfN2 = 0x7FFFFFFF_FFFFFFFFUL;
    private const ulong HalfN3 = 0x7FFFFFFF_80000000UL;

    private static readonly nint s_ecdhAlg = OpenAlgorithm("ECDH_P256");
    private static readonly nint s_ecdsaAlg = OpenAlgorithm("ECDSA_P256");
    private static readonly nint s_sha256AlgNamePtr = Marshal.StringToHGlobalUni("SHA256");
    private const uint Sha256AlgNameBytes = (6 + 1) * 2; // "SHA256\0" UTF-16

    public static P256Key Generate()
    {
        int status = BCryptGenerateKeyPair(s_ecdhAlg, out nint handle, 256, 0);
        if (status != 0)
        {
            throw new CryptographicException($"BCryptGenerateKeyPair failed (0x{status:X8}).");
        }

        status = BCryptFinalizeKeyPair(handle, 0);
        if (status != 0)
        {
            BCryptDestroyKey(handle);
            throw new CryptographicException($"BCryptFinalizeKeyPair failed (0x{status:X8}).");
        }

        return new P256Key(handle);
    }

    /// <summary>
    /// Zero-allocation check returning true iff <paramref name="publicKey"/> is a 64-byte affine point
    /// on NIST P-256 (y² ≡ x³ - 3x + b (mod p), 0 ≤ x, y &lt; p; cofactor h = 1).
    /// </summary>
    public static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize)
        {
            return false;
        }

        Field256 x = Field256.ReadBigEndian(publicKey[..32]);
        Field256 y = Field256.ReadBigEndian(publicKey[32..64]);
        if (!x.IsLessThanP() || !y.IsLessThanP())
        {
            return false;
        }

        Field256 lhs = Field256.MulModP(y, y);
        Field256 x2 = Field256.MulModP(x, x);
        Field256 x3 = Field256.MulModP(x2, x);
        Field256 threeX = Field256.AddModP(Field256.AddModP(x, x), x);
        Field256 rhs = Field256.AddModP(Field256.SubModP(x3, threeX), CurveB);
        return lhs.Equals(rhs);
    }

    /// <summary>Writes the uncompressed public point as X || Y (64 bytes).</summary>
    public static unsafe void ExportPublicKey(P256Key key, Span<byte> destination)
    {
        if (destination.Length < PublicKeySize)
        {
            throw new ArgumentException($"Destination must be at least {PublicKeySize} bytes.", nameof(destination));
        }

        Span<byte> blob = stackalloc byte[EccPublicBlobSize];
        fixed (byte* pBlob = blob)
        {
            using P256Key.Lease lease = key.Acquire();
            int status = BCryptExportKey(lease.Handle, 0, "ECCPUBLICBLOB", pBlob, EccPublicBlobSize, out uint written, 0);
            if (status != 0 || written != EccPublicBlobSize)
            {
                throw new CryptographicException($"BCryptExportKey(ECCPUBLICBLOB) failed (0x{status:X8}).");
            }
        }

        blob.Slice(8, PublicKeySize).CopyTo(destination);
    }

    /// <summary>Writes both the 64-byte public key and 32-byte private scalar from an ECDH key.</summary>
    internal static unsafe void ExportKeyPair(P256Key key, Span<byte> publicKey, Span<byte> privateKey)
    {
        if (publicKey.Length < PublicKeySize || privateKey.Length < PrivateKeySize)
        {
            throw new ArgumentException("Destination buffer is too small.");
        }

        Span<byte> blob = stackalloc byte[EccPrivateBlobSize];
        try
        {
            fixed (byte* pBlob = blob)
            {
                using P256Key.Lease lease = key.Acquire();
                int status = BCryptExportKey(lease.Handle, 0, "ECCPRIVATEBLOB", pBlob, EccPrivateBlobSize, out uint written, 0);
                if (status != 0 || written != EccPrivateBlobSize)
                {
                    throw new CryptographicException($"BCryptExportKey(ECCPRIVATEBLOB) failed (0x{status:X8}).");
                }
            }

            blob.Slice(8, PublicKeySize).CopyTo(publicKey);
            blob.Slice(8 + PublicKeySize, PrivateKeySize).CopyTo(privateKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    /// <summary>Writes only the 32-byte private scalar into <paramref name="destination"/>.</summary>
    internal static unsafe void ExportPrivateKey(P256Key key, Span<byte> destination)
    {
        if (destination.Length < PrivateKeySize)
        {
            throw new ArgumentException($"Destination must be at least {PrivateKeySize} bytes.", nameof(destination));
        }

        Span<byte> blob = stackalloc byte[EccPrivateBlobSize];
        try
        {
            fixed (byte* pBlob = blob)
            {
                using P256Key.Lease lease = key.Acquire();
                int status = BCryptExportKey(lease.Handle, 0, "ECCPRIVATEBLOB", pBlob, EccPrivateBlobSize, out uint written, 0);
                if (status != 0 || written != EccPrivateBlobSize)
                {
                    throw new CryptographicException($"BCryptExportKey(ECCPRIVATEBLOB) failed (0x{status:X8}).");
                }
            }

            blob.Slice(8 + PublicKeySize, PrivateKeySize).CopyTo(destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(blob);
        }
    }

    public static P256Key Import(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey = default)
    {
        if (!IsValidPublicKey(publicKey))
        {
            throw new CryptographicException("Invalid P-256 public key.");
        }

        return ImportValidated(publicKey, privateKey);
    }

    public static P256Key ImportEcdsa(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey = default)
    {
        if (!IsValidPublicKey(publicKey))
        {
            throw new CryptographicException("Invalid P-256 public key.");
        }

        return ImportEcdsaValidated(publicKey, privateKey);
    }

    /// <summary>Computes a 64-byte IEEE P1363 ECDSA-SHA256 signature over <paramref name="data"/>.</summary>
    public static unsafe byte[] Sign(P256Key key, ReadOnlySpan<byte> data)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(data, hash);
        var signature = new byte[SignatureSize];
        fixed (byte* pHash = hash)
        fixed (byte* pSig = signature)
        {
            using P256Key.Lease lease = key.Acquire();
            int status = BCryptSignHash(lease.Handle, 0, pHash, 32, pSig, SignatureSize, out uint written, 0);
            if (status != 0 || written != SignatureSize)
            {
                throw new CryptographicException($"BCryptSignHash failed (0x{status:X8}).");
            }
        }

        NormalizeLowS(signature.AsSpan(32, 32));
        return signature;
    }

    /// <summary>Verifies a 64-byte IEEE P1363 ECDSA-SHA256 signature against a 64-byte P-256 public key.</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureSize || !IsValidPublicKey(publicKey))
        {
            return false;
        }

        return VerifyValidated(publicKey, data, signature);
    }

    /// <summary>Zero-allocation ECDSA-SHA256 verification assuming <paramref name="publicKey"/> already passed <see cref="IsValidPublicKey"/>.</summary>
    internal static unsafe bool VerifyValidated(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (signature.Length != SignatureSize || publicKey.Length != PublicKeySize || !IsCanonicalLowS(signature.Slice(32, 32)))
        {
            return false;
        }

        Span<byte> blob = stackalloc byte[EccPublicBlobSize];
        WritePublicBlob(blob, EcdsaPublicP256Magic, publicKey);

        nint keyHandle = 0;
        try
        {
            fixed (byte* pBlob = blob)
            {
                if (BCryptImportKeyPair(s_ecdsaAlg, 0, "ECCPUBLICBLOB", out keyHandle, pBlob, EccPublicBlobSize, 0) != 0)
                {
                    return false;
                }
            }

            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(data, hash);
            fixed (byte* pHash = hash)
            fixed (byte* pSig = signature)
            {
                return BCryptVerifySignature(keyHandle, 0, pHash, 32, pSig, SignatureSize, 0) == 0;
            }
        }
        finally
        {
            if (keyHandle != 0)
            {
                BCryptDestroyKey(keyHandle);
            }
        }
    }

    /// <summary>
    /// Zero-allocation SHA-256 of the ECDH shared secret into <paramref name="destination"/> (32 bytes).
    /// Returns false when the remote point is malformed or not on the curve.
    /// </summary>
    public static bool TryAgree(P256Key local, ReadOnlySpan<byte> remotePublicKey, Span<byte> destination)
    {
        if (destination.Length < SharedSecretSize || !IsValidPublicKey(remotePublicKey))
        {
            return false;
        }

        return TryAgreeValidated(local, remotePublicKey, destination);
    }

    /// <summary>
    /// Computes two ECDH agreements against the same validated <paramref name="remotePublicKey"/> while
    /// importing the remote public key into BCrypt only once.
    /// </summary>
    internal static unsafe bool TryAgreePair(
        P256Key localFirst,
        P256Key localSecond,
        ReadOnlySpan<byte> remotePublicKey,
        Span<byte> firstDestination,
        Span<byte> secondDestination,
        bool validateRemote = true)
    {
        if (remotePublicKey.Length != PublicKeySize ||
            firstDestination.Length < SharedSecretSize ||
            secondDestination.Length < SharedSecretSize ||
            (validateRemote && !IsValidPublicKey(remotePublicKey)))
        {
            return false;
        }

        Span<byte> blob = stackalloc byte[EccPublicBlobSize];
        WritePublicBlob(blob, EcdhPublicP256Magic, remotePublicKey);

        nint pubHandle = 0;
        try
        {
            fixed (byte* pBlob = blob)
            {
                if (BCryptImportKeyPair(s_ecdhAlg, 0, "ECCPUBLICBLOB", out pubHandle, pBlob, EccPublicBlobSize, 0) != 0)
                {
                    return false;
                }
            }

            using P256Key.Lease first = localFirst.Acquire();
            using P256Key.Lease second = localSecond.Acquire();
            return TryAgreeWithPublicHandle(first.Handle, pubHandle, firstDestination) &&
                   TryAgreeWithPublicHandle(second.Handle, pubHandle, secondDestination);
        }
        finally
        {
            if (pubHandle != 0)
            {
                BCryptDestroyKey(pubHandle);
            }
        }
    }

    internal static unsafe bool TryAgreeValidated(P256Key local, ReadOnlySpan<byte> remotePublicKey, Span<byte> destination)
    {
        if (destination.Length < SharedSecretSize || remotePublicKey.Length != PublicKeySize)
        {
            return false;
        }

        Span<byte> blob = stackalloc byte[EccPublicBlobSize];
        WritePublicBlob(blob, EcdhPublicP256Magic, remotePublicKey);

        nint pubHandle = 0;
        try
        {
            fixed (byte* pBlob = blob)
            {
                if (BCryptImportKeyPair(s_ecdhAlg, 0, "ECCPUBLICBLOB", out pubHandle, pBlob, EccPublicBlobSize, 0) != 0)
                {
                    return false;
                }
            }

            using P256Key.Lease lease = local.Acquire();
            return TryAgreeWithPublicHandle(lease.Handle, pubHandle, destination);
        }
        finally
        {
            if (pubHandle != 0)
            {
                BCryptDestroyKey(pubHandle);
            }
        }
    }

    private static unsafe bool TryAgreeWithPublicHandle(nint localPrivHandle, nint remotePubHandle, Span<byte> destination)
    {
        nint secretHandle = 0;
        try
        {
            if (BCryptSecretAgreement(localPrivHandle, remotePubHandle, out secretHandle, 0) != 0)
            {
                return false;
            }

            BCryptBuffer hashParam = new()
            {
                cbBuffer = Sha256AlgNameBytes,
                BufferType = KdfHashAlgorithm,
                pvBuffer = s_sha256AlgNamePtr,
            };
            BCryptBufferDesc paramList = new()
            {
                ulVersion = 0,
                cBuffers = 1,
                pBuffers = &hashParam,
            };

            fixed (byte* pDest = destination)
            {
                int status = BCryptDeriveKey(secretHandle, "HASH", &paramList, pDest, SharedSecretSize, out uint written, 0);
                return status == 0 && written == SharedSecretSize;
            }
        }
        finally
        {
            if (secretHandle != 0)
            {
                BCryptDestroySecret(secretHandle);
            }
        }
    }

    internal static P256Key ImportValidated(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey = default) =>
        ImportKeyCore(s_ecdhAlg, EcdhPublicP256Magic, EcdhPrivateP256Magic, publicKey, privateKey);

    internal static P256Key ImportEcdsaValidated(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> privateKey = default) =>
        ImportKeyCore(s_ecdsaAlg, EcdsaPublicP256Magic, EcdsaPrivateP256Magic, publicKey, privateKey);

    private static unsafe P256Key ImportKeyCore(
        nint algHandle,
        uint publicMagic,
        uint privateMagic,
        ReadOnlySpan<byte> publicKey,
        ReadOnlySpan<byte> privateKey)
    {
        if (publicKey.Length != PublicKeySize)
        {
            throw new CryptographicException("Invalid P-256 public key length.");
        }

        if (privateKey.IsEmpty)
        {
            Span<byte> blob = stackalloc byte[EccPublicBlobSize];
            WritePublicBlob(blob, publicMagic, publicKey);
            fixed (byte* pBlob = blob)
            {
                int status = BCryptImportKeyPair(algHandle, 0, "ECCPUBLICBLOB", out nint handle, pBlob, EccPublicBlobSize, 0);
                if (status != 0)
                {
                    throw new CryptographicException($"BCryptImportKeyPair(ECCPUBLICBLOB) failed (0x{status:X8}).");
                }

                return new P256Key(handle);
            }
        }

        if (privateKey.Length != PrivateKeySize)
        {
            throw new CryptographicException("Invalid P-256 private key length.");
        }

        Span<byte> privBlob = stackalloc byte[EccPrivateBlobSize];
        try
        {
            BinaryPrimitives.WriteUInt32LittleEndian(privBlob, privateMagic);
            BinaryPrimitives.WriteUInt32LittleEndian(privBlob[4..], 32);
            publicKey.CopyTo(privBlob[8..]);
            privateKey.CopyTo(privBlob[(8 + PublicKeySize)..]);
            fixed (byte* pBlob = privBlob)
            {
                int status = BCryptImportKeyPair(algHandle, 0, "ECCPRIVATEBLOB", out nint handle, pBlob, EccPrivateBlobSize, 0);
                if (status != 0)
                {
                    throw new CryptographicException($"BCryptImportKeyPair(ECCPRIVATEBLOB) failed (0x{status:X8}).");
                }

                return new P256Key(handle);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(privBlob);
        }
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static void WritePublicBlob(Span<byte> blob, uint magic, ReadOnlySpan<byte> publicKey)
    {
        BinaryPrimitives.WriteUInt32LittleEndian(blob, magic);
        BinaryPrimitives.WriteUInt32LittleEndian(blob[4..], 32);
        publicKey.CopyTo(blob[8..]);
    }

    /// <summary>Returns true iff the 32-byte big-endian scalar satisfies 1 ≤ s ≤ floor(n / 2).</summary>
    internal static bool IsCanonicalLowS(ReadOnlySpan<byte> sBytes)
    {
        if (sBytes.Length != 32)
        {
            return false;
        }

        ulong l3 = BinaryPrimitives.ReadUInt64BigEndian(sBytes);
        ulong l2 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[8..]);
        ulong l1 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[16..]);
        ulong l0 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[24..]);
        if ((l0 | l1 | l2 | l3) == 0)
        {
            return false;
        }

        return CompareU256(l0, l1, l2, l3, HalfN0, HalfN1, HalfN2, HalfN3) <= 0;
    }

    /// <summary>If s &gt; floor(n / 2), replaces s in place with n - s so every ECDSA signature is canonical low-s.</summary>
    private static void NormalizeLowS(Span<byte> sBytes)
    {
        ulong l3 = BinaryPrimitives.ReadUInt64BigEndian(sBytes);
        ulong l2 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[8..]);
        ulong l1 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[16..]);
        ulong l0 = BinaryPrimitives.ReadUInt64BigEndian(sBytes[24..]);
        if (CompareU256(l0, l1, l2, l3, HalfN0, HalfN1, HalfN2, HalfN3) <= 0)
        {
            return;
        }

        // Compute r = n - s (guaranteed s < n).
        ulong r0 = N0 - l0;
        ulong borrow = N0 < l0 ? 1UL : 0UL;

        ulong t1 = N1 - l1;
        ulong b1 = N1 < l1 ? 1UL : 0UL;
        ulong r1 = t1 - borrow;
        borrow = b1 + (t1 < borrow ? 1UL : 0UL);

        ulong t2 = N2 - l2;
        ulong b2 = N2 < l2 ? 1UL : 0UL;
        ulong r2 = t2 - borrow;
        borrow = b2 + (t2 < borrow ? 1UL : 0UL);

        ulong r3 = N3 - l3 - borrow;

        BinaryPrimitives.WriteUInt64BigEndian(sBytes, r3);
        BinaryPrimitives.WriteUInt64BigEndian(sBytes[8..], r2);
        BinaryPrimitives.WriteUInt64BigEndian(sBytes[16..], r1);
        BinaryPrimitives.WriteUInt64BigEndian(sBytes[24..], r0);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static int CompareU256(ulong a0, ulong a1, ulong a2, ulong a3, ulong b0, ulong b1, ulong b2, ulong b3)
    {
        if (a3 != b3) return a3 < b3 ? -1 : 1;
        if (a2 != b2) return a2 < b2 ? -1 : 1;
        if (a1 != b1) return a1 < b1 ? -1 : 1;
        if (a0 != b0) return a0 < b0 ? -1 : 1;
        return 0;
    }

    internal static void DestroyKeyHandle(nint handle) => BCryptDestroyKey(handle);

    private static nint OpenAlgorithm(string algId)
    {
        int status = BCryptOpenAlgorithmProvider(out nint handle, algId, null, 0);
        if (status != 0)
        {
            throw new CryptographicException($"BCryptOpenAlgorithmProvider({algId}) failed (0x{status:X8}).");
        }

        return handle;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BCryptBuffer
    {
        public uint cbBuffer;
        public uint BufferType;
        public nint pvBuffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct BCryptBufferDesc
    {
        public uint ulVersion;
        public uint cBuffers;
        public BCryptBuffer* pBuffers;
    }

    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptOpenAlgorithmProvider(out nint phAlgorithm, string pszAlgId, string? pszImplementation, uint dwFlags);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptGenerateKeyPair(nint hAlgorithm, out nint phKey, uint dwLength, uint dwFlags);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptFinalizeKeyPair(nint hKey, uint dwFlags);

    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int BCryptImportKeyPair(nint hAlgorithm, nint hImportKey, string pszBlobType, out nint phKey, byte* pbInput, uint cbInput, uint dwFlags);

    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int BCryptExportKey(nint hKey, nint hExportKey, string pszBlobType, byte* pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptDestroyKey(nint hKey);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptSecretAgreement(nint hPrivKey, nint hPubKey, out nint phAgreedSecret, uint dwFlags);

    [LibraryImport("bcrypt.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int BCryptDeriveKey(nint hSharedSecret, string pwszKDF, BCryptBufferDesc* pParameterList, byte* pbDerivedKey, uint cbDerivedKey, out uint pcbResult, uint dwFlags);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int BCryptDestroySecret(nint hSecret);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int BCryptSignHash(nint hKey, nint pPaddingInfo, byte* pbInput, uint cbInput, byte* pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

    [LibraryImport("bcrypt.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int BCryptVerifySignature(nint hKey, nint pPaddingInfo, byte* pbHash, uint cbHash, byte* pbSignature, uint cbSignature, uint dwFlags);

    /// <summary>Stack-only 256-bit field element modulo the NIST P-256 prime p.</summary>
    private readonly struct Field256(ulong l0, ulong l1, ulong l2, ulong l3) : IEquatable<Field256>
    {
        public readonly ulong L0 = l0;
        public readonly ulong L1 = l1;
        public readonly ulong L2 = l2;
        public readonly ulong L3 = l3;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public static Field256 ReadBigEndian(ReadOnlySpan<byte> bytes) => new(
            BinaryPrimitives.ReadUInt64BigEndian(bytes[24..]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[16..]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes[8..]),
            BinaryPrimitives.ReadUInt64BigEndian(bytes));

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool IsLessThanP()
        {
            if (L3 != P3)
            {
                return L3 < P3;
            }

            if (L2 != P2)
            {
                return L2 < P2;
            }

            if (L1 != P1)
            {
                return L1 < P1;
            }

            return L0 < P0;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool Equals(Field256 other) => L0 == other.L0 && L1 == other.L1 && L2 == other.L2 && L3 == other.L3;

        public static Field256 AddModP(Field256 a, Field256 b)
        {
            (Field256 sum, long carry) = AddRaw(a, b);
            if (carry != 0 || !sum.IsLessThanP())
            {
                (sum, _) = SubRaw(sum, CurveP);
            }

            return sum;
        }

        public static Field256 SubModP(Field256 a, Field256 b)
        {
            (Field256 diff, long borrow) = SubRaw(a, b);
            if (borrow != 0)
            {
                (diff, _) = AddRaw(diff, CurveP);
            }

            return diff;
        }

        public static Field256 MulModP(Field256 a, Field256 b)
        {
            // Fully unrolled 4x4 limb schoolbook multiply -> 8 64-bit limbs.
            UInt128 p = (UInt128)a.L0 * b.L0;
            ulong t0 = (ulong)p;
            UInt128 c = p >> 64;

            p = ((UInt128)a.L0 * b.L1) + c;
            ulong t1 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L0 * b.L2) + c;
            ulong t2 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L0 * b.L3) + c;
            ulong t3 = (ulong)p;
            ulong t4 = (ulong)(p >> 64);

            p = ((UInt128)a.L1 * b.L0) + t1;
            t1 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L1 * b.L1) + t2 + c;
            t2 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L1 * b.L2) + t3 + c;
            t3 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L1 * b.L3) + t4 + c;
            t4 = (ulong)p;
            ulong t5 = (ulong)(p >> 64);

            p = ((UInt128)a.L2 * b.L0) + t2;
            t2 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L2 * b.L1) + t3 + c;
            t3 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L2 * b.L2) + t4 + c;
            t4 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L2 * b.L3) + t5 + c;
            t5 = (ulong)p;
            ulong t6 = (ulong)(p >> 64);

            p = ((UInt128)a.L3 * b.L0) + t3;
            t3 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L3 * b.L1) + t4 + c;
            t4 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L3 * b.L2) + t5 + c;
            t5 = (ulong)p;
            c = p >> 64;

            p = ((UInt128)a.L3 * b.L3) + t6 + c;
            t6 = (ulong)p;
            ulong t7 = (ulong)(p >> 64);

            // FIPS 186-4 Appendix D.2.3 fast Solinas reduction modulo P-256 prime p.
            long c0 = (uint)t0;
            long c1 = (uint)(t0 >> 32);
            long c2 = (uint)t1;
            long c3 = (uint)(t1 >> 32);
            long c4 = (uint)t2;
            long c5 = (uint)(t2 >> 32);
            long c6 = (uint)t3;
            long c7 = (uint)(t3 >> 32);
            long c8 = (uint)t4;
            long c9 = (uint)(t4 >> 32);
            long c10 = (uint)t5;
            long c11 = (uint)(t5 >> 32);
            long c12 = (uint)t6;
            long c13 = (uint)(t6 >> 32);
            long c14 = (uint)t7;
            long c15 = (uint)(t7 >> 32);

            long acc0 = c0 + c8 + c9 - c11 - c12 - c13 - c14;
            long acc1 = c1 + c9 + c10 - c12 - c13 - c14 - c15;
            long acc2 = c2 + c10 + c11 - c13 - c14 - c15;
            long acc3 = c3 + (c11 << 1) + (c12 << 1) + c13 - c15 - c8 - c9;
            long acc4 = c4 + (c12 << 1) + (c13 << 1) + c14 - c9 - c10;
            long acc5 = c5 + (c13 << 1) + (c14 << 1) + c15 - c10 - c11;
            long acc6 = c6 + (c14 * 3) + (c15 << 1) + c13 - c8 - c9;
            long acc7 = c7 + (c15 * 3) + c8 - c10 - c11 - c12 - c13;

            long v = acc0;
            uint w0 = (uint)v;
            v = acc1 + (v >> 32);
            uint w1 = (uint)v;
            v = acc2 + (v >> 32);
            uint w2 = (uint)v;
            v = acc3 + (v >> 32);
            uint w3 = (uint)v;
            v = acc4 + (v >> 32);
            uint w4 = (uint)v;
            v = acc5 + (v >> 32);
            uint w5 = (uint)v;
            v = acc6 + (v >> 32);
            uint w6 = (uint)v;
            v = acc7 + (v >> 32);
            uint w7 = (uint)v;
            long k = v >> 32;

            var r = new Field256(
                w0 | ((ulong)w1 << 32),
                w2 | ((ulong)w3 << 32),
                w4 | ((ulong)w5 << 32),
                w6 | ((ulong)w7 << 32));

            while (k > 0)
            {
                (r, long borrow) = SubRaw(r, CurveP);
                k -= borrow;
            }

            while (k < 0)
            {
                (r, long carryOut) = AddRaw(r, CurveP);
                k += carryOut;
            }

            if (!r.IsLessThanP())
            {
                (r, _) = SubRaw(r, CurveP);
            }

            return r;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static (Field256 Sum, long Carry) AddRaw(Field256 a, Field256 b)
        {
            UInt128 s = (UInt128)a.L0 + b.L0;
            ulong r0 = (ulong)s;
            UInt128 c = s >> 64;

            s = (UInt128)a.L1 + b.L1 + c;
            ulong r1 = (ulong)s;
            c = s >> 64;

            s = (UInt128)a.L2 + b.L2 + c;
            ulong r2 = (ulong)s;
            c = s >> 64;

            s = (UInt128)a.L3 + b.L3 + c;
            ulong r3 = (ulong)s;
            c = s >> 64;

            return (new Field256(r0, r1, r2, r3), (long)c);
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static (Field256 Diff, long Borrow) SubRaw(Field256 a, Field256 b)
        {
            ulong r0 = a.L0 - b.L0;
            ulong borrow = a.L0 < b.L0 ? 1UL : 0UL;

            ulong t1 = a.L1 - b.L1;
            ulong b1 = a.L1 < b.L1 ? 1UL : 0UL;
            ulong r1 = t1 - borrow;
            borrow = b1 + (t1 < borrow ? 1UL : 0UL);

            ulong t2 = a.L2 - b.L2;
            ulong b2 = a.L2 < b.L2 ? 1UL : 0UL;
            ulong r2 = t2 - borrow;
            borrow = b2 + (t2 < borrow ? 1UL : 0UL);

            ulong t3 = a.L3 - b.L3;
            ulong b3 = a.L3 < b.L3 ? 1UL : 0UL;
            ulong r3 = t3 - borrow;
            borrow = b3 + (t3 < borrow ? 1UL : 0UL);

            return (new Field256(r0, r1, r2, r3), (long)borrow);
        }
    }
}
