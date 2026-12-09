using System.Security.Cryptography;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Buffers;

/// <summary>
/// Per-thread native scratch buffers used to build and seal outgoing packets without allocating.
/// Each thread gets a single contiguous native slab split into three 4 KB slots:
/// <list type="bullet">
/// <item><see cref="Build"/>: where callers compose plaintext messages and handshake packets.</item>
/// <item><see cref="Seal"/>: where the packet sender writes the sealed packet (or the relay envelope).</item>
/// <item><see cref="Wrap"/>: where the packet sender seals a relay envelope.</item>
/// </list>
/// A buffer is only valid until the next call that uses the same buffer on the same thread.
/// </summary>
internal static class Scratch
{
    public const int Size = WireFormat.MaxDatagramSize;
    private const int SlotCount = 3;

    [ThreadStatic] private static NativeBuffer? t_slab;

    private static Span<byte> Slab => (t_slab ??= new NativeBuffer(Size * SlotCount)).Span;

    public static Span<byte> Build => Slab.Slice(0, Size);
    public static Span<byte> Seal => Slab.Slice(Size, Size);
    public static Span<byte> Wrap => Slab.Slice(Size * 2, Size);

    /// <summary>Wipes a slice of a scratch buffer that held secret key material (e.g. a Welcome message).</summary>
    public static void Zero(Span<byte> slice) => CryptographicOperations.ZeroMemory(slice);

    /// <summary>Zeroes and frees the calling thread's scratch slab.</summary>
    public static void ReleaseThreadBuffers()
    {
        t_slab?.Dispose();
        t_slab = null;
    }
}
