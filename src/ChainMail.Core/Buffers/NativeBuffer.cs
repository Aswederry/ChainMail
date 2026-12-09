using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ChainMail.Core.Buffers;

/// <summary>
/// A block of unmanaged memory. Packet buffers live here instead of on the GC heap so the
/// per-packet hot paths never allocate or get moved by the collector.
/// </summary>
public sealed unsafe class NativeBuffer : IDisposable
{
    private nint _pointer;

    public NativeBuffer(int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        void* pointer = NativeMemory.AlignedAlloc((nuint)length, 64);
        new Span<byte>(pointer, length).Clear();
        _pointer = (nint)pointer;
        Length = length;
    }

    ~NativeBuffer() => Free();

    public int Length { get; }

    public byte* Pointer
    {
        get
        {
            nint pointer = Volatile.Read(ref _pointer);
            ObjectDisposedException.ThrowIf(pointer == 0, this);
            return (byte*)pointer;
        }
    }

    public Span<byte> Span
    {
        get
        {
            nint pointer = Volatile.Read(ref _pointer);
            ObjectDisposedException.ThrowIf(pointer == 0, this);
            return new Span<byte>((void*)pointer, Length);
        }
    }

    public void Zero()
    {
        nint pointer = Volatile.Read(ref _pointer);
        if (pointer != 0)
        {
            CryptographicOperations.ZeroMemory(new Span<byte>((void*)pointer, Length));
        }
    }

    public void Dispose()
    {
        Free();
        GC.SuppressFinalize(this);
    }

    private void Free()
    {
        nint pointer = Interlocked.Exchange(ref _pointer, 0);
        if (pointer != 0)
        {
            CryptographicOperations.ZeroMemory(new Span<byte>((void*)pointer, Length));
            NativeMemory.AlignedFree((void*)pointer);
        }
    }
}
