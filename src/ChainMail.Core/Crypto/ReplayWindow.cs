using System.Runtime.CompilerServices;

namespace ChainMail.Core.Crypto;

/// <summary>
/// Sliding-window replay protection for transport counters (RFC 6479 style, ~2000 packets of
/// reordering tolerance). Value type with an inline 256-byte bitmap so it embeds directly inside
/// <see cref="TransportCipher"/> with zero extra heap objects. Not thread-safe: only the receive thread touches it.
/// </summary>
internal struct ReplayWindow
{
    private const int Words = 32;
    private const ulong WindowBits = (Words - 1) * 64;

    private Bitmap _bitmap;
    private ulong _greatest;
    private bool _seenAny;

    [InlineArray(Words)]
    private struct Bitmap
    {
        private ulong _element0;
    }

    /// <summary>True if the counter is new and inside the window. Doesn't record it.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly bool IsAcceptable(ulong counter)
    {
        if (!_seenAny || counter > _greatest)
        {
            return true;
        }

        if (_greatest - counter >= WindowBits)
        {
            return false;
        }

        return (_bitmap[(int)((counter >> 6) & (Words - 1))] & (1UL << (int)(counter & 63))) == 0;
    }

    /// <summary>Records the counter. Call only after the packet authenticated.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public bool TryMark(ulong counter)
    {
        if (!IsAcceptable(counter))
        {
            return false;
        }

        MarkChecked(counter);
        return true;
    }

    /// <summary>Records a counter already verified via <see cref="IsAcceptable"/> on the same thread.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public void MarkChecked(ulong counter)
    {
        if (!_seenAny)
        {
            ((Span<ulong>)_bitmap).Clear();
            _greatest = counter;
            _seenAny = true;
        }
        else if (counter > _greatest)
        {
            ulong current = _greatest >> 6;
            ulong next = counter >> 6;
            ulong toClear = Math.Min(next - current, Words);
            for (ulong i = 1; i <= toClear; i++)
            {
                _bitmap[(int)((current + i) & (Words - 1))] = 0;
            }

            _greatest = counter;
        }

        _bitmap[(int)((counter >> 6) & (Words - 1))] |= 1UL << (int)(counter & 63);
    }
}
