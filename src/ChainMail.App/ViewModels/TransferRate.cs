using System.Diagnostics;

namespace ChainMail.App.ViewModels;

/// <summary>
/// Bytes per second from a growing byte counter, sampled about once a second and smoothed a little so the
/// figure doesn't jump with every game tick.
/// </summary>
internal struct TransferRate
{
    /// <summary>Samples further apart than this (window hidden, ChainMail paused) start over.</summary>
    private const double MaxGapSeconds = 5;

    private long _lastBytes;
    private long _lastAt;
    private double _perSecond;
    private bool _started;

    public readonly double BytesPerSecond => _perSecond;

    public void Add(long totalBytes)
    {
        long now = Stopwatch.GetTimestamp();
        if (!_started || totalBytes < _lastBytes)
        {
            Reset(totalBytes, now);
            return;
        }

        double seconds = Stopwatch.GetElapsedTime(_lastAt, now).TotalSeconds;
        if (seconds < 0.5)
        {
            return; // too soon for a meaningful figure; wait for the next sample
        }

        if (seconds > MaxGapSeconds)
        {
            Reset(totalBytes, now);
            return;
        }

        double sample = (totalBytes - _lastBytes) / seconds;
        _perSecond = _perSecond * 0.4 + sample * 0.6;
        if (_perSecond < 1)
        {
            _perSecond = 0;
        }

        _lastBytes = totalBytes;
        _lastAt = now;
    }

    private void Reset(long totalBytes, long now)
    {
        _started = true;
        _lastBytes = totalBytes;
        _lastAt = now;
        _perSecond = 0;
    }
}
