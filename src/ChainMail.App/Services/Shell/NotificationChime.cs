using System.Runtime.InteropServices;

namespace ChainMail.App.Services.Shell;

/// <summary>
/// ChainMail's notification chime. It's made in memory rather than taken from Windows, because the
/// Windows notification sound has no volume of its own: two soft notes, rising when someone arrives
/// and falling when someone leaves. Silent while a full-screen game or a presentation is running,
/// the same as Windows' own notifications.
/// </summary>
internal static unsafe partial class NotificationChime
{
    private const int SampleRate = 22050;
    private const int HeaderSize = 44;
    private const double NoteSeconds = 0.32, NoteSpacing = 0.13;
    private const double LowNote = 659.25, HighNote = 987.77; // E5 and B5

    private const uint SndAsync = 0x0001, SndNoDefault = 0x0002, SndMemory = 0x0004;
    private const int QunsAcceptsNotifications = 5;

    private static readonly Lock Gate = new();
    private static byte* s_playing;

    /// <summary>Plays the chime at <paramref name="volume"/> (0-100), unless something full-screen is running.</summary>
    public static void Play(bool arrived, int volume, bool evenIfBusy = false)
    {
        volume = Math.Clamp(volume, 0, 100);
        if (volume == 0 || (!evenIfBusy && !UserAcceptsNotifications()))
        {
            return;
        }

        int samples = (int)(SampleRate * (NoteSpacing + NoteSeconds));
        int dataBytes = samples * sizeof(short);
        byte* wave = (byte*)NativeMemory.AllocZeroed((nuint)(HeaderSize + dataBytes));
        WriteHeader(wave, dataBytes);
        double first = arrived ? LowNote : HighNote, second = arrived ? HighNote : LowNote;
        Synthesize(new Span<short>(wave + HeaderSize, samples), first, second, volume / 100.0);

        lock (Gate)
        {
            // Stops the previous chime, so its memory can go; Windows reads from it while playing.
            PlaySoundW(null, 0, 0);
            NativeMemory.Free(s_playing);
            s_playing = PlaySoundW(wave, 0, SndMemory | SndAsync | SndNoDefault) ? wave : null;
            if (s_playing is null)
            {
                NativeMemory.Free(wave);
            }
        }
    }

    /// <summary>Stops any playing chime and frees its native WAV buffer on app exit.</summary>
    public static void Stop()
    {
        lock (Gate)
        {
            if (s_playing is not null)
            {
                PlaySoundW(null, 0, 0);
                NativeMemory.Free(s_playing);
                s_playing = null;
            }
        }
    }

    private static void Synthesize(Span<short> output, double first, double second, double volume)
    {
        // Loudness follows the square of the slider, which sounds even across its range.
        double peak = 0.45 * short.MaxValue * volume * volume;
        int spacing = (int)(SampleRate * NoteSpacing);
        AddNote(output, 0, first, peak);
        AddNote(output[spacing..], 0, second, peak);
    }

    private static void AddNote(Span<short> output, int start, double frequency, double peak)
    {
        int length = Math.Min(output.Length - start, (int)(SampleRate * NoteSeconds));
        int attack = SampleRate / 200; // 5 ms, so it doesn't click
        for (int i = 0; i < length; i++)
        {
            double t = (double)i / SampleRate;
            double envelope = Math.Min(1.0, (double)i / attack) * Math.Exp(-t * 11);
            double tone = Math.Sin(2 * Math.PI * frequency * t) + 0.18 * Math.Sin(4 * Math.PI * frequency * t);
            int mixed = output[start + i] + (int)(peak * envelope * tone / 1.18);
            output[start + i] = (short)Math.Clamp(mixed, short.MinValue, short.MaxValue);
        }
    }

    private static void WriteHeader(byte* wave, int dataBytes)
    {
        var header = new Span<byte>(wave, HeaderSize);
        "RIFF"u8.CopyTo(header);
        BitConverter.TryWriteBytes(header[4..], 36 + dataBytes);
        "WAVEfmt "u8.CopyTo(header[8..]);
        BitConverter.TryWriteBytes(header[16..], 16);              // format chunk size
        BitConverter.TryWriteBytes(header[20..], (short)1);        // PCM
        BitConverter.TryWriteBytes(header[22..], (short)1);        // mono
        BitConverter.TryWriteBytes(header[24..], SampleRate);
        BitConverter.TryWriteBytes(header[28..], SampleRate * sizeof(short));
        BitConverter.TryWriteBytes(header[32..], (short)sizeof(short));
        BitConverter.TryWriteBytes(header[34..], (short)16);       // bits per sample
        "data"u8.CopyTo(header[36..]);
        BitConverter.TryWriteBytes(header[40..], dataBytes);
    }

    private static bool UserAcceptsNotifications() =>
        SHQueryUserNotificationState(out int state) != 0 || state == QunsAcceptsNotifications;

    [LibraryImport("winmm.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PlaySoundW(void* sound, nint module, uint flags);

    [LibraryImport("shell32.dll")]
    private static partial int SHQueryUserNotificationState(out int state);
}
