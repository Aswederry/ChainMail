using System.Text;
using System.Threading.Channels;
using ChainMail.Core.Config;

namespace ChainMail.Core.Diagnostics;

public enum LogLevel
{
    Debug,
    Info,
    Warn,
    Error,
}

public readonly record struct LogEntry(DateTime Time, LogLevel Level, string Message)
{
    public override string ToString()
    {
        string msg = Message ?? "";
        return string.Create(13 + msg.Length, this, static (dst, entry) =>
        {
            WritePrefix(entry.Time, entry.Level, dst);
            (entry.Message ?? "").AsSpan().CopyTo(dst[13..]);
        });
    }

    internal void WriteTo(TextWriter writer)
    {
        Span<char> prefix = stackalloc char[13];
        WritePrefix(Time, Level, prefix);
        writer.Write(prefix);
        writer.WriteLine(Message);
    }

    private static void WritePrefix(DateTime time, LogLevel level, Span<char> dst)
    {
        int h = time.Hour;
        int m = time.Minute;
        int s = time.Second;
        dst[0] = (char)('0' + (h / 10));
        dst[1] = (char)('0' + (h % 10));
        dst[2] = ':';
        dst[3] = (char)('0' + (m / 10));
        dst[4] = (char)('0' + (m % 10));
        dst[5] = ':';
        dst[6] = (char)('0' + (s / 10));
        dst[7] = (char)('0' + (s % 10));
        dst[8] = ' ';
        ReadOnlySpan<char> tag = level switch
        {
            LogLevel.Debug => "DBG",
            LogLevel.Info => "INF",
            LogLevel.Warn => "WRN",
            _ => "ERR",
        };
        tag.CopyTo(dst[9..12]);
        dst[12] = ' ';
    }
}

/// <summary>
/// Process-wide log: keeps the most recent entries in memory for the UI and optionally appends to a file
/// via a bounded lazy background writer so disk I/O never stalls network or UI threads.
/// </summary>
public static class Log
{
    private const int Capacity = 256;
    private const int FileQueueCapacity = 256;
    private const long MaxFileBytes = 2 * 1024 * 1024;

    private static readonly Lock Gate = new();
    private static readonly Lock WriterInitGate = new();
    private static readonly LogEntry[] Ring = new LogEntry[Capacity];
    private static Channel<(string Path, LogEntry Entry)>? _fileQueue;

    private static int _next;
    private static int _count;
    private static volatile int _minimumLevel = (int)LogLevel.Info;
    private static volatile string? _filePath;

    public static LogLevel MinimumLevel
    {
        get => (LogLevel)_minimumLevel;
        set => _minimumLevel = (int)value;
    }

    /// <summary>When set, entries are also appended to this file (rotated at 2 MB).</summary>
    public static string? FilePath
    {
        get => _filePath;
        set => _filePath = value;
    }

    /// <summary>Raised on the thread that logged the entry.</summary>
    public static event Action<LogEntry>? EntryAdded;

    public static void Debug(string message) => Write(LogLevel.Debug, message);
    public static void Info(string message) => Write(LogLevel.Info, message);
    public static void Warn(string message) => Write(LogLevel.Warn, message);
    public static void Error(string message) => Write(LogLevel.Error, message);

    /// <summary>
    /// Strips ANSI/VT escape sequences, control characters, and Unicode BiDi override characters
    /// so untrusted peer/network text cannot forge log lines or manipulate terminals.
    /// Zero-allocation fast path when the input contains no forbidden characters.
    /// </summary>
    public static string SanitizeText(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return "";
        }

        ReadOnlySpan<char> span = text.AsSpan();
        int firstDirty = -1;
        for (int i = 0; i < span.Length; i++)
        {
            char c = span[i];
            if (c >= ' ' && c < '\u007F')
            {
                continue;
            }

            if (char.IsControl(c) || IsBidiControl(c))
            {
                firstDirty = i;
                break;
            }
        }

        if (firstDirty < 0)
        {
            return text;
        }

        if (span.Length <= 256)
        {
            Span<char> dst = stackalloc char[256];
            span[..firstDirty].CopyTo(dst);
            int written = firstDirty;
            for (int i = firstDirty; i < span.Length; i++)
            {
                char c = span[i];
                if (c == '\x1b')
                {
                    i = SkipAnsiEscape(span, i);
                    continue;
                }

                if (c is '\r' or '\n' or '\t')
                {
                    dst[written++] = ' ';
                    continue;
                }

                if (char.IsControl(c) || IsBidiControl(c))
                {
                    continue;
                }

                dst[written++] = c;
            }

            return new string(dst[..written]);
        }

        var sb = new StringBuilder(span.Length);
        sb.Append(span[..firstDirty]);
        for (int i = firstDirty; i < span.Length; i++)
        {
            char c = span[i];
            if (c == '\x1b')
            {
                i = SkipAnsiEscape(span, i);
                continue;
            }

            if (c is '\r' or '\n' or '\t')
            {
                sb.Append(' ');
                continue;
            }

            if (char.IsControl(c) || IsBidiControl(c))
            {
                continue;
            }

            sb.Append(c);
        }

        return sb.ToString();
    }

    public static void Write(LogLevel level, string message)
    {
        if (level < MinimumLevel)
        {
            return;
        }

        var entry = new LogEntry(DateTime.Now, level, SanitizeText(message));
        lock (Gate)
        {
            Ring[_next] = entry;
            _next = (_next + 1) % Capacity;
            _count = Math.Min(_count + 1, Capacity);
        }

        string? path = _filePath;
        if (!string.IsNullOrEmpty(path))
        {
            GetOrStartFileQueue().Writer.TryWrite((path, entry));
        }

        Action<LogEntry>? handlers = EntryAdded;
        if (handlers is not null)
        {
            foreach (Action<LogEntry> handler in Delegate.EnumerateInvocationList(handlers))
            {
                try
                {
                    handler(entry);
                }
                catch
                {
                    // Logging subscribers must never crash callers (including unmanaged callbacks).
                }
            }
        }
    }

    public static LogEntry[] GetRecent()
    {
        lock (Gate)
        {
            var result = new LogEntry[_count];
            int start = (_next - _count + Capacity) % Capacity;
            for (int i = 0; i < _count; i++)
            {
                result[i] = Ring[(start + i) % Capacity];
            }

            return result;
        }
    }

    private static int SkipAnsiEscape(ReadOnlySpan<char> span, int index)
    {
        // Skip ANSI CSI (\x1b[...final) and OSC (\x1b]...BEL/ST) escape sequences.
        if (index + 1 < span.Length && span[index + 1] == '[')
        {
            index += 2;
            while (index < span.Length && span[index] is < '@' or > '~')
            {
                index++;
            }
        }
        else if (index + 1 < span.Length && span[index + 1] == ']')
        {
            index += 2;
            while (index < span.Length && span[index] != '\x07')
            {
                if (span[index] == '\x1b' && index + 1 < span.Length && span[index + 1] == '\\')
                {
                    index++;
                    break;
                }

                index++;
            }
        }

        return index;
    }

    private static Channel<(string Path, LogEntry Entry)> GetOrStartFileQueue()
    {
        Channel<(string Path, LogEntry Entry)>? queue = Volatile.Read(ref _fileQueue);
        if (queue is not null)
        {
            return queue;
        }

        lock (WriterInitGate)
        {
            queue = _fileQueue;
            if (queue is not null)
            {
                return queue;
            }

            queue = Channel.CreateBounded<(string, LogEntry)>(
                new BoundedChannelOptions(FileQueueCapacity)
                {
                    FullMode = BoundedChannelFullMode.DropOldest,
                    SingleReader = true,
                    SingleWriter = false,
                });
            Volatile.Write(ref _fileQueue, queue);

            var thread = new Thread(() => FileWriterLoop(queue.Reader), maxStackSize: 256 * 1024)
            {
                IsBackground = true,
                Name = "ChainMail log writer",
            };
            thread.Start();
            return queue;
        }
    }

    private static void FileWriterLoop(ChannelReader<(string Path, LogEntry Entry)> reader)
    {
        while (reader.WaitToReadAsync().AsTask().GetAwaiter().GetResult())
        {
            if (!reader.TryRead(out (string Path, LogEntry Entry) first))
            {
                continue;
            }

            WriteBatch(reader, first);
        }
    }

    private static void WriteBatch(ChannelReader<(string Path, LogEntry Entry)> reader, (string Path, LogEntry Entry) first)
    {
        (string Path, LogEntry Entry)? pending = first;
        while (pending is { } start)
        {
            pending = null;
            string path = start.Path;
            try
            {
                PathSafety.EnsureNoReparsePoints(path);
                if (!PrepareRotation(path))
                {
                    continue;
                }

                using var writer = new StreamWriter(path, append: true, Encoding.UTF8, bufferSize: 4096);
                start.Entry.WriteTo(writer);

                int written = 1;
                while (written < 64 && reader.TryRead(out (string Path, LogEntry Entry) next))
                {
                    if (!string.Equals(next.Path, path, StringComparison.Ordinal))
                    {
                        pending = next;
                        break;
                    }

                    next.Entry.WriteTo(writer);
                    written++;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                // Logging must never take the node down.
            }
        }
    }

    private static bool PrepareRotation(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists || info.Length <= MaxFileBytes)
        {
            return true;
        }

        string rotated = path + ".old";
        PathSafety.EnsureNoReparsePoints(rotated);
        try
        {
            File.Move(path, rotated, overwrite: true);
            return true;
        }
        catch (IOException) when (info.Length <= MaxFileBytes * 2)
        {
            // Temporarily locked; keep appending up to 2x limit rather than dropping silently.
            return true;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool IsBidiControl(char c) =>
        c is >= '\u202A' and <= '\u202E'
        or >= '\u2066' and <= '\u2069'
        or '\u200E' or '\u200F' or '\u061C';
}

/// <summary>A log writer that tags every line with a prefix (used to tell nodes apart in tests).</summary>
public sealed class NodeLog(string prefix)
{
    public static readonly NodeLog Default = new("");

    public void Debug(string message) => Write(LogLevel.Debug, message);
    public void Info(string message) => Write(LogLevel.Info, message);
    public void Warn(string message) => Write(LogLevel.Warn, message);
    public void Error(string message) => Write(LogLevel.Error, message);

    private void Write(LogLevel level, string message)
    {
        if (level < Log.MinimumLevel)
        {
            return;
        }

        Log.Write(level, prefix.Length == 0 ? message : prefix + message);
    }
}
