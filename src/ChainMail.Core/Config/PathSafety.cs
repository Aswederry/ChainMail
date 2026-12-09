namespace ChainMail.Core.Config;

/// <summary>Guards file operations against NTFS junctions and symbolic links.</summary>
internal static class PathSafety
{
    private static readonly char[] Separators = [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar];
    /// <summary>
    /// Walks every existing path component from the volume root down to <paramref name="path"/>
    /// and throws <see cref="UnauthorizedAccessException"/> if any segment is a reparse point.
    /// </summary>
    public static void EnsureNoReparsePoints(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new ArgumentException("Path cannot be empty.", nameof(path));
        }

        string full = Path.GetFullPath(path);
        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return;
        }

        int pos = root.Length;
        while (pos < full.Length)
        {
            int next = full.IndexOfAny(Separators, pos);
            int end = next < 0 ? full.Length : next;
            if (end > pos)
            {
                string current = end == full.Length ? full : full[..end];
                if (!Path.Exists(current))
                {
                    break;
                }

                FileAttributes attrs = File.GetAttributes(current);
                if ((attrs & FileAttributes.ReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException($"Refusing to follow reparse point at '{current}'.");
                }
            }

            if (next < 0)
            {
                break;
            }

            pos = next + 1;
        }
    }
}
