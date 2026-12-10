namespace ChainMail.Core.Diagnostics;

/// <summary>
/// Every member, network, device and adapter name this process has come across, so that a diagnostics
/// file can remove names from its log lines even after the member left, the network was left or a name
/// changed. Kept in memory only, and bounded.
/// </summary>
public static class SeenNames
{
    private const int Capacity = 512;
    private static readonly Lock Gate = new();
    private static readonly List<string> Names = [];
    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase);

    public static void Add(string? name)
    {
        string trimmed = name?.Trim() ?? "";
        if (trimmed.Length == 0)
        {
            return;
        }

        lock (Gate)
        {
            if (!Known.Add(trimmed))
            {
                return;
            }

            Names.Add(trimmed);
            if (Names.Count > Capacity)
            {
                Known.Remove(Names[0]);
                Names.RemoveAt(0);
            }
        }
    }

    public static string[] GetAll()
    {
        lock (Gate)
        {
            return [.. Names];
        }
    }
}
