using System.Globalization;
using System.Text;
using ChainMail.Core.Model;

namespace ChainMail.Core.Names;

/// <summary>A member of a network as the name table sees it.</summary>
internal readonly record struct NameEntry(NetworkId Network, string NetworkName, NodeId Member, string MemberName, uint Address);

/// <summary>
/// Names under .chainmail for members' addresses. Every member gets
/// <c>member.network.chainmail</c>; a member whose name is used in only one network also gets
/// <c>member.chainmail</c>. Names are made DNS-safe: lowercase letters, digits and hyphens.
/// </summary>
internal sealed class NameTable
{
    public const string Suffix = "chainmail";

    private readonly Dictionary<string, uint> _addresses = new(StringComparer.Ordinal);
    private readonly Dictionary<(NetworkId, NodeId), string> _preferred = new();

    private NameTable()
    {
    }

    public int Count => _addresses.Count;

    public static NameTable Build(IReadOnlyList<NameEntry> entries)
    {
        var table = new NameTable();

        // Network labels; two networks with the same name are told apart by their ids.
        var networkLabels = new Dictionary<NetworkId, string>();
        foreach (IGrouping<string, NetworkId> group in entries
                     .Select(e => (e.Network, e.NetworkName)).Distinct()
                     .GroupBy(n => Label(n.NetworkName, "network"), n => n.Network))
        {
            bool clash = group.Count() > 1;
            foreach (NetworkId id in group)
            {
                networkLabels[id] = clash ? Join(group.Key, id.ToString()[..8]) : group.Key;
            }
        }

        // Member labels, unique within each network.
        var memberLabels = new Dictionary<(NetworkId, NodeId), string>();
        foreach (IGrouping<NetworkId, NameEntry> network in entries.GroupBy(e => e.Network))
        {
            foreach (IGrouping<string, NameEntry> group in network.GroupBy(e => Label(e.MemberName, e.Member.ToShortString())))
            {
                bool clash = group.Count() > 1;
                foreach (NameEntry e in group)
                {
                    memberLabels[(e.Network, e.Member)] = clash ? Join(group.Key, e.Member.ToShortString()) : group.Key;
                }
            }
        }

        var shortCounts = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (string label in memberLabels.Values)
        {
            shortCounts[label] = shortCounts.GetValueOrDefault(label) + 1;
        }

        foreach (NameEntry e in entries)
        {
            if (!memberLabels.TryGetValue((e.Network, e.Member), out string? member))
            {
                continue;
            }

            string full = $"{member}.{networkLabels[e.Network]}.{Suffix}";
            table.Add(full, e.Address);
            string preferred = full;
            if (shortCounts[member] == 1)
            {
                preferred = $"{member}.{Suffix}";
                table.Add(preferred, e.Address);
            }

            table._preferred[(e.Network, e.Member)] = preferred;
        }

        // A name two members ended up with (someone picked a name like another's with its id added)
        // answers for neither, rather than for whichever came last.
        foreach ((NetworkId network, NodeId member) key in table._preferred.Keys.ToList())
        {
            if (!table._conflicts.Contains(table._preferred[key]))
            {
                continue;
            }

            string full = $"{memberLabels[key]}.{networkLabels[key.network]}.{Suffix}";
            if (table._conflicts.Contains(full))
            {
                table._preferred.Remove(key);
            }
            else
            {
                table._preferred[key] = full;
            }
        }

        return table;
    }

    private readonly HashSet<string> _conflicts = new(StringComparer.Ordinal);

    private void Add(string name, uint address)
    {
        if (_conflicts.Contains(name))
        {
            return;
        }

        if (_addresses.TryGetValue(name, out uint existing) && existing != address)
        {
            _addresses.Remove(name);
            _conflicts.Add(name);
            return;
        }

        _addresses[name] = address;
    }

    /// <summary>The address for a name (any case, with or without the final dot).</summary>
    public bool TryResolve(string name, out uint address)
    {
        address = 0;
        name = name.TrimEnd('.');
        return name.Length <= 253 && _addresses.TryGetValue(name.ToLowerInvariant(), out address);
    }

    /// <summary>The shortest name of a member, for display.</summary>
    public string? NameOf(NetworkId network, NodeId member) => _preferred.GetValueOrDefault((network, member));

    /// <summary>Whether a name is under .chainmail (and so ours to answer).</summary>
    public static bool IsOurs(string name)
    {
        name = name.TrimEnd('.');
        return name.Equals(Suffix, StringComparison.OrdinalIgnoreCase) ||
               name.EndsWith("." + Suffix, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>A DNS label for a name: letters without accents, digits, and hyphens in place of anything else.</summary>
    internal static string Label(string name, string fallback)
    {
        string normalized;
        try
        {
            normalized = name.Normalize(NormalizationForm.FormKD);
        }
        catch (ArgumentException)
        {
            // Invalid unpaired UTF-16 surrogates: fall back to stripping them safely.
            var cleaned = new StringBuilder(name.Length);
            foreach (Rune rune in name.EnumerateRunes())
            {
                if (rune != Rune.ReplacementChar)
                {
                    cleaned.Append(rune);
                }
            }

            normalized = cleaned.ToString().Normalize(NormalizationForm.FormKD);
        }

        var sb = new StringBuilder(normalized.Length);
        foreach (char c in normalized)
        {
            if (char.IsAsciiLetterOrDigit(c))
            {
                sb.Append(char.ToLowerInvariant(c));
            }
            else if (CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark)
            {
                // the accent of an accented letter
            }
            else if (sb.Length > 0 && sb[^1] != '-')
            {
                sb.Append('-');
            }
        }

        string label = sb.ToString().Trim('-');
        if (label.Length > 50)
        {
            label = label[..50].TrimEnd('-');
        }

        return label.Length > 0 ? label : fallback.ToLowerInvariant();
    }

    private static string Join(string label, string suffix) => label + "-" + suffix.ToLowerInvariant();
}
