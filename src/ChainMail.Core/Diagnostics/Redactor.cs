using System.Text;
using System.Text.RegularExpressions;
using ChainMail.Core.Net;

namespace ChainMail.Core.Diagnostics;

/// <summary>
/// Removes what could identify people from text meant to be shared, such as a diagnostics file: known
/// names become stable labels ("Member 2"), and public internet addresses, ids, .chainmail names, invite
/// and reconnect codes, and the Windows user name are replaced. Private and virtual addresses (10.x,
/// 192.168.x) are kept, since they say nothing about who someone is and help with troubleshooting.
/// </summary>
public sealed partial class Redactor
{
    private readonly List<(string Name, string Label)> _names = [];
    private readonly string? _userName;

    public Redactor(string? windowsUserName = null)
    {
        _userName = string.IsNullOrWhiteSpace(windowsUserName) ? null : windowsUserName.Trim();
    }

    /// <summary>Replaces <paramref name="name"/> (as a whole word, any case) with <paramref name="label"/>. Returns the label.</summary>
    public string AddName(string? name, string label)
    {
        string trimmed = name?.Trim() ?? "";
        if (trimmed.Length > 0 && !_names.Any(n => string.Equals(n.Name, trimmed, StringComparison.OrdinalIgnoreCase)))
        {
            _names.Add((trimmed, label));
            _names.Sort(static (a, b) => b.Name.Length.CompareTo(a.Name.Length)); // longer names first
        }

        return label;
    }

    public string Apply(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return "";
        }

        string result = CodePattern().Replace(text, "[code]");
        result = ChainmailNamePattern().Replace(result, "[name].chainmail");
        result = Ipv4Pattern().Replace(result, static m =>
            IPv4.TryParse(m.Value, out uint address) && IPv4.IsPublicUnicast(address) ? "[public address]" : m.Value);
        result = HexIdPattern().Replace(result, "[id]");

        foreach ((string name, string label) in _names)
        {
            result = Regex.Replace(result, $@"(?<!\w){Regex.Escape(name)}(?!\w)", label.Replace("$", "$$"), RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        if (_userName is not null)
        {
            result = Regex.Replace(result, $@"(?<!\w){Regex.Escape(_userName)}(?!\w)", "[user]", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        }

        return result;
    }

    public string ApplyLines(IEnumerable<string> lines)
    {
        var builder = new StringBuilder();
        foreach (string line in lines)
        {
            builder.AppendLine(Apply(line));
        }

        return builder.ToString();
    }

    /// <summary>Invite, reply and reconnect codes (CMI2-, CMR2-, CMC1- and later): they carry secrets and addresses.</summary>
    [GeneratedRegex(@"CM[A-Z][0-9]+-[A-Za-z0-9_\-]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CodePattern();

    [GeneratedRegex(@"[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.chainmail\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ChainmailNamePattern();

    [GeneratedRegex(@"(?<![\d.])(\d{1,3}\.){3}\d{1,3}(?![\d.])", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Pattern();

    /// <summary>Node and network ids, and key tags: runs of 8 or more hex digits.</summary>
    [GeneratedRegex(@"(?<![0-9A-Za-z])[0-9A-Fa-f]{8,}(?![0-9A-Za-z])", RegexOptions.CultureInvariant)]
    private static partial Regex HexIdPattern();
}
