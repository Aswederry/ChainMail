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
    private readonly Dictionary<string, string> _labels = new(StringComparer.OrdinalIgnoreCase);
    private readonly string? _userName;
    private readonly string? _profilePath;
    private Regex? _namePattern;

    /// <param name="windowsUserName">Removed wherever it appears.</param>
    /// <param name="userProfilePath">The profile folder (C:\Users\name); paths under it lose the folder name, which can differ from the user name.</param>
    public Redactor(string? windowsUserName = null, string? userProfilePath = null)
    {
        _userName = string.IsNullOrWhiteSpace(windowsUserName) ? null : windowsUserName.Trim();
        _profilePath = string.IsNullOrWhiteSpace(userProfilePath) ? null : userProfilePath.TrimEnd('\\', '/');
    }

    /// <summary>Replaces <paramref name="name"/> (as a whole word, any case) with <paramref name="label"/>. Returns the label it gets.</summary>
    public string AddName(string? name, string label)
    {
        string trimmed = name?.Trim() ?? "";
        if (trimmed.Length == 0)
        {
            return label;
        }

        if (_labels.TryGetValue(trimmed, out string? existing))
        {
            return existing; // the same name in two places keeps one label
        }

        _labels[trimmed] = label;
        _namePattern = null;
        return label;
    }

    public bool HasName(string? name) => name is not null && _labels.ContainsKey(name.Trim());

    public string Apply(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return "";
        }

        string result = text;
        if (_profilePath is not null)
        {
            result = result.Replace(_profilePath, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase);
        }

        // .chainmail names whole, before their parts can be taken for member names.
        result = ChainmailNamePattern().Replace(result, "[name].chainmail");

        // Then names, in one pass: a name may itself contain something the patterns below would change, and
        // a label written here is never matched again.
        if (_labels.Count > 0)
        {
            _namePattern ??= BuildNamePattern();
            result = _namePattern.Replace(result, m => _labels.TryGetValue(m.Value, out string? label) ? label : m.Value);
        }

        result = CodePattern().Replace(result, "[code]");
        result = Ipv4Pattern().Replace(result, static m =>
            IPv4.TryParse(m.Value, out uint address) && IPv4.IsPublicUnicast(address) ? "[public address]" : m.Value);
        result = HexIdPattern().Replace(result, "[id]");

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

    private Regex BuildNamePattern()
    {
        IEnumerable<string> names = _labels.Keys.OrderByDescending(static n => n.Length).Select(Regex.Escape);
        return new Regex($@"(?<!\w)(?:{string.Join('|', names)})(?!\w)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }

    /// <summary>Invite, reply and reconnect codes (CMI2-, CMR2-, CMC1- and later): they carry secrets and addresses.</summary>
    [GeneratedRegex(@"CM[A-Z][0-9]+-[A-Za-z0-9_\-]+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex CodePattern();

    [GeneratedRegex(@"[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)*\.chainmail\b", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ChainmailNamePattern();

    [GeneratedRegex(@"(?<![\d.])(\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)", RegexOptions.CultureInvariant)]
    private static partial Regex Ipv4Pattern();

    /// <summary>Node and network ids, and key tags: runs of 8 or more hex digits.</summary>
    [GeneratedRegex(@"(?<![0-9A-Za-z])[0-9A-Fa-f]{8,}(?![0-9A-Za-z])", RegexOptions.CultureInvariant)]
    private static partial Regex HexIdPattern();
}
