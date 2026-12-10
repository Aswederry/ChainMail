using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Keeps one Windows Firewall rule per active network letting that network's subnet ping only this PC's
/// address in that same network (ICMPv4 echo requests only). Scoped per network so subnets of one
/// network are never allowed to reach addresses of another.
/// </summary>
internal sealed class PingFirewallRule : IDisposable
{
    private const string LegacyRuleName = "ChainMail - Allow ping from network members";
    private const string RulePrefix = "ChainMail - Allow ping ";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Dictionary<NetworkId, string> _applied = new();
    private bool _legacyCleaned;
    private int _syncing;
    private int _disposed;

    public PingFirewallRule(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Sync(), null, TimeSpan.FromSeconds(3), Interval);
    }

    /// <summary>Removes all ChainMail ping rules (uninstall).</summary>
    public static void Remove()
    {
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyRuleName}"], out _);
        if (Netsh.Run(["advfirewall", "firewall", "show", "rule", "name=all"], out string output) == 0)
        {
            foreach (string ruleName in FindRulesWithPrefix(output, RulePrefix))
            {
                Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={ruleName}"], out _);
            }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Never blocks on a running netsh call.
        _timer.Dispose();
    }

    private void Sync()
    {
        if (Volatile.Read(ref _disposed) != 0 || !AppInstall.CanInstall || !_host.IsOn)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _syncing, 1, 0) != 0)
        {
            return;
        }

        try
        {
            Dictionary<NetworkId, (string Local, string Remote)> wanted;
            try
            {
                wanted = Describe(_host.GetSnapshot());
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                return;
            }

            if (!_legacyCleaned)
            {
                Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyRuleName}"], out _);
                _legacyCleaned = true;
            }

            // Remove rules for networks that are gone or switched off.
            foreach (NetworkId existing in _applied.Keys.ToList())
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                if (!wanted.ContainsKey(existing))
                {
                    Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={RuleNameFor(existing)}"], out _);
                    _applied.Remove(existing);
                }
            }

            // Add/update rules per active network.
            foreach ((NetworkId id, (string local, string remote)) in wanted)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                string spec = $"{local}|{remote}";
                if (_applied.TryGetValue(id, out string? current) && current == spec)
                {
                    continue;
                }

                string ruleName = RuleNameFor(id);
                Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={ruleName}"], out _);
                if (Netsh.Run(
                        ["advfirewall", "firewall", "add", "rule", $"name={ruleName}", "dir=in", "action=allow",
                         "protocol=icmpv4:8,any", $"localip={local}", $"remoteip={remote}", "profile=any", "edge=no"],
                        out string output) != 0)
                {
                    Log.Warn(Loc.F(Strings.Firewall_PingFailed, output.Trim()));
                    _applied.Remove(id);
                    continue;
                }

                _applied[id] = spec;
            }
        }
        finally
        {
            Volatile.Write(ref _syncing, 0);
        }
    }

    private static string RuleNameFor(NetworkId id) => $"{RulePrefix}({id})";

    private static Dictionary<NetworkId, (string Local, string Remote)> Describe(NodeSnapshot snapshot)
    {
        var result = new Dictionary<NetworkId, (string, string)>();
        foreach (NetworkSnapshot network in snapshot.Networks)
        {
            if (network.IsJoining || !network.IsOn ||
                !Netsh.TryParseIPv4(network.MyIp, out string myIp) ||
                !Netsh.TryParseSubnet(network.Subnet, out string subnet))
            {
                continue;
            }

            result[network.Id] = (myIp, subnet);
        }

        return result;
    }

    internal static List<string> FindRulesWithPrefix(string netshOutput, string prefix)
    {
        var names = new List<string>();
        using var reader = new StringReader(netshOutput);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            int idx = line.IndexOf(prefix, StringComparison.Ordinal);
            if (idx >= 0)
            {
                string candidate = line[idx..].Trim();
                if (!names.Contains(candidate))
                {
                    names.Add(candidate);
                }
            }
        }

        return names;
    }
}
