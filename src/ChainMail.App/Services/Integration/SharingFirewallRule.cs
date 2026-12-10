using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Sharing;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Per-network Windows Firewall rules letting members of a network reach only that network's shared
/// ports on this computer's address in that network. Scoped per network and protocol (TCP/UDP).
/// </summary>
internal sealed class SharingFirewallRule : IDisposable
{
    private const string LegacyTcpRule = "ChainMail - Allow members to shared devices (TCP)";
    private const string LegacyUdpRule = "ChainMail - Allow members to shared devices (UDP)";
    private const string RulePrefix = "ChainMail - Allow shared devices ";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Dictionary<(NetworkId Id, string Proto), string> _applied = new();
    private bool _legacyCleaned;
    private int _syncing;
    private int _disposed;

    public SharingFirewallRule(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Sync(), null, TimeSpan.FromSeconds(3), Interval);
    }

    /// <summary>Removes all ChainMail sharing firewall rules (uninstall).</summary>
    public static void Remove()
    {
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyTcpRule}"], out _);
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyUdpRule}"], out _);
        if (Netsh.Run(["advfirewall", "firewall", "show", "rule", "name=all"], out string output) == 0)
        {
            foreach (string ruleName in PingFirewallRule.FindRulesWithPrefix(output, RulePrefix))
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
        if (Volatile.Read(ref _disposed) != 0 || !AppInstall.CanInstall || !_host.IsOn || Environment.ProcessPath is not { } program)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _syncing, 1, 0) != 0)
        {
            return;
        }

        try
        {
            Dictionary<(NetworkId Id, string Proto), Wanted> wanted;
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
                Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyTcpRule}"], out _);
                Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={LegacyUdpRule}"], out _);
                _legacyCleaned = true;
            }

            foreach ((NetworkId Id, string Proto) key in _applied.Keys.ToList())
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                if (!wanted.ContainsKey(key))
                {
                    Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={RuleNameFor(key.Id, key.Proto)}"], out _);
                    _applied.Remove(key);
                }
            }

            foreach (((NetworkId id, string proto), Wanted spec) in wanted)
            {
                if (Volatile.Read(ref _disposed) != 0)
                {
                    return;
                }

                string sig = $"{program}|{spec.Local}|{spec.Remote}|{spec.Ports}";
                if (_applied.TryGetValue((id, proto), out string? current) && current == sig)
                {
                    continue;
                }

                string ruleName = RuleNameFor(id, proto);
                if (Apply(ruleName, proto, spec, program))
                {
                    _applied[(id, proto)] = sig;
                }
                else
                {
                    _applied.Remove((id, proto));
                }
            }
        }
        finally
        {
            Volatile.Write(ref _syncing, 0);
        }
    }

    private sealed record Wanted(string Local, string Remote, string Ports);

    private static string RuleNameFor(NetworkId id, string proto) => $"{RulePrefix}({proto.ToUpperInvariant()}, {id})";

    private static Dictionary<(NetworkId, string), Wanted> Describe(NodeSnapshot snapshot)
    {
        var result = new Dictionary<(NetworkId, string), Wanted>();
        foreach (NetworkSnapshot network in snapshot.Networks)
        {
            if (network.IsJoining || !network.IsOn ||
                !Netsh.TryParseIPv4(network.MyIp, out string myIp) ||
                !Netsh.TryParseSubnet(network.Subnet, out string subnet))
            {
                continue;
            }

            var tcpPorts = new SortedSet<int>();
            var udpPorts = new SortedSet<int>();
            foreach (DeviceSnapshot device in network.Devices)
            {
                if (!device.Mine || !Netsh.IsValidPort(device.Port))
                {
                    continue;
                }

                if (device.Protocols.HasFlag(ShareProtocols.Tcp))
                {
                    tcpPorts.Add(device.Port);
                }

                if (device.Protocols.HasFlag(ShareProtocols.Udp))
                {
                    udpPorts.Add(device.Port);
                }
            }

            if (tcpPorts.Count > 0)
            {
                result[(network.Id, "tcp")] = new Wanted(myIp, subnet, string.Join(',', tcpPorts));
            }

            if (udpPorts.Count > 0)
            {
                result[(network.Id, "udp")] = new Wanted(myIp, subnet, string.Join(',', udpPorts));
            }
        }

        return result;
    }

    private static bool Apply(string name, string protocol, Wanted wanted, string program)
    {
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={name}"], out _);
        if (Netsh.Run(
                ["advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=allow", $"program={program}",
                 $"protocol={protocol}", $"localport={wanted.Ports}", $"localip={wanted.Local}", $"remoteip={wanted.Remote}",
                 "profile=any", "edge=no"],
                out string output) != 0)
        {
            Log.Warn(Loc.F(Strings.Firewall_SharingFailed, output.Trim()));
            return false;
        }

        return true;
    }
}
