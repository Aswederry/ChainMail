using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Sharing;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Firewall rules letting members reach this computer's shared devices: ChainMail only, the shared
/// ports only, to this computer's ChainMail addresses only, from the ChainMail network subnets only.
/// One rule for TCP and one for UDP, rebuilt whenever the shares change.
/// </summary>
internal sealed class SharingFirewallRule : IDisposable
{
    private const string TcpRule = "ChainMail - Allow members to shared devices (TCP)";
    private const string UdpRule = "ChainMail - Allow members to shared devices (UDP)";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Lock _gate = new();
    private string? _applied;
    private bool _disposed;

    public SharingFirewallRule(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Sync(), null, TimeSpan.FromSeconds(3), Interval);
    }

    /// <summary>Removes the rules (uninstall).</summary>
    public static void Remove()
    {
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={TcpRule}"], out _);
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={UdpRule}"], out _);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _timer.Dispose();
        }
    }

    private void Sync()
    {
        if (!AppInstall.CanInstall || !_host.IsOn || Environment.ProcessPath is not { } program)
        {
            return;
        }

        Wanted tcp, udp;
        try
        {
            NodeSnapshot snapshot = _host.GetSnapshot();
            tcp = Describe(snapshot, ShareProtocols.Tcp);
            udp = Describe(snapshot, ShareProtocols.Udp);
        }
        catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
        {
            return;
        }

        string wanted = $"{program}|{tcp}|{udp}";
        lock (_gate)
        {
            if (_disposed || wanted == _applied)
            {
                return;
            }

            _applied = Apply(TcpRule, "tcp", tcp, program) && Apply(UdpRule, "udp", udp, program) ? wanted : null;
        }
    }

    private sealed record Wanted(string Locals, string Remotes, string Ports)
    {
        public bool IsEmpty => Ports.Length == 0;
    }

    /// <summary>This computer's own shares of one protocol in the networks that are on.</summary>
    private static Wanted Describe(NodeSnapshot snapshot, ShareProtocols protocol)
    {
        var locals = new SortedSet<string>(StringComparer.Ordinal);
        var remotes = new SortedSet<string>(StringComparer.Ordinal);
        var ports = new SortedSet<int>();
        foreach (NetworkSnapshot network in snapshot.Networks)
        {
            if (network.IsJoining || !network.IsOn || !Netsh.TryParseIPv4(network.MyIp, out string myIp) || !Netsh.TryParseSubnet(network.Subnet, out string subnet))
            {
                continue;
            }

            bool any = false;
            foreach (DeviceSnapshot device in network.Devices)
            {
                if (device.Mine && device.Protocols.HasFlag(protocol))
                {
                    ports.Add(device.Port);
                    any = true;
                }
            }

            if (any)
            {
                locals.Add(myIp);
                remotes.Add(subnet);
            }
        }

        return new Wanted(string.Join(',', locals), string.Join(',', remotes), string.Join(',', ports));
    }

    /// <summary>Rebuilds one rule (or just deletes it when nothing is shared). Returns whether it worked.</summary>
    private static bool Apply(string name, string protocol, Wanted wanted, string program)
    {
        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={name}"], out _);
        if (wanted.IsEmpty)
        {
            return true;
        }

        if (Netsh.Run(
                ["advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=allow", $"program={program}",
                 $"protocol={protocol}", $"localport={wanted.Ports}", $"localip={wanted.Locals}", $"remoteip={wanted.Remotes}",
                 "profile=any", "edge=no"],
                out string output) != 0)
        {
            Log.Warn(Loc.F(Strings.Firewall_SharingFailed, output.Trim()));
            return false;
        }

        return true;
    }
}
