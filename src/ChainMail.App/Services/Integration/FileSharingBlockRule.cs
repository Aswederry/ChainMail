using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Sharing;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Blocks Windows file and printer sharing (SMB and NetBIOS) on this computer's ChainMail addresses, unless
/// the user allows it in Settings. ChainMail marks its adapter as a private network so that games can accept
/// connections, and Windows' own file sharing rule then lets every member of every network reach this
/// computer's shared folders and try passwords on its accounts. A block rule wins over Windows' allow rule.
/// Scoped to ChainMail's own addresses, so the home network is untouched.
/// </summary>
internal sealed class FileSharingBlockRule : IDisposable
{
    private const string TcpRule = "ChainMail - Block Windows file sharing from members (TCP)";
    private const string UdpRule = "ChainMail - Block Windows file sharing from members (UDP)";
    private static readonly int[] TcpPorts = [139, 445];
    private static readonly int[] UdpPorts = [137, 138];
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(5);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Dictionary<string, string> _applied = new();
    private int _syncing;
    private int _disposed;

    public FileSharingBlockRule(NodeHost host)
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
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        // Never blocks on a running netsh call. The rules stay: they only cover ChainMail's addresses.
        _timer.Dispose();
    }

    private void Sync()
    {
        if (Volatile.Read(ref _disposed) != 0 || !AppInstall.CanInstall)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _syncing, 1, 0) != 0)
        {
            return;
        }

        try
        {
            bool allowed = AppPreferences.LoadCached().AllowWindowsFileSharing;
            if (allowed)
            {
                Apply(TcpRule, "tcp", null);
                Apply(UdpRule, "udp", null);
                return;
            }

            if (!_host.IsOn)
            {
                return; // no ChainMail addresses to cover; the last rules stay until they're known again
            }

            NodeSnapshot snapshot;
            try
            {
                snapshot = _host.GetSnapshot();
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                return;
            }

            var addresses = new SortedSet<string>(StringComparer.Ordinal);
            var sharedTcp = new HashSet<int>();
            var sharedUdp = new HashSet<int>();
            foreach (NetworkSnapshot network in snapshot.Networks)
            {
                if (network.IsJoining || !Netsh.TryParseIPv4(network.MyIp, out string myIp))
                {
                    continue;
                }

                addresses.Add(myIp);
                foreach (DeviceSnapshot device in network.Devices)
                {
                    // A device shared through ChainMail on one of these ports keeps working.
                    if (device.Mine && device.Protocols.HasFlag(ShareProtocols.Tcp))
                    {
                        sharedTcp.Add(device.Port);
                    }

                    if (device.Mine && device.Protocols.HasFlag(ShareProtocols.Udp))
                    {
                        sharedUdp.Add(device.Port);
                    }
                }
            }

            if (addresses.Count == 0)
            {
                return;
            }

            string local = string.Join(',', addresses);
            Apply(TcpRule, "tcp", Describe(local, TcpPorts, sharedTcp));
            Apply(UdpRule, "udp", Describe(local, UdpPorts, sharedUdp));
        }
        finally
        {
            Volatile.Write(ref _syncing, 0);
        }
    }

    private static (string Local, string Ports)? Describe(string local, int[] ports, HashSet<int> shared)
    {
        int[] blocked = Array.FindAll(ports, p => !shared.Contains(p));
        return blocked.Length > 0 ? (local, string.Join(',', blocked)) : null;
    }

    /// <summary>Makes the rule match <paramref name="wanted"/>, or removes it when null.</summary>
    private void Apply(string name, string protocol, (string Local, string Ports)? wanted)
    {
        string spec = wanted is { } w ? $"{w.Local}|{w.Ports}" : "";
        if (_applied.TryGetValue(name, out string? current) && current == spec)
        {
            return;
        }

        Netsh.Run(["advfirewall", "firewall", "delete", "rule", $"name={name}"], out _);
        if (wanted is { } rule &&
            Netsh.Run(
                ["advfirewall", "firewall", "add", "rule", $"name={name}", "dir=in", "action=block",
                 $"protocol={protocol}", $"localport={rule.Ports}", $"localip={rule.Local}", "remoteip=any",
                 "profile=any", "edge=no"],
                out string output) != 0)
        {
            Log.Warn(Loc.F(Strings.Firewall_FileSharingFailed, output.Trim()));
            _applied.Remove(name);
            return;
        }

        _applied[name] = spec;
    }
}
