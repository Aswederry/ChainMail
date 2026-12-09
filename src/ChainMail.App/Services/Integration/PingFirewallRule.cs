using ChainMail.App.Resources;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Keeps one Windows Firewall rule that lets members ping this PC: ICMPv4 echo requests only, only
/// from the ChainMail network subnets and only to this PC's own ChainMail addresses (which exist
/// only on the virtual adapter). Windows blocks incoming ping by default, so without it the
/// member menu's Ping never gets a reply.
/// </summary>
internal sealed class PingFirewallRule : IDisposable
{
    private const string RuleName = "ChainMail - Allow ping from network members";
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(10);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Lock _gate = new();
    private string? _applied;
    private bool _disposed;

    public PingFirewallRule(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Sync(), null, TimeSpan.FromSeconds(3), Interval);
    }

    /// <summary>Removes the rule (uninstall).</summary>
    public static void Remove() => RunNetsh(["advfirewall", "firewall", "delete", "rule", $"name={RuleName}"], out _);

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
        if (!AppInstall.CanInstall || !_host.IsOn)
        {
            return; // changing the firewall needs administrator rights; while off, the last rule is harmless
        }

        string? local;
        string? remote;
        try
        {
            (local, remote) = Describe(_host.GetSnapshot());
        }
        catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
        {
            return;
        }

        string wanted = $"{local}|{remote}";
        lock (_gate)
        {
            if (_disposed || wanted == _applied)
            {
                return;
            }

            // Rebuilt rather than edited, so a rule changed by hand is put back as it should be.
            RunNetsh(["advfirewall", "firewall", "delete", "rule", $"name={RuleName}"], out _);
            if (local is not null && remote is not null &&
                RunNetsh(
                    ["advfirewall", "firewall", "add", "rule", $"name={RuleName}", "dir=in", "action=allow",
                     "protocol=icmpv4:8,any", $"localip={local}", $"remoteip={remote}", "profile=any", "edge=no"],
                    out string output) != 0)
            {
                Log.Warn(Loc.F(Strings.Firewall_PingFailed, output.Trim()));
                _applied = null; // try again next time
                return;
            }

            _applied = wanted;
        }
    }

    /// <summary>Comma-separated local addresses and remote subnets, or nulls when there are no networks.</summary>
    private static (string? Local, string? Remote) Describe(NodeSnapshot snapshot)
    {
        var locals = new SortedSet<string>(StringComparer.Ordinal);
        var remotes = new SortedSet<string>(StringComparer.Ordinal);
        foreach (NetworkSnapshot network in snapshot.Networks)
        {
            // Both come from the mesh; only strictly valid values reach the command line.
            if (network.IsJoining || !network.IsOn || !TryParseIPv4(network.MyIp, out string myIp) || !TryParseSubnet(network.Subnet, out string subnet))
            {
                continue;
            }

            locals.Add(myIp);
            remotes.Add(subnet);
        }

        return locals.Count == 0 ? (null, null) : (string.Join(',', locals), string.Join(',', remotes));
    }

    private static bool TryParseIPv4(string? text, out string address)
    {
        address = "";
        if (IPAddress.TryParse(text, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            address = parsed.ToString();
            return true;
        }

        return false;
    }

    private static bool TryParseSubnet(string? text, out string subnet)
    {
        subnet = "";
        int slash = text?.IndexOf('/') ?? -1;
        if (slash <= 0 || !TryParseIPv4(text![..slash], out string address) ||
            !int.TryParse(text.AsSpan(slash + 1), out int prefix) || prefix is < 8 or > 30)
        {
            return false;
        }

        subnet = $"{address}/{prefix}";
        return true;
    }

    private static int RunNetsh(string[] arguments, out string output)
    {
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        foreach (string argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        try
        {
            using Process process = Process.Start(start) ?? throw new InvalidOperationException("netsh didn't start.");
            Task<string> error = process.StandardError.ReadToEndAsync();
            output = process.StandardOutput.ReadToEnd() + error.GetAwaiter().GetResult();
            if (!process.WaitForExit(TimeSpan.FromSeconds(15)))
            {
                process.Kill();
                return -1;
            }

            return process.ExitCode;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            output = ex.Message;
            return -1;
        }
    }
}
