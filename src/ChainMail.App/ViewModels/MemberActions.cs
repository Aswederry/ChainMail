using ChainMail.App.Resources;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.ViewModels;

/// <summary>What the member right-click menu starts: Windows' own ping and file sharing views.</summary>
internal static class MemberActions
{
    /// <summary>
    /// Member addresses come from other computers, so only a plain IPv4 address is ever put on a
    /// command line.
    /// </summary>
    public static bool TryGetAddress(string? text, out string address)
    {
        address = "";
        if (IPAddress.TryParse(text, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            address = parsed.ToString();
            return true;
        }

        return false;
    }

    /// <summary>A console window running "ping -t", which keeps pinging until it's closed.</summary>
    public static void Ping(string? virtualIp)
    {
        if (!TryGetAddress(virtualIp, out string address))
        {
            return;
        }

        string ping = Path.Combine(Environment.SystemDirectory, "PING.EXE");
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = true, // its own console window
            WorkingDirectory = Environment.SystemDirectory,
            Arguments = $"/d /k \"\"{ping}\" -t {address}\"",
        };
        Run(start, Strings.Member_Ping);
    }

    /// <summary>The member's shared folders in File Explorer (\\address).</summary>
    public static void Browse(string? virtualIp)
    {
        if (!TryGetAddress(virtualIp, out string address))
        {
            return;
        }

        var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"))
        {
            UseShellExecute = false,
            Arguments = $"\\\\{address}",
        };
        Run(start, Strings.Member_Browse);
    }

    private static void Run(ProcessStartInfo start, string what)
    {
        try
        {
            using Process? process = Process.Start(start);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            Log.Warn(Loc.F(Strings.Member_OpenFailed, what, ex.Message));
        }
    }
}
