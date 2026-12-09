using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ChainMail.App.Services.Integration;

/// <summary>Runs netsh for firewall rules, and checks values before they reach its command line.</summary>
internal static class Netsh
{
    public static bool TryParseIPv4(string? text, out string address)
    {
        address = "";
        if (IPAddress.TryParse(text, out IPAddress? parsed) && parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            address = parsed.ToString();
            return true;
        }

        return false;
    }

    public static bool TryParseSubnet(string? text, out string subnet)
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

    public static int Run(string[] arguments, out string output)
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
