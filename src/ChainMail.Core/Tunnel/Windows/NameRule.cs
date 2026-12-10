using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace ChainMail.Core.Tunnel.Windows;

/// <summary>
/// A Name Resolution Policy Table rule sending names under .chainmail to our name server, and only
/// those: other lookups are untouched. It's the same entry Add-DnsClientNrptRule makes.
/// </summary>
public static partial class NameRule
{
    private const string PolicyKey = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

    // Our own entry; a fixed id, so a rule left behind by a crash is simply overwritten next time.
    private const string RuleKey = "{C4A1A11E-7E57-4C0D-9A1D-C4A1A11D0153}";
    private const int GenericDnsServers = 0x8;

    [LibraryImport("dnsapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DnsFlushResolverCache();

    [LibraryImport("advapi32.dll", EntryPoint = "OpenSCManagerW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenSCManager(string? machine, string? database, uint access);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenServiceW", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenService(nint manager, string name, uint access);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool ControlService(nint service, uint control, void* status);

    [LibraryImport("advapi32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseServiceHandle(nint handle);

    /// <summary>Sends .chainmail lookups to <paramref name="server"/>. Needs administrator rights.</summary>
    public static void Install(string suffix, string server)
    {
        if (!IsValidSuffix(suffix))
        {
            throw new ArgumentException("Invalid DNS suffix.", nameof(suffix));
        }

        if (!IPAddress.TryParse(server, out IPAddress? ip) || ip.AddressFamily != AddressFamily.InterNetwork || !IPAddress.IsLoopback(ip))
        {
            throw new ArgumentException("DNS server must be a loopback IPv4 address.", nameof(server));
        }

        // Volatile: Windows forgets the rule at restart, so a crash can't leave it in place for long.
        using RegistryKey parent = Registry.LocalMachine.CreateSubKey(PolicyKey, writable: true);
        parent.DeleteSubKey(RuleKey, throwOnMissingSubKey: false); // one saved by an earlier version
        using (RegistryKey key = parent.CreateSubKey(RuleKey, writable: true, RegistryOptions.Volatile))
        {
            key.SetValue("Version", 2, RegistryValueKind.DWord);
            key.SetValue("Name", new[] { "." + suffix }, RegistryValueKind.MultiString);
            key.SetValue("ConfigOptions", GenericDnsServers, RegistryValueKind.DWord);
            key.SetValue("GenericDNSServers", ip.ToString(), RegistryValueKind.String);
            key.SetValue("IPSECCARestriction", "", RegistryValueKind.String);
            key.SetValue("Comment", "ChainMail", RegistryValueKind.String);
        }

        Apply();
    }

    private static bool IsValidSuffix(string? suffix)
    {
        if (string.IsNullOrEmpty(suffix) || suffix.Length > 63 || suffix[0] is '.' or '-' || suffix[^1] is '.' or '-')
        {
            return false;
        }

        foreach (char c in suffix)
        {
            if (!char.IsAsciiLetterOrDigit(c) && c is not '.' and not '-')
            {
                return false;
            }
        }

        return true;
    }

    public static void Remove()
    {
        try
        {
            Registry.LocalMachine.DeleteSubKey($@"{PolicyKey}\{RuleKey}", throwOnMissingSubKey: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return;
        }

        Apply();
    }

    /// <summary>Asks the DNS Client service to reread its rules and forget cached answers.</summary>
    private static unsafe void Apply()
    {
        const uint ScManagerConnect = 0x1;
        const uint ServicePauseContinue = 0x40;
        const uint ServiceControlParamChange = 0x6;
        nint manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager != 0)
        {
            nint service = OpenService(manager, "Dnscache", ServicePauseContinue);
            if (service != 0)
            {
                byte* status = stackalloc byte[28]; // SERVICE_STATUS
                ControlService(service, ServiceControlParamChange, status);
                CloseServiceHandle(service);
            }

            CloseServiceHandle(manager);
        }

        DnsFlushResolverCache();
    }
}
