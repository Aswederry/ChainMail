using System.Net.NetworkInformation;
using System.Net.Sockets;
using ChainMail.Core.Net;

namespace ChainMail.Core.Nat;

/// <summary>Finds this PC's LAN IPv4 addresses, so peers on the same network can connect without leaving it.</summary>
public static class LocalAddresses
{
    private static readonly string[] VirtualAdapterMarkers =
    [
        "Wintun",
        "Hyper-V",
        "vEthernet",
        "WSL",
        "Docker",
        "VMware",
        "VirtualBox",
        "TAP-Windows",
        "WireGuard",
        "Tailscale",
        "ZeroTier",
        "Loopback",
        "Host-Only",
        "Virtual Adapter",
    ];

    /// <summary>
    /// Returns usable unicast IPv4 addresses, interfaces with a default gateway first.
    /// Skips loopback, link-local, tunnels (including our own adapter), virtual/hypervisor adapters
    /// (unless <paramref name="includeVirtualAdapters"/> is true), non-preferred addresses, and anything
    /// <paramref name="exclude"/> rejects.
    /// </summary>
    public static List<uint> GetLanAddresses(Func<uint, bool> exclude, string ownAdapterName, bool includeVirtualAdapters = false)
    {
        var preferred = new List<uint>();
        var others = new List<uint>();
        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            return preferred;
        }

        foreach (NetworkInterface nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel ||
                string.Equals(nic.Name, ownAdapterName, StringComparison.OrdinalIgnoreCase) ||
                nic.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (!includeVirtualAdapters && IsVirtualAdapter(nic))
            {
                continue;
            }

            IPInterfaceProperties properties;
            try
            {
                properties = nic.GetIPProperties();
            }
            catch (NetworkInformationException)
            {
                continue;
            }
            catch (PlatformNotSupportedException)
            {
                continue;
            }

            bool hasGateway = false;
            foreach (GatewayIPAddressInformation gateway in properties.GatewayAddresses)
            {
                if (gateway.Address.AddressFamily == AddressFamily.InterNetwork &&
                    !gateway.Address.Equals(System.Net.IPAddress.Any))
                {
                    hasGateway = true;
                    break;
                }
            }

            foreach (UnicastIPAddressInformation unicast in properties.UnicastAddresses)
            {
                if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                try
                {
                    if (unicast.DuplicateAddressDetectionState != DuplicateAddressDetectionState.Preferred)
                    {
                        continue;
                    }
                }
                catch (PlatformNotSupportedException)
                {
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                uint address = IPv4.FromIPAddress(unicast.Address);
                if (address == 0 ||
                    IPv4.IsUnspecified(address) ||
                    IPv4.IsLoopback(address) ||
                    IPv4.IsLinkLocal(address) ||
                    IPv4.IsMulticast(address) ||
                    IPv4.IsReserved(address) ||
                    exclude(address))
                {
                    continue;
                }

                List<uint> target = hasGateway ? preferred : others;
                if (!target.Contains(address))
                {
                    target.Add(address);
                }
            }
        }

        for (int i = 0; i < others.Count; i++)
        {
            uint address = others[i];
            if (!preferred.Contains(address))
            {
                preferred.Add(address);
            }
        }

        return preferred;
    }

    private static bool IsVirtualAdapter(NetworkInterface nic)
    {
        foreach (string marker in VirtualAdapterMarkers)
        {
            if (nic.Name.Contains(marker, StringComparison.OrdinalIgnoreCase) ||
                nic.Description.Contains(marker, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
