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
        Walk(exclude, ownAdapterName, includeVirtualAdapters, (address, _, _, hasGateway, _) =>
        {
            List<uint> target = hasGateway ? preferred : others;
            if (!target.Contains(address))
            {
                target.Add(address);
            }
        });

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

    /// <summary>
    /// Every IPv4 network this PC is on, virtual adapters (Hyper-V, WSL, other VPNs) included, except
    /// ChainMail's own adapter and anything <paramref name="exclude"/> rejects. Used to keep ChainMail's
    /// address ranges clear of them.
    /// </summary>
    /// <summary>
    /// Walks the OS network interfaces once and returns both LAN candidate addresses (excluding virtual/tunnel
    /// adapters) and all active local IPv4 networks (including other VPN/tunnel/virtual adapters) for range overlap checks.
    /// </summary>
    public static (List<uint> Addresses, List<LocalNetwork> Networks) GetLanAddressesAndNetworks(Func<uint, bool> exclude, string ownAdapterName)
    {
        var preferred = new List<uint>();
        var others = new List<uint>();
        var networks = new List<LocalNetwork>();
        Walk(exclude, ownAdapterName, includeVirtualAdapters: true, (address, prefix, adapter, hasGateway, isVirtual) =>
        {
            if (prefix is >= 8 and <= 32)
            {
                var network = new LocalNetwork(address, prefix, adapter);
                if (!networks.Contains(network))
                {
                    networks.Add(network);
                }
            }

            if (!isVirtual)
            {
                List<uint> bucket = hasGateway ? preferred : others;
                if (!bucket.Contains(address))
                {
                    bucket.Add(address);
                }
            }
        });

        for (int i = 0; i < others.Count; i++)
        {
            uint address = others[i];
            if (!preferred.Contains(address))
            {
                preferred.Add(address);
            }
        }

        return (preferred, networks);
    }

    public static List<LocalNetwork> GetLanNetworks(Func<uint, bool> exclude, string ownAdapterName)
    {
        var networks = new List<LocalNetwork>();
        Walk(exclude, ownAdapterName, includeVirtualAdapters: true, (address, prefix, adapter, _, _) =>
        {
            if (prefix is >= 8 and <= 32) // shorter ones would be misconfigured
            {
                var network = new LocalNetwork(address, prefix, adapter);
                if (!networks.Contains(network))
                {
                    networks.Add(network);
                }
            }
        });
        return networks;
    }

    private static void Walk(Func<uint, bool> exclude, string ownAdapterName, bool includeVirtualAdapters, Action<uint, int, string, bool, bool> found)
    {
        NetworkInterface[] interfaces;
        try
        {
            interfaces = NetworkInterface.GetAllNetworkInterfaces();
        }
        catch (NetworkInformationException)
        {
            return;
        }

        foreach (NetworkInterface nic in interfaces)
        {
            if (nic.OperationalStatus != OperationalStatus.Up ||
                nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                string.Equals(nic.Name, ownAdapterName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            bool isVirtual = nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                             nic.Description.Contains("Wintun", StringComparison.OrdinalIgnoreCase) ||
                             IsVirtualAdapter(nic);
            if (!includeVirtualAdapters && isVirtual)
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

                int prefix;
                try
                {
                    prefix = unicast.PrefixLength;
                }
                catch (Exception ex) when (ex is PlatformNotSupportedException or NetworkInformationException)
                {
                    prefix = 0;
                }

                found(address, prefix, nic.Name, hasGateway, isVirtual);
            }
        }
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

/// <summary>An IPv4 network this PC is on: its own address there, the prefix length and the adapter.</summary>
public readonly record struct LocalNetwork(uint Address, int PrefixLength, string Adapter)
{
    public uint Base => Address & Mask(PrefixLength);

    /// <summary>Whether it shares any address with <paramref name="subnetBase"/>/<paramref name="prefixLength"/>.</summary>
    public bool Overlaps(uint subnetBase, int prefixLength)
    {
        uint mask = Mask(Math.Min(PrefixLength, prefixLength));
        return (Address & mask) == (subnetBase & mask);
    }

    /// <summary>
    /// Whether it lies within the range (or is the same). Its more specific route then takes traffic
    /// meant for that part of the range, so ChainMail members there couldn't be reached.
    /// </summary>
    public bool IsInside(uint subnetBase, int prefixLength) => PrefixLength >= prefixLength && Overlaps(subnetBase, prefixLength);

    public override string ToString() => $"{IPv4.Format(Base)}/{PrefixLength}";

    public static uint MaskFor(int prefix) => Mask(prefix);

    private static uint Mask(int prefix) => prefix <= 0 ? 0 : prefix >= 32 ? uint.MaxValue : uint.MaxValue << (32 - prefix);
}
