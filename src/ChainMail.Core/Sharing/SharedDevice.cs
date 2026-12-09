namespace ChainMail.Core.Sharing;

[Flags]
public enum ShareProtocols : byte
{
    None = 0,
    Tcp = 1,
    Udp = 2,
    Both = Tcp | Udp,
}

/// <summary>
/// A device on this computer's local network made reachable to a network's members: they connect to
/// this computer's ChainMail address at <see cref="Port"/>, and ChainMail forwards to the device.
/// </summary>
public sealed record SharedDevice(uint Id, string Name, ushort Port, ShareProtocols Protocols, uint DeviceAddress, ushort DevicePort)
{
    public const int MaxNameBytes = 40;

    /// <summary>Most shared devices per member and network.</summary>
    public const int MaxPerNetwork = 16;

    /// <summary>
    /// Whether a device may be at this address: not "this network" (0.x), link-local (169.254.x, where
    /// cloud metadata services live), multicast or broadcast, nor ChainMail's own name server.
    /// </summary>
    public static bool IsAllowedTarget(uint address) =>
        (address >> 24) != 0 && (address >> 16) != 0xA9FE && address < 0xE0000000 && address != 0x7F4D4D4D;
}

/// <summary>What members learn about another member's shared device (not where it really is).</summary>
public sealed record SharedDeviceInfo(string Name, ushort Port, ShareProtocols Protocols);
