namespace ChainMail.Core.Tunnel;

public interface ITunnelPacketHandler
{
    /// <summary>
    /// Called on the tunnel's read thread for each IP packet the OS sends into the virtual adapter.
    /// <paramref name="packet"/> points into the driver's ring and is only valid during the call.
    /// </summary>
    void OnOutboundPacket(ReadOnlySpan<byte> packet);
}

/// <summary>The virtual network adapter: packets the OS sends into it go to peers, packets from peers come out of it.</summary>
public interface ITunnelDevice : IDisposable
{
    void Start(ITunnelPacketHandler handler);

    /// <summary>Hands a packet from a peer to the OS. Returns false if the adapter's ring is full.</summary>
    bool TryInject(ReadOnlySpan<byte> packet);

    void AddAddress(uint address, byte prefixLength);

    void RemoveAddress(uint address, byte prefixLength);
}

/// <summary>A tunnel operation failed; the message is meant for the user.</summary>
public sealed class TunnelException(string message) : Exception(message);

public static class WintunNames
{
    /// <summary>Name of the virtual adapter as it appears in Windows' network connections.</summary>
    public const string AdapterName = "ChainMail";
}
