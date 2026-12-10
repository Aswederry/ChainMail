namespace ChainMail.Core.Protocol;

/// <summary>
/// First byte of every UDP datagram ChainMail sends. The top two bits are set so the packets can
/// never be confused with STUN, whose first two bits are always zero.
/// </summary>
internal static class PacketType
{
    public const byte HandshakeInit = 0xC1;
    public const byte HandshakeResponse = 0xC2;
    public const byte Transport = 0xC3;
    public const byte Punch = 0xC4;
}

internal static class WireFormat
{
    public const int InitSize = 184;
    public const int ResponseSize = 92;

    /// <summary>Largest plaintext control message we build, so sealed packets stay under a typical path MTU.</summary>
    public const int MaxControlMessage = 1200;

    /// <summary>Maximum UDP datagram / packet buffer size (1 OS page; >2.5x headroom over 1,581 B max relayed MTU-1500 packet).</summary>
    public const int MaxDatagramSize = 4096;
}

/// <summary>
/// First byte of a decrypted transport payload. IPv4 packets start with 0x45..0x4F, so the
/// control kinds stay below 0x40 and the two never collide.
/// </summary>
internal enum MessageKind : byte
{
    Ping = 0x01,
    Pong = 0x02,
    Welcome = 0x03,
    WelcomeAck = 0x04,
    Roster = 0x05,
    Neighbors = 0x06,
    CallMeMaybe = 0x07,
    Probe = 0x08,
    ProbeAck = 0x09,
    RelayForward = 0x0A,
    RelayDeliver = 0x0B,
    Hello = 0x0C,

    // Protocol 3 (ChainMail 0.4). Older versions ignore these.
    Policy = 0x0D,
    PolicyRequest = 0x0E,
    KeyRequest = 0x0F,
    KeyUpdate = 0x10,
    JoinMethod = 0x11,

    /// <summary>A chat message to the network (protocol 4).</summary>
    Chat = 0x12,

    /// <summary>The devices a member shares with the network (protocol 4).</summary>
    Shares = 0x13,

    /// <summary>How the sender's router looks to behave (<see cref="Nat.NatBehavior"/>), for the connection check. Ignored by older versions.</summary>
    NatInfo = 0x14,

    /// <summary>
    /// The members the sender is directly connected to, with its ping to each, for choosing the fastest relay
    /// (protocol 5). Sent instead of <see cref="Neighbors"/> to members who understand it.
    /// </summary>
    NeighborLatency = 0x15,

    /// <summary>
    /// A fingerprint of the member records and network rules the sender has (protocol 5), sent instead of the
    /// whole list when nothing changed. A member whose fingerprint differs answers with its full list.
    /// </summary>
    RosterDigest = 0x16,
}
