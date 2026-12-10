using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

public enum PeerStatus
{
    Offline,
    Connecting,
    Relayed,
    Direct,
}

/// <summary>Read-only view of one member, for display.</summary>
/// <param name="PathDescription">How we reach them, including the address of a direct path.</param>
/// <param name="PublicEndpoint">Their public address when the direct path goes over the internet, else null.</param>
public sealed record MemberSnapshot(
    NodeId Id,
    string Name,
    string VirtualIp,
    PeerStatus Status,
    int RttMs,
    string PathDescription,
    string? PublicEndpoint,
    long BytesIn,
    long BytesOut,
    string? AppVersion = null,
    VersionMatch VersionMatch = VersionMatch.Unknown,
    MemberRole Role = MemberRole.Member,
    string? DnsName = null,
    Nat.NatBehavior Nat = Nat.NatBehavior.Unknown);

/// <param name="MyRole">This computer's role. In a network from before 0.4 without a policy, everyone is an admin.</param>
/// <param name="Overlap">A local network of this PC that shares addresses with this network's range, if any.</param>
public sealed record NetworkSnapshot(
    NetworkId Id,
    string Name,
    string MyIp,
    string Subnet,
    bool IsJoining,
    IReadOnlyList<MemberSnapshot> Members,
    bool IsOn = true,
    Nat.LocalNetwork? Overlap = null,
    MemberRole MyRole = MemberRole.Admin,
    bool InvitesAdminsOnly = false,
    bool HasOwner = false,
    string? MyDnsName = null,
    IReadOnlyList<DeviceSnapshot>? SharedDevices = null)
{
    /// <summary>Devices shared with the network, this computer's first.</summary>
    public IReadOnlyList<DeviceSnapshot> Devices => SharedDevices ?? [];

    public bool IsAdmin => MyRole != MemberRole.Member;

    /// <summary>Whether this computer may create invites.</summary>
    public bool CanInvite => IsOn && !IsJoining && (!InvitesAdminsOnly || IsAdmin);
}

/// <summary>Someone joined with an invite: who, at which address, and whether the reply code was needed.</summary>
public sealed record InviteResult(NodeId Member, string Name, string Address, bool UsedReplyCode, bool HasName = false);

/// <summary>
/// A device shared with a network. Members reach it at <see cref="OwnerAddress"/>:<see cref="Port"/>.
/// <see cref="Id"/>, <see cref="Device"/> and <see cref="Problem"/> are known only for this computer's own.
/// </summary>
public sealed record DeviceSnapshot(
    NodeId Owner,
    string OwnerName,
    string OwnerAddress,
    string Name,
    ushort Port,
    Sharing.ShareProtocols Protocols,
    bool Mine,
    bool Available,
    uint Id = 0,
    string? Device = null,
    string? Problem = null);

/// <summary>A chat message from another member, as it arrived.</summary>
public sealed record ChatMessage(NetworkId Network, NodeId From, string Name, string Text, DateTimeOffset At);

/// <summary>What happened to a chat message: how many members it went to, and who can't receive chat.</summary>
public sealed record ChatSendResult(int Sent, IReadOnlyList<(NodeId Id, string Name)> TooOld);

/// <summary>The result of a connection check the user asked for.</summary>
/// <param name="StunAnswers">How many STUN servers answered; 0 means none could be reached.</param>
/// <param name="PublicEndpoint">Where the internet sees this computer, if a server answered.</param>
/// <param name="UdpPort">The local UDP port ChainMail listens on.</param>
public sealed record ConnectionCheck(int StunAnswers, string? PublicEndpoint, Nat.NatBehavior Nat, int UdpPort);

public sealed record NodeSnapshot(
    NodeId Id,
    string DisplayName,
    int UdpPort,
    bool TunnelAvailable,
    string? PublicEndpoint,
    bool LooksSymmetricNat,
    int OpenInvites,
    long RelayedBytes,
    IReadOnlyList<NetworkSnapshot> Networks,
    Nat.NatBehavior Nat = Nat.NatBehavior.Unknown);
