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
    string? DnsName = null);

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
    string? MyDnsName = null)
{
    public bool IsAdmin => MyRole != MemberRole.Member;

    /// <summary>Whether this computer may create invites.</summary>
    public bool CanInvite => IsOn && !IsJoining && (!InvitesAdminsOnly || IsAdmin);
}

/// <summary>Someone joined with an invite: who, at which address, and whether the reply code was needed.</summary>
public sealed record InviteResult(NodeId Member, string Name, string Address, bool UsedReplyCode, bool HasName = false);

/// <summary>A chat message from another member, as it arrived.</summary>
public sealed record ChatMessage(NetworkId Network, NodeId From, string Name, string Text, DateTimeOffset At);

/// <summary>What happened to a chat message: how many members it went to, and who can't receive chat.</summary>
public sealed record ChatSendResult(int Sent, IReadOnlyList<(NodeId Id, string Name)> TooOld);

public sealed record NodeSnapshot(
    NodeId Id,
    string DisplayName,
    int UdpPort,
    bool TunnelAvailable,
    string? PublicEndpoint,
    bool LooksSymmetricNat,
    int OpenInvites,
    long RelayedBytes,
    IReadOnlyList<NetworkSnapshot> Networks);
