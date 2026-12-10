using ChainMail.App.Resources;
using ChainMail.Core.Mesh;
using ChainMail.Core.Nat;

namespace ChainMail.App.ViewModels;

/// <summary>
/// Explains, in plain words, how this computer is connected to a member and why a direct connection may
/// fail. Technical terms appear only in brackets, for people who know them.
/// </summary>
internal static class ConnectionAdvice
{
    /// <summary>The state of the connection to <paramref name="member"/>, and the likely reason when it isn't direct.</summary>
    public static (string Status, string? Reason) Describe(MemberSnapshot member, NetworkSnapshot network, NatBehavior ownNat, bool chainMailOn)
    {
        string name = member.Name;
        if (!chainMailOn)
        {
            return (Strings.Check_ChainMailOff, null);
        }

        if (!network.IsOn)
        {
            return (Strings.Check_NetworkOff, null);
        }

        bool mine = ownNat == NatBehavior.Symmetric;
        bool theirs = member.Nat == NatBehavior.Symmetric;
        switch (member.Status)
        {
            case PeerStatus.Direct:
                return (Loc.F(Strings.Check_Direct, name), null);

            case PeerStatus.Relayed:
                string reason = (mine, theirs) switch
                {
                    (true, true) => Loc.F(Strings.Check_RelayedBothSymmetric, name),
                    (true, false) => Loc.F(Strings.Check_RelayedMineSymmetric, name),
                    (false, true) => Loc.F(Strings.Check_RelayedTheirsSymmetric, name),
                    _ => Strings.Check_RelayedBlocked,
                };
                return (Loc.F(Strings.Check_Relayed, name), reason);

            case PeerStatus.Connecting:
                return (Loc.F(Strings.Check_Connecting, name), null);

            default:
                bool nobodyOnline = !network.Members.Any(m => m.Status is PeerStatus.Direct or PeerStatus.Relayed);
                string why = mine || theirs
                    ? Loc.F(Strings.Check_OfflineSymmetric, name)
                    : nobodyOnline ? Strings.Check_OfflineNobody : Strings.Check_OfflineMaybeClosed;
                return (Loc.F(Strings.Check_Offline, name), why);
        }
    }

    /// <summary>One line about a router: this computer's, or the member's when <paramref name="memberName"/> is given.</summary>
    public static string Router(NatBehavior behavior, string? memberName) => (behavior, memberName) switch
    {
        (NatBehavior.Normal, null) => Strings.Check_OwnRouterNormal,
        (NatBehavior.Symmetric, null) => Strings.Check_OwnRouterSymmetric,
        (_, null) => Strings.Check_OwnRouterUnknown,
        (NatBehavior.Normal, _) => Loc.F(Strings.Check_TheirRouterNormal, memberName),
        (NatBehavior.Symmetric, _) => Loc.F(Strings.Check_TheirRouterSymmetric, memberName),
        _ => Loc.F(Strings.Check_TheirRouterUnknown, memberName),
    };
}
