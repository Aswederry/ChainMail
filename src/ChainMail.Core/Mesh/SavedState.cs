using ChainMail.Core.Config;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Core.Mesh;

/// <summary>Describes saved networks while no node is running (ChainMail switched off).</summary>
public static class SavedState
{
    /// <summary>The saved networks and members as a snapshot, with every member offline.</summary>
    public static NodeSnapshot Describe(AppConfig config)
    {
        NodeId id = default;
        if (config.IdentityPublicKey is { } publicKey)
        {
            try
            {
                id = NodeId.FromPublicKey(Convert.FromBase64String(publicKey));
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
            }
        }

        var networks = new List<NetworkSnapshot>(config.Networks.Count);
        foreach (NetworkConfig saved in config.Networks)
        {
            if (!TryParseNetworkId(saved.Id, out NetworkId networkId))
            {
                continue;
            }

            NetworkPolicy? policy = TryReadLatestPolicy(saved.Policies, networkId);
            MemberRole myRole = policy is not null ? policy.RoleOf(id) : MemberRole.Admin;
            bool invitesAdminsOnly = policy?.InvitesAdminsOnly == true;
            bool hasOwner = policy?.HasOwner == true;

            var members = new List<MemberSnapshot>(saved.Members.Count);
            foreach (MemberConfig member in saved.Members)
            {
                if (member.Left || !TryParseNodeId(member.Id, out NodeId memberId))
                {
                    continue;
                }

                if (policy is not null && policy.IsRemoved(memberId))
                {
                    continue;
                }

                string cleanMemberName = Log.SanitizeText(member.Name);
                MemberRole role = policy is not null ? policy.RoleOf(memberId) : MemberRole.Admin;
                members.Add(new MemberSnapshot(memberId, cleanMemberName, member.Ip, PeerStatus.Offline, -1, "Offline", null, 0, 0, Role: role));
            }

            members.Sort(static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name));
            string subnet = IPv4.TryParse(saved.Subnet, out uint subnetBase)
                ? $"{IPv4.Format(subnetBase)}/{MeshNetwork.PrefixLength}"
                : Log.SanitizeText(saved.Subnet);
            networks.Add(new NetworkSnapshot(
                networkId,
                Log.SanitizeText(saved.Name),
                saved.MyIp,
                subnet,
                false,
                members,
                IsOn: !saved.Off,
                MyRole: myRole,
                InvitesAdminsOnly: invitesAdminsOnly,
                HasOwner: hasOwner));
        }

        networks.Sort(static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name));
        return new NodeSnapshot(
            id,
            Log.SanitizeText(config.DisplayName),
            config.UdpPort,
            TunnelAvailable: false,
            PublicEndpoint: null,
            LooksSymmetricNat: false,
            OpenInvites: 0,
            RelayedBytes: 0,
            networks);
    }

    private static NetworkPolicy? TryReadLatestPolicy(List<string> encodedPolicies, NetworkId networkId)
    {
        NetworkPolicy? latest = null;
        foreach (string encoded in encodedPolicies)
        {
            if (string.IsNullOrWhiteSpace(encoded))
            {
                continue;
            }

            try
            {
                byte[] bytes = Convert.FromBase64String(encoded);
                var reader = new SpanReader(bytes);
                if (!NetworkPolicy.TryRead(ref reader, networkId, out NetworkPolicy? parsed) || reader.Remaining != 0)
                {
                    continue;
                }

                if (latest is null || NetworkPolicy.MayReplace(latest, parsed))
                {
                    latest = parsed;
                }
            }
            catch (FormatException)
            {
            }
        }

        return latest;
    }

    /// <summary>A live snapshot as it looks once the node stops: joins dropped, every member offline.</summary>
    public static NodeSnapshot AsOffline(NodeSnapshot live)
    {
        var networks = new List<NetworkSnapshot>(live.Networks.Count);
        foreach (NetworkSnapshot network in live.Networks)
        {
            if (network.IsJoining)
            {
                continue;
            }

            var members = new MemberSnapshot[network.Members.Count];
            for (int i = 0; i < members.Length; i++)
            {
                members[i] = network.Members[i] with { Status = PeerStatus.Offline, RttMs = -1, PathDescription = "Offline", PublicEndpoint = null };
            }

            Array.Sort(members, static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name));
            networks.Add(network with { Members = members });
        }

        return live with
        {
            TunnelAvailable = false,
            PublicEndpoint = null,
            LooksSymmetricNat = false,
            OpenInvites = 0,
            RelayedBytes = 0,
            Networks = networks,
        };
    }

    private static bool TryParseNetworkId(string text, out NetworkId id)
    {
        try
        {
            id = NetworkId.Parse(text);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            id = default;
            return false;
        }
    }

    private static bool TryParseNodeId(string text, out NodeId id)
    {
        try
        {
            id = NodeId.Parse(text);
            return true;
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            id = default;
            return false;
        }
    }
}
