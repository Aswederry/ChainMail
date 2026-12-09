using ChainMail.Core.Config;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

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
            catch (FormatException)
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

            var members = new List<MemberSnapshot>(saved.Members.Count);
            foreach (MemberConfig member in saved.Members)
            {
                if (member.Left || !TryParseNodeId(member.Id, out NodeId memberId))
                {
                    continue;
                }

                members.Add(new MemberSnapshot(memberId, member.Name, member.Ip, PeerStatus.Offline, -1, "Offline", null, 0, 0));
            }

            members.Sort(static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name));
            string subnet = IPv4.TryParse(saved.Subnet, out uint subnetBase)
                ? $"{IPv4.Format(subnetBase)}/{MeshNetwork.PrefixLength}"
                : saved.Subnet;
            networks.Add(new NetworkSnapshot(networkId, saved.Name, saved.MyIp, subnet, false, members));
        }

        networks.Sort(static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name));
        return new NodeSnapshot(
            id,
            config.DisplayName,
            config.UdpPort,
            TunnelAvailable: false,
            PublicEndpoint: null,
            LooksSymmetricNat: false,
            OpenInvites: 0,
            RelayedBytes: 0,
            networks);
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
