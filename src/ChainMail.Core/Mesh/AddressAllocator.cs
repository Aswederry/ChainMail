using ChainMail.Core.Resources;
using System.Buffers.Binary;
using System.Security.Cryptography;
using ChainMail.Core.Model;

namespace ChainMail.Core.Mesh;

/// <summary>Picks virtual subnets and member addresses.</summary>
internal static class AddressAllocator
{
    /// <summary>
    /// A random 10.x.0.0/16 that isn't used by our other networks and doesn't overlap a local network.
    /// When a wide local network (a company's 10.0.0.0/8, say) covers every choice, one that overlaps
    /// only such a network is accepted: its own /16 route still takes precedence.
    /// </summary>
    public static uint PickSubnet(IReadOnlyCollection<uint> usedSubnets, IReadOnlyList<Nat.LocalNetwork> localNetworks)
    {
        for (int attempt = 0; attempt < 1000; attempt++)
        {
            uint subnet = (10u << 24) | ((uint)RandomNumberGenerator.GetInt32(64, 255) << 16);
            bool strict = attempt < 500;
            if (!usedSubnets.Contains(subnet) &&
                !localNetworks.Any(l => strict ? l.Overlaps(subnet, 16) : l.IsInside(subnet, 16)))
            {
                return subnet;
            }
        }

        throw new InvalidOperationException(CoreStrings.Address_NoRange);
    }

    /// <summary>
    /// A deterministic address for <paramref name="node"/> in the network, skipping ones already in use
    /// and the network/broadcast-looking ones.
    /// </summary>
    public static uint AllocateHost(MeshNetwork network, NodeId node)
    {
        var used = new HashSet<uint> { network.MyIp };
        foreach (Peer peer in network.Peers.Values)
        {
            if (peer.Id != node && !peer.Record.HasLeft)
            {
                used.Add(peer.Record.VirtualIp);
            }
        }

        Span<byte> input = stackalloc byte[NodeId.Size + NetworkId.Size + 4];
        Span<byte> hash = stackalloc byte[32];
        node.Write(input);
        network.Id.Write(input[NodeId.Size..]);
        for (uint counter = 0; counter < 100_000; counter++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(input[(NodeId.Size + NetworkId.Size)..], counter);
            SHA256.HashData(input, hash);
            uint host = BinaryPrimitives.ReadUInt16BigEndian(hash);
            if ((host & 0xFF) is 0 or 0xFF || (host >> 8) == 0xFF)
            {
                continue;
            }

            uint address = network.SubnetBase | host;
            if (!used.Contains(address))
            {
                return address;
            }
        }

        throw new InvalidOperationException(CoreStrings.Address_Full);
    }
}
