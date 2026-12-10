using System.Buffers.Binary;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Tests;

/// <summary>LAN discovery traffic (broadcast and multicast) between members.</summary>
public class DiscoveryTests
{
    [Fact]
    public void ChangingTheSource_KeepsBothChecksumsValid()
    {
        byte[] packet = WithChecksums(TestMesh.UdpPacket(0x0A640001, IPv4.LimitedBroadcast, 19132, "MCPE;Bedrock world;"u8));
        Assert.True(ChecksumsValid(packet));

        var copy = new byte[packet.Length];
        Assert.Equal(packet.Length, Discovery.CopyWithSource(packet, 20, 0x0A8C2A7C, copy));
        Assert.Equal(0x0A8C2A7Cu, BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(12)));
        Assert.True(ChecksumsValid(copy));
        Assert.Equal(packet.AsSpan(20 + 8).ToArray(), copy.AsSpan(20 + 8).ToArray());
    }

    [Fact]
    public void TheHomeNetworkCopy_GoesToThatNetworksBroadcast_FromItsAddress()
    {
        byte[] packet = WithChecksums(TestMesh.UdpPacket(0x0A640001, IPv4.LimitedBroadcast, 19132, "MCPE;Bedrock world;"u8));
        var home = new ChainMail.Core.Nat.LocalNetwork(0xC0A80105, 24, "Wi-Fi"); // 192.168.1.5/24
        uint target = home.Base | ~ChainMail.Core.Nat.LocalNetwork.MaskFor(home.PrefixLength);
        Assert.Equal(0xC0A801FFu, target);

        var copy = new byte[packet.Length];
        Discovery.CopyWithAddresses(packet, 20, home.Address, target, copy);
        Assert.Equal(home.Address, BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(12)));
        Assert.Equal(target, BinaryPrimitives.ReadUInt32BigEndian(copy.AsSpan(16)));
        Assert.Equal(19132, BinaryPrimitives.ReadUInt16BigEndian(copy.AsSpan(20))); // the game's own port, for replies
        Assert.True(ChecksumsValid(copy));
    }

    [Fact]
    public void WithoutAdministratorRights_TheHomeNetworkCopy_QuietlyDoesNothing()
    {
        if (Environment.IsPrivilegedProcess)
        {
            return; // would really send onto this computer's network
        }

        using var mirror = new LanMirror(new ChainMail.Core.Diagnostics.NodeLog("[test] "));
        byte[] packet = TestMesh.UdpPacket(0x0A640001, IPv4.LimitedBroadcast, 19132, "x"u8);
        var homes = new[] { new ChainMail.Core.Nat.LocalNetwork(0xC0A80105, 24, "Wi-Fi") };
        mirror.Send(packet, 20, IPv4.LimitedBroadcast, homes);
        mirror.Send(packet, 20, IPv4.LimitedBroadcast, homes); // tries the socket once only
    }

    [Theory]
    [InlineData(5353, true)]  // multicast DNS
    [InlineData(5355, true)]  // LLMNR
    [InlineData(1900, true)]  // SSDP
    [InlineData(137, true)]   // NetBIOS names
    [InlineData(4445, false)] // Minecraft Java LAN worlds
    [InlineData(19132, false)] // Minecraft Bedrock
    public void WindowsBackgroundDiscovery_IsToldApartFromGames(ushort port, bool chatter)
    {
        byte[] packet = TestMesh.UdpPacket(0x0A640001, 0xE00000FB, port, "x"u8);
        Assert.Equal(chatter, Discovery.IsSystemChatter(packet, 20));
    }

    [Fact]
    public async Task ABroadcastToEveryone_ReachesEveryNetwork_FromOurAddressInIt()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId friends = alex.Node.CreateNetwork("Friends");
        NetworkId family = alex.Node.CreateNetwork("Family");
        await TestMesh.InviteAsync(alex, friends, sam);
        await TestMesh.InviteAsync(alex, family, kim);
        await TestMesh.WaitUntil(
            () => alex.IsConnectedTo(friends, sam) && alex.IsConnectedTo(family, kim) &&
                  sam.Member(friends, alex) is { VirtualIp.Length: > 0 } && kim.Member(family, alex) is { VirtualIp.Length: > 0 },
            "both networks connected");

        // Windows sends a game's 255.255.255.255 broadcast once, from one of the adapter's addresses.
        uint fromFriends = alex.MyIp(friends);
        alex.Node.DataPlane.OnOutboundPacket(WithChecksums(TestMesh.UdpPacket(fromFriends, IPv4.LimitedBroadcast, 19132, "world"u8)));

        byte[] atSam = Assert.IsType<byte[]>(sam.Take());
        byte[] atKim = Assert.IsType<byte[]>(kim.Take());
        Assert.Equal(fromFriends, BinaryPrimitives.ReadUInt32BigEndian(atSam.AsSpan(12)));
        Assert.Equal(alex.MyIp(family), BinaryPrimitives.ReadUInt32BigEndian(atKim.AsSpan(12)));
        Assert.True(ChecksumsValid(atKim));
        Assert.Equal("world"u8.ToArray(), atKim[28..]);

        // A broadcast to one network's own range stays in it.
        uint friendsBroadcast = fromFriends | 0xFFFF;
        alex.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(fromFriends, friendsBroadcast, 7777, "friends only"u8));
        Assert.Equal("friends only"u8.ToArray(), sam.Take()![28..]);
        Assert.Null(kim.Take(500));

        // Windows' own name lookups go nowhere.
        alex.Node.DataPlane.OnOutboundPacket(TestMesh.UdpPacket(fromFriends, 0xE00000FB, 5353, "ALEX-PC.local"u8));
        Assert.Null(sam.Take(500));
        Assert.Null(kim.Take(100));
    }

    /// <summary>Fills in the IP header and UDP checksums of a test packet.</summary>
    private static byte[] WithChecksums(byte[] packet)
    {
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(10), Discovery.InternetChecksum(packet.AsSpan(0, 20)));
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(26), UdpChecksum(packet));
        return packet;
    }

    private static bool ChecksumsValid(byte[] packet) =>
        Discovery.InternetChecksum(packet.AsSpan(0, 20)) == 0 && UdpChecksum(packet) == 0;

    /// <summary>UDP checksum over the pseudo-header and datagram; 0 when the stored checksum is right.</summary>
    private static ushort UdpChecksum(byte[] packet)
    {
        int udpLength = packet.Length - 20;
        var pseudo = new byte[12 + udpLength + (udpLength & 1)];
        packet.AsSpan(12, 8).CopyTo(pseudo);
        pseudo[9] = 17;
        BinaryPrimitives.WriteUInt16BigEndian(pseudo.AsSpan(10), (ushort)udpLength);
        packet.AsSpan(20).CopyTo(pseudo.AsSpan(12));
        return Discovery.InternetChecksum(pseudo);
    }
}
