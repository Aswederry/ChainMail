using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.Tests;

/// <summary>What the app shows while ChainMail is switched off.</summary>
public class SavedStateTests
{
    [Fact]
    public async Task SavedConfig_DescribesNetworksWithEveryoneOffline()
    {
        NetworkId net;
        NodeSnapshot live;
        using var sam = new TestNode("Sam");
        using (var alex = new TestNode("Alex"))
        {
            net = alex.Node.CreateNetwork("LAN party");
            await TestMesh.InviteAsync(alex, net, sam);
            await TestMesh.WaitUntil(() => alex.Member(net, sam) is { Name: "Sam", Status: PeerStatus.Direct }, "Sam connected");
            live = alex.Node.GetSnapshot();

            // Loopback is not a public address, so nothing to hide here.
            Assert.Null(alex.Member(net, sam)!.PublicEndpoint);
            alex.Node.Dispose();

            NodeSnapshot saved = SavedState.Describe(alex.Store.Load());
            Assert.Equal(alex.Node.Id, saved.Id);
            Assert.Equal("Alex", saved.DisplayName);
            AssertOffline(saved, live, net);
        }

        AssertOffline(SavedState.AsOffline(live), live, net);
    }

    private static void AssertOffline(NodeSnapshot offline, NodeSnapshot live, NetworkId net)
    {
        Assert.False(offline.TunnelAvailable);
        Assert.Null(offline.PublicEndpoint);
        NetworkSnapshot network = Assert.Single(offline.Networks);
        NetworkSnapshot liveNetwork = live.Networks.Single(n => n.Id == net);
        Assert.Equal(net, network.Id);
        Assert.Equal("LAN party", network.Name);
        Assert.Equal(liveNetwork.MyIp, network.MyIp);
        Assert.Equal(liveNetwork.Subnet, network.Subnet);
        MemberSnapshot member = Assert.Single(network.Members);
        Assert.Equal("Sam", member.Name);
        Assert.Equal(liveNetwork.Members[0].VirtualIp, member.VirtualIp);
        Assert.Equal(PeerStatus.Offline, member.Status);
        Assert.Equal(-1, member.RttMs);
        Assert.Null(member.PublicEndpoint);
    }
}
