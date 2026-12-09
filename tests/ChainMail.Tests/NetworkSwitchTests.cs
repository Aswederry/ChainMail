using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.Tests;

public class NetworkSwitchTests
{
    [Fact]
    public async Task SwitchingOff_DisconnectsAndStaysOffAfterRestart_ThenReconnects()
    {
        using var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, alex) && alex.IsConnectedTo(net, sam), "connected");

        sam.Node.SetNetworkOn(net, false);
        Assert.False(sam.Network(net).IsOn);
        Assert.Equal(PeerStatus.Offline, sam.Member(net, alex)!.Status);
        await TestMesh.WaitUntil(() => !alex.IsConnectedTo(net, sam), "Alex loses Sam");
        await Assert.ThrowsAsync<InvalidOperationException>(() => sam.Node.CreateInviteAsync(net));

        // Still off after a restart, and still not answering.
        sam.Dispose();
        var restarted = new TestNode("Sam", sam.Store);
        Assert.False(restarted.Network(net).IsOn);
        await Task.Delay(1500);
        Assert.False(alex.IsConnectedTo(net, restarted));

        restarted.Node.SetNetworkOn(net, true);
        Assert.True(restarted.Network(net).IsOn);
        await TestMesh.WaitUntil(() => restarted.IsConnectedTo(net, alex) && alex.IsConnectedTo(net, restarted), "reconnected");
        restarted.Dispose();
    }

    [Fact]
    public async Task NewNetwork_AvoidsTheRangeOfASwitchedOffOne()
    {
        using var alex = new TestNode("Alex");
        NetworkId first = alex.Node.CreateNetwork("First");
        alex.Node.SetNetworkOn(first, false);
        NetworkId second = alex.Node.CreateNetwork("Second");
        Assert.NotEqual(alex.Network(first).Subnet, alex.Network(second).Subnet);

        alex.Node.LeaveNetwork(first);
        Assert.DoesNotContain(alex.Node.GetSnapshot().Networks, n => n.Id == first);
        await Task.CompletedTask;
    }
}
