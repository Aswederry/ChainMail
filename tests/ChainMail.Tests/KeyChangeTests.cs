using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class KeyChangeTests
{
    private static ulong KeyTag(TestNode node, NetworkId net)
    {
        lock (node.Node.Context.Sync)
        {
            return node.Node.Context.Networks.TryGetValue(net, out MeshNetwork? network) ? network.PskTag : 0;
        }
    }

    [Fact]
    public async Task Removal_GivesTheOthersANewKey_AndTheyStayConnected()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => sam.Network(net).HasOwner, "Sam has the policy");
        ulong before = KeyTag(alex, net);

        alex.Node.RemoveMember(net, kim.Node.Id);
        ulong after = KeyTag(alex, net);
        Assert.NotEqual(before, after);
        await TestMesh.WaitUntil(() => KeyTag(sam, net) == after, "Sam gets the new key");

        // Sessions renew with the new key; the two stay connected.
        await Task.Delay(1000);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex), "still connected");
    }

    [Fact]
    public async Task MemberOfflineDuringTheChange_ReconnectsWithTheOldKey_AndGetsTheNewOne()
    {
        using var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => sam.Network(net).HasOwner, "Sam has the policy");

        sam.Dispose();
        alex.Node.RemoveMember(net, kim.Node.Id);
        ulong after = KeyTag(alex, net);

        using var restarted = new TestNode("Sam", sam.Store);
        Assert.NotEqual(after, KeyTag(restarted, net));
        await TestMesh.WaitUntil(() => KeyTag(restarted, net) == after, "Sam catches up on the key", 20_000);
        await TestMesh.WaitUntil(() => restarted.Member(net, kim) is null, "Sam drops Kim");
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, restarted), "reconnected");
    }

    [Fact]
    public async Task MemberOnAnOldVersion_IsCutOffAtTheKeyChange()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        sam.Node.Context.Connections.SuppressHelloForTests = true;
        sam.Node.Context.Control.IgnoreProtocol3ForTests = true;
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is { VersionMatch: VersionMatch.PeerOlder }, "Sam seen as an old version");

        alex.Node.RemoveMember(net, kim.Node.Id);
        await TestMesh.WaitUntil(() => !alex.IsConnectedTo(net, sam), "Sam cut off");
        await Task.Delay(3000);
        Assert.False(alex.IsConnectedTo(net, sam));
        Assert.NotNull(alex.Member(net, sam)); // still a member, just disconnected until it updates
    }
}
