using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class RoleTests
{
    private static async Task<(NetworkId Net, TestNode Alex, TestNode Sam, TestNode Kim)> ThreeMembers()
    {
        var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        var kim = new TestNode("Kim");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, kim) && kim.IsConnectedTo(net, sam), "Sam and Kim connected");
        return (net, alex, sam, kim);
    }

    [Fact]
    public async Task Creator_IsOwner_JoinersAreMembers()
    {
        (NetworkId net, TestNode alex, TestNode sam, TestNode kim) = await ThreeMembers();
        using (alex)
        using (sam)
        using (kim)
        {
            Assert.Equal(MemberRole.Owner, alex.Network(net).MyRole);
            Assert.True(alex.Network(net).HasOwner);
            await TestMesh.WaitUntil(() => sam.Network(net).HasOwner && sam.Member(net, alex)?.Role == MemberRole.Owner, "Sam knows the owner");
            Assert.Equal(MemberRole.Member, sam.Network(net).MyRole);
            Assert.Equal(MemberRole.Member, alex.Member(net, kim)!.Role);
        }
    }

    [Fact]
    public async Task RemovedMember_IsDisconnectedEverywhere_AndToldSo()
    {
        (NetworkId net, TestNode alex, TestNode sam, TestNode kim) = await ThreeMembers();
        using (alex)
        using (sam)
        using (kim)
        {
            await TestMesh.WaitUntil(() => sam.Network(net).HasOwner, "Sam has the policy");
            Assert.Throws<InvalidOperationException>(() => sam.Node.RemoveMember(net, kim.Node.Id));

            alex.Node.RemoveMember(net, kim.Node.Id);
            Assert.Null(alex.Member(net, kim));
            await TestMesh.WaitUntil(() => sam.Member(net, kim) is null, "Sam drops Kim");
            await TestMesh.WaitUntil(() => kim.Node.GetSnapshot().Networks.All(n => n.Id != net), "Kim leaves the network");

            (string network, string by) = Assert.Single(kim.Node.TakeRemovals());
            Assert.Equal("LAN party", network);
            Assert.Equal("Alex", by);

            await Task.Delay(1500); // gossip from anyone must not bring Kim back
            Assert.Null(sam.Member(net, kim));
            Assert.Null(alex.Member(net, kim));
        }
    }

    [Fact]
    public async Task Admins_RemoveMembers_ButOnlyTheOwnerAppointsAdmins()
    {
        (NetworkId net, TestNode alex, TestNode sam, TestNode kim) = await ThreeMembers();
        using (alex)
        using (sam)
        using (kim)
        {
            alex.Node.SetAdmin(net, sam.Node.Id, true);
            await TestMesh.WaitUntil(() => sam.Network(net).MyRole == MemberRole.Admin, "Sam becomes admin");
            Assert.Throws<InvalidOperationException>(() => sam.Node.SetAdmin(net, kim.Node.Id, true));
            Assert.Throws<InvalidOperationException>(() => sam.Node.RemoveMember(net, alex.Node.Id));

            sam.Node.RemoveMember(net, kim.Node.Id);
            await TestMesh.WaitUntil(() => alex.Member(net, kim) is null, "Alex drops Kim");
        }
    }

    [Fact]
    public async Task InvitesRestrictedToAdmins_AndPolicySurvivesRestart()
    {
        (NetworkId net, TestNode alex, TestNode sam, TestNode kim) = await ThreeMembers();
        using (alex)
        using (kim)
        {
            alex.Node.SetInvitesAdminsOnly(net, true);
            await TestMesh.WaitUntil(() => sam.Network(net).InvitesAdminsOnly, "Sam learns the rule");
            Assert.False(sam.Network(net).CanInvite);
            await Assert.ThrowsAsync<InvalidOperationException>(() => sam.Node.CreateInviteAsync(net));

            sam.Dispose();
            using var restarted = new TestNode("Sam", sam.Store);
            Assert.True(restarted.Network(net).InvitesAdminsOnly);
            Assert.Equal(MemberRole.Owner, restarted.Member(net, alex)!.Role);
        }
    }

    [Fact]
    public async Task NetworkFromBefore04_EveryoneIsAdmin_UntilTheFirstPolicy()
    {
        (NetworkId net, TestNode alex, TestNode sam, TestNode kim) = await ThreeMembers();
        using (alex)
        using (sam)
        using (kim)
        {
            foreach (TestNode node in new[] { alex, sam, kim })
            {
                lock (node.Node.Context.Sync)
                {
                    node.Node.Context.Networks[net].ForgetPoliciesForTests();
                }
            }

            Assert.Equal(MemberRole.Admin, kim.Network(net).MyRole);
            Assert.False(kim.Network(net).HasOwner);

            // Kim (an admin like everyone) makes the first policy: all current members become admins.
            kim.Node.SetInvitesAdminsOnly(net, true);
            await TestMesh.WaitUntil(() => alex.Network(net).InvitesAdminsOnly && sam.Network(net).InvitesAdminsOnly, "first policy spreads");
            Assert.Equal(MemberRole.Admin, alex.Network(net).MyRole);
            Assert.Equal(MemberRole.Admin, sam.Member(net, alex)!.Role);
            Assert.False(alex.Network(net).HasOwner);
        }
    }
}
