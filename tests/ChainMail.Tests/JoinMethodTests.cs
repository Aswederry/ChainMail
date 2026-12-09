using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.Tests;

public class JoinMethodTests
{
    [Fact]
    public async Task InviteCodeAlone_IsEnough_WhenTheInviterCanBeReached()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        string invite = await alex.Node.CreateInviteAsync(net);

        JoinHandle join = await sam.Node.BeginJoinAsync(invite); // the reply code is never entered
        Assert.Equal(net, await join.Completion.WaitAsync(TimeSpan.FromSeconds(10)));

        await TestMesh.WaitUntil(() => join.UsedReplyCode is not null, "Sam learns how it joined");
        Assert.False(join.UsedReplyCode);
        await TestMesh.WaitUntil(() => alex.Node.GetInviteResult(invite) is { HasName: true }, "Alex sees the join");
        InviteResult result = alex.Node.GetInviteResult(invite)!;
        Assert.False(result.UsedReplyCode);
        Assert.Equal("Sam", result.Name);
        Assert.Equal(sam.Node.Id, result.Member);
    }

    [Fact]
    public async Task WithTheReplyCode_BothSidesSaySo()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        string invite = await alex.Node.CreateInviteAsync(net);
        JoinHandle join = await sam.Node.BeginJoinAsync(invite);
        alex.Node.AcceptReplyCode(join.ReplyCode);
        await join.Completion.WaitAsync(TimeSpan.FromSeconds(10));

        await TestMesh.WaitUntil(() => join.UsedReplyCode is not null, "Sam learns how it joined");
        Assert.True(join.UsedReplyCode);
        await TestMesh.WaitUntil(() => alex.Node.GetInviteResult(invite) is { UsedReplyCode: true }, "Alex records the reply code");
    }
}
