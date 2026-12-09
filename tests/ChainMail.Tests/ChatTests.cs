using System.Collections.Concurrent;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.Tests;

public class ChatTests
{
    [Fact]
    public async Task Message_ReachesEveryConnectedMember()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        using var kim = new TestNode("Kim");
        var samGot = new ConcurrentQueue<ChatMessage>();
        var kimGot = new ConcurrentQueue<ChatMessage>();
        sam.Node.ChatReceived += samGot.Enqueue;
        kim.Node.ChatReceived += kimGot.Enqueue;
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.InviteAsync(alex, net, kim);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam) && alex.IsConnectedTo(net, kim), "connected");

        string text = "Server is up: " + new string('x', 600) + " ✓";
        ChatSendResult result = alex.Node.SendChat(net, "  " + text + "  ");
        Assert.Equal(2, result.Sent);
        Assert.Empty(result.TooOld);

        await TestMesh.WaitUntil(() => !samGot.IsEmpty && !kimGot.IsEmpty, "both receive it");
        Assert.True(samGot.TryPeek(out ChatMessage? message));
        Assert.Equal(text, message.Text);
        Assert.Equal("Alex", message.Name);
        Assert.Equal(alex.Node.Id, message.From);
        Assert.Equal(net, message.Network);
    }

    [Fact]
    public async Task OlderMember_IsReported_NotSentTo()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        sam.Node.Context.Connections.SuppressHelloForTests = true; // behaves like 0.1
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is { VersionMatch: ChainMail.Core.Protocol.VersionMatch.PeerOlder }, "Sam seen as old");

        ChatSendResult result = alex.Node.SendChat(net, "hello");
        Assert.Equal(0, result.Sent);
        Assert.Equal(sam.Node.Id, Assert.Single(result.TooOld).Id);
    }

    [Fact]
    public async Task Flood_IsCut_AfterABurst()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        var samGot = new ConcurrentQueue<ChatMessage>();
        sam.Node.ChatReceived += samGot.Enqueue;
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam), "connected");

        for (int i = 0; i < 50; i++)
        {
            alex.Node.SendChat(net, "spam " + i);
        }

        await TestMesh.WaitUntil(() => samGot.Count >= 10, "a burst gets through");
        await Task.Delay(500);
        Assert.InRange(samGot.Count, 10, 12);
    }
}
