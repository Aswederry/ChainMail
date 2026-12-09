using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class VersionTests
{
    [Fact]
    public async Task Hello_TellsEachSideTheOthersVersion()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);

        await TestMesh.WaitUntil(
            () => alex.Member(net, sam) is { VersionMatch: VersionMatch.Same } && sam.Member(net, alex) is { VersionMatch: VersionMatch.Same },
            "versions exchanged");
        Assert.Equal(ProtocolInfo.AppVersion, alex.Member(net, sam)!.AppVersion);
        Assert.Equal(ProtocolInfo.AppVersion, sam.Member(net, alex)!.AppVersion);
    }

    [Fact]
    public async Task PeerWithoutHello_IsTreatedAsChainMail01()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        sam.Node.Context.Connections.SuppressHelloForTests = true;
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);

        await TestMesh.WaitUntil(() => alex.Member(net, sam) is { VersionMatch: VersionMatch.PeerOlder }, "Sam seen as 0.1");
        Assert.Equal(ProtocolInfo.LegacyAppVersion, alex.Member(net, sam)!.AppVersion);
    }

    [Fact]
    public async Task LostHello_IsResent()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        alex.Node.Context.Connections.DropHellosForTests = 2;
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);

        await TestMesh.WaitUntil(() => sam.Member(net, alex) is { VersionMatch: VersionMatch.Same }, "Alex's Hello resent");
        await Task.Delay(3000); // past the 0.1 deadline
        Assert.Equal(VersionMatch.Same, sam.Member(net, alex)!.VersionMatch);
    }

    [Fact]
    public async Task PeerRestartingWithinTimeout_StillLearnsOurVersion()
    {
        using var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is { VersionMatch: VersionMatch.Same }, "versions exchanged");

        // Sam restarts (say, to install an update) before Alex notices the old session is gone.
        sam.Dispose();
        using var restarted = new TestNode("Sam", sam.Store);
        await TestMesh.WaitUntil(() => restarted.Member(net, alex) is { VersionMatch: VersionMatch.Same }, "Alex's version after restart");
        await Task.Delay(3000); // past the 0.1 deadline
        Assert.Equal(VersionMatch.Same, restarted.Member(net, alex)!.VersionMatch);
    }

    [Theory]
    [InlineData(0, 0, VersionMatch.Unknown)]
    [InlineData(ProtocolInfo.Version, ProtocolInfo.MinCompatible, VersionMatch.Same)]
    [InlineData(ProtocolInfo.Version + 1, ProtocolInfo.MinCompatible, VersionMatch.PeerNewer)]
    [InlineData(ProtocolInfo.Version + 5, ProtocolInfo.Version + 1, VersionMatch.SelfTooOld)]
    public void Compare_ClassifiesVersions(int version, int minCompatible, VersionMatch expected) =>
        Assert.Equal(expected, ProtocolInfo.Compare((ushort)version, (ushort)minCompatible));

    [Fact]
    public void AppVersion_ComesFromTheBuild() =>
        Assert.Matches(@"^\d+\.\d+\.\d+$", ProtocolInfo.AppVersion);
}
