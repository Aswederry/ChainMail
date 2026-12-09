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
