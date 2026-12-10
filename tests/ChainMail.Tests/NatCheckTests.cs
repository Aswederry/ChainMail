using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

/// <summary>Telling, and telling members, how a router behaves.</summary>
public class NatCheckTests
{
    private static IPv4Endpoint Ep(string text) => IPv4Endpoint.TryParse(text, out IPv4Endpoint ep) ? ep : throw new FormatException(text);

    [Fact]
    public void Classify_TellsNormalFromSymmetric()
    {
        var normal = new PublicAddressTracker();
        normal.Report(Ep("81.2.69.160:37373"), "stun:a", PublicAddressSource.Stun);
        Assert.Equal(NatBehavior.Unknown, normal.Classify(60_000)); // one observer can't tell
        normal.Report(Ep("81.2.69.160:37373"), "stun:b", PublicAddressSource.Stun);
        Assert.Equal(NatBehavior.Normal, normal.Classify(60_000));

        var symmetric = new PublicAddressTracker();
        symmetric.Report(Ep("81.2.69.160:40001"), "stun:a", PublicAddressSource.Stun);
        symmetric.Report(Ep("81.2.69.160:40007"), "stun:b", PublicAddressSource.Stun);
        Assert.Equal(NatBehavior.Symmetric, symmetric.Classify(60_000));
    }

    [Fact]
    public void Classify_PrefersStun_OverWhatMembersSay()
    {
        var tracker = new PublicAddressTracker();
        tracker.Report(Ep("81.2.69.160:37373"), "stun:a", PublicAddressSource.Stun);
        tracker.Report(Ep("81.2.69.160:37373"), "stun:b", PublicAddressSource.Stun);
        tracker.Report(Ep("81.2.69.160:5555"), "peer:x", PublicAddressSource.Peer); // a member can't make us look symmetric
        Assert.Equal(NatBehavior.Normal, tracker.Classify(60_000));
    }

    [Fact]
    public void WhatMembersSay_IsNotWhatWeTellOthers()
    {
        var tracker = new PublicAddressTracker();
        tracker.Report(Ep("81.2.69.160:40001"), "peer:x", PublicAddressSource.Peer);
        tracker.Report(Ep("81.2.69.160:40999"), "peer:y", PublicAddressSource.Peer); // perhaps one of them lying
        Assert.Equal(NatBehavior.Symmetric, tracker.Classify(60_000));
        Assert.Equal(NatBehavior.Unknown, tracker.Classify(60_000, stunOnly: true));
    }

    [Fact]
    public void NatInfo_ReadsUnknownValuesAsUnknown()
    {
        Span<byte> buffer = stackalloc byte[8];
        int length = ControlMessages.WriteNatInfo(buffer, NatBehavior.Symmetric);
        Assert.Equal(NatBehavior.Symmetric, ControlMessages.ReadNatInfo(buffer[1..length]));
        Assert.Equal(NatBehavior.Unknown, ControlMessages.ReadNatInfo([9]));
        Assert.Equal(NatBehavior.Unknown, ControlMessages.ReadNatInfo([]));
        Assert.Equal(NatBehavior.Normal, ControlMessages.ReadNatInfo([1, 0xAA])); // later versions may add fields
    }

    [Fact]
    public async Task Members_LearnEachOthersRouterBehavior()
    {
        using var alex = new TestNode("Alex");
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => sam.IsConnectedTo(net, alex), "connected");

        // As if two STUN servers had seen Alex on different ports.
        PublicAddressTracker tracker = alex.Node.Context.PublicAddresses;
        tracker.Report(Ep("81.2.69.160:40001"), "stun:a", PublicAddressSource.Stun);
        tracker.Report(Ep("81.2.69.160:40007"), "stun:b", PublicAddressSource.Stun);

        await TestMesh.WaitUntil(() => sam.Member(net, alex)?.Nat == NatBehavior.Symmetric, "Sam learns Alex's router behavior", 15_000);
        Assert.Equal(NatBehavior.Symmetric, alex.Node.GetSnapshot().Nat);
    }
}
