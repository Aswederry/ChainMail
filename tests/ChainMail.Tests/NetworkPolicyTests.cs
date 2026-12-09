using System.Security.Cryptography;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;

namespace ChainMail.Tests;

public class NetworkPolicyTests
{
    private static readonly StaticIdentity Owner = StaticIdentity.Generate();
    private static readonly StaticIdentity Admin = StaticIdentity.Generate();
    private static readonly StaticIdentity Member = StaticIdentity.Generate();
    private static readonly StaticIdentity Other = StaticIdentity.Generate();

    private static (NetworkId Id, NetworkPolicy First) OwnedNetwork()
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NetworkPolicy.OwnerNonceSize);
        NetworkId id = NetworkPolicy.OwnedNetworkId(Owner.PublicKey, nonce);
        var first = new NetworkPolicy { Version = 1, OwnerKey = Owner.PublicKey, OwnerNonce = nonce, KeyTag = 7 }.Sign(Owner, id);
        return (id, first);
    }

    private static NetworkPolicy Next(NetworkPolicy previous, Func<NetworkPolicy, NetworkPolicy> change, StaticIdentity signer, NetworkId id) =>
        change(previous with { Version = previous.Version + 1 }).Sign(signer, id);

    private static NetworkPolicy RoundTrip(NetworkPolicy policy, NetworkId id)
    {
        Span<byte> buffer = stackalloc byte[NetworkPolicy.MaxEncodedSize];
        var w = new SpanWriter(buffer);
        policy.Write(ref w);
        var r = new SpanReader(buffer[..w.Position]);
        Assert.True(NetworkPolicy.TryRead(ref r, id, out NetworkPolicy? read));
        return read;
    }

    [Fact]
    public void OwnedNetwork_ProvesItsOwner_AndSurvivesEncoding()
    {
        (NetworkId id, NetworkPolicy first) = OwnedNetwork();
        Assert.True(first.OwnsNetwork(id));
        Assert.False(first.OwnsNetwork(NetworkId.NewRandom()));
        Assert.Equal(MemberRole.Owner, first.RoleOf(Owner.NodeId));

        NetworkPolicy read = RoundTrip(first, id);
        Assert.True(read.SameAs(first, id));
        Assert.Equal(Owner.NodeId, read.Owner);
    }

    [Fact]
    public void ClaimingSomeoneElsesNetwork_IsRejected()
    {
        (NetworkId id, NetworkPolicy first) = OwnedNetwork();
        NetworkPolicy forged = (first with { OwnerKey = Other.PublicKey }).Sign(Other, id);
        Span<byte> buffer = stackalloc byte[NetworkPolicy.MaxEncodedSize];
        var w = new SpanWriter(buffer);
        forged.Write(ref w);
        var r = new SpanReader(buffer[..w.Position]);
        Assert.False(NetworkPolicy.TryRead(ref r, id, out _));
    }

    [Fact]
    public void TamperedPolicy_FailsItsSignature()
    {
        (NetworkId id, NetworkPolicy first) = OwnedNetwork();
        Assert.False((first with { InvitesAdminsOnly = true }).VerifySignature(id));
    }

    [Fact]
    public void Owner_AppointsAdmins_WhoRemoveMembersButNotAdmins()
    {
        (NetworkId id, NetworkPolicy v1) = OwnedNetwork();
        NetworkPolicy v2 = Next(v1, p => p with { Admins = [Admin.NodeId] }, Owner, id);
        Assert.True(NetworkPolicy.MayFollow(v1, v2));

        NetworkPolicy removeMember = Next(v2, p => p with { Removed = [Member.NodeId], KeyEpoch = 1, KeyTag = 8 }, Admin, id);
        Assert.True(NetworkPolicy.MayFollow(v2, removeMember));

        NetworkPolicy selfPromotion = Next(v2, p => p with { Admins = [Admin.NodeId, Member.NodeId] }, Admin, id);
        Assert.False(NetworkPolicy.MayFollow(v2, selfPromotion));

        NetworkPolicy byMember = Next(v2, p => p with { InvitesAdminsOnly = true }, Member, id);
        Assert.False(NetworkPolicy.MayFollow(v2, byMember));

        NetworkPolicy v3 = Next(v2, p => p with { Admins = [Admin.NodeId, Other.NodeId] }, Owner, id);
        NetworkPolicy removeAdmin = Next(v3, p => p with { Admins = [Admin.NodeId], Removed = [Other.NodeId] }, Admin, id);
        Assert.False(NetworkPolicy.MayFollow(v3, removeAdmin));
        NetworkPolicy ownerRemovesAdmin = Next(v3, p => p with { Admins = [Admin.NodeId], Removed = [Other.NodeId] }, Owner, id);
        Assert.True(NetworkPolicy.MayFollow(v3, ownerRemovesAdmin));
    }

    [Fact]
    public void VersionsMustFollowOneByOne_AndTheOwnerCannotChange()
    {
        (NetworkId id, NetworkPolicy v1) = OwnedNetwork();
        NetworkPolicy skip = (v1 with { Version = 3 }).Sign(Owner, id);
        Assert.False(NetworkPolicy.MayFollow(v1, skip));

        NetworkPolicy newOwner = Next(v1, p => p with { OwnerKey = Other.PublicKey }, Owner, id);
        Assert.False(NetworkPolicy.MayFollow(v1, newOwner));
    }

    [Fact]
    public void NetworkWithoutOwner_AdminsAreEqual()
    {
        NetworkId id = NetworkId.NewRandom();
        var v1 = new NetworkPolicy { Version = 1, Admins = [Admin.NodeId, Member.NodeId] }.Sign(Admin, id);
        Assert.Equal(MemberRole.Admin, RoundTrip(v1, id).RoleOf(Member.NodeId));

        NetworkPolicy removeOtherAdmin = Next(v1, p => p with { Admins = [Admin.NodeId], Removed = [Member.NodeId] }, Admin, id);
        Assert.True(NetworkPolicy.MayFollow(v1, removeOtherAdmin));

        NetworkPolicy removeSelf = Next(v1, p => p with { Admins = [Member.NodeId], Removed = [Admin.NodeId] }, Admin, id);
        Assert.False(NetworkPolicy.MayFollow(v1, removeSelf));
    }

    [Fact]
    public void FullPolicy_FitsInOneControlMessage()
    {
        (NetworkId id, NetworkPolicy v1) = OwnedNetwork();
        NetworkPolicy full = (v1 with
        {
            Admins = Enumerable.Range(0, NetworkPolicy.MaxAdmins).Select(_ => NodeId.FromPublicKey(StaticIdentity.Generate().PublicKey)).ToArray(),
            Removed = Enumerable.Range(0, NetworkPolicy.MaxRemoved).Select(_ => NodeId.FromPublicKey(StaticIdentity.Generate().PublicKey)).ToArray(),
        }).Sign(Owner, id);
        RoundTrip(full, id);
        Assert.True(1 + NetworkPolicy.MaxEncodedSize <= WireFormat.MaxControlMessage);
    }

    [Fact]
    public void KeyEpoch_MovesOneStep_WithANewKey()
    {
        (NetworkId id, NetworkPolicy first) = OwnedNetwork();
        Assert.False(NetworkPolicy.MayFollow(first, Next(first, p => p with { KeyEpoch = uint.MaxValue, KeyTag = 9 }, Owner, id)));
        Assert.False(NetworkPolicy.MayFollow(first, Next(first, p => p with { KeyEpoch = 1 }, Owner, id))); // same key
        Assert.False(NetworkPolicy.MayFollow(first, Next(first, p => p with { KeyTag = 9 }, Owner, id))); // key without a step
        Assert.False(NetworkPolicy.MayFollow(first, Next(first, p => p with { KeyEpoch = 1, KeyTag = 0 }, Owner, id)));
        Assert.True(NetworkPolicy.MayFollow(first, Next(first, p => p with { KeyEpoch = 1, KeyTag = 9 }, Owner, id)));
    }
}
