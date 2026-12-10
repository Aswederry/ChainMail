using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;

namespace ChainMail.Core.Protocol;

public enum MemberRole : byte
{
    Member,
    Admin,
    Owner,
}

/// <summary>
/// Who runs a network: its owner (if it has one), its admins, who has been removed, whether only
/// admins may invite, and which network key is current. Each version is signed by the owner or an
/// admin of the version before it, so members can check every change in order.
/// </summary>
/// <remarks>
/// A network created by ChainMail 0.4 or later has an owner, proven by its id: a hash of the owner's
/// key and a random nonce, so nobody else can claim it. Older networks have no owner; until their
/// first policy every member counts as an admin, and that first policy makes them all admins.
/// </remarks>
public sealed record NetworkPolicy
{
    public const int MaxAdmins = 16;
    public const int MaxRemoved = 40;
    public const int OwnerNonceSize = 16;

    private const byte FlagInvitesAdminsOnly = 0x01;

    private static ReadOnlySpan<byte> SignatureDomain => "ChainMail-NetworkPolicy-v1"u8;
    private static ReadOnlySpan<byte> OwnerDomain => "ChainMail-NetworkOwner-v1"u8;

    /// <summary>1 for the first policy, then exactly one more for each change.</summary>
    public required ulong Version { get; init; }

    /// <summary>The owner's public key, or empty for a network without an owner.</summary>
    public byte[] OwnerKey { get; init; } = [];

    public byte[] OwnerNonce { get; init; } = [];

    /// <summary>Admins other than the owner.</summary>
    public NodeId[] Admins { get; init; } = [];

    /// <summary>Removed members, oldest first. The oldest is dropped when the list is full.</summary>
    public NodeId[] Removed { get; init; } = [];

    public bool InvitesAdminsOnly { get; init; }

    /// <summary>Counts network key changes.</summary>
    public uint KeyEpoch { get; init; }

    /// <summary>Tag of the current network key (see MeshNetwork.PskTag); says which key goes with this policy.</summary>
    public ulong KeyTag { get; init; }

    public byte[] SignerKey { get; init; } = [];

    public byte[] Signature { get; init; } = [];

    public bool HasOwner => OwnerKey.Length == P256.PublicKeySize;

    public NodeId Owner => HasOwner ? NodeId.FromPublicKey(OwnerKey) : default;

    public NodeId Signer => SignerKey.Length == P256.PublicKeySize ? NodeId.FromPublicKey(SignerKey) : default;

    public const int MaxEncodedSize =
        8 + 1 + P256.PublicKeySize + 1 + OwnerNonceSize + 1 + (MaxAdmins * NodeId.Size) + 1 + (MaxRemoved * NodeId.Size) + 1 +
        4 + 8 + P256.PublicKeySize + P256.SignatureSize;

    public MemberRole RoleOf(NodeId id) =>
        HasOwner && id == Owner ? MemberRole.Owner : Array.IndexOf(Admins, id) >= 0 ? MemberRole.Admin : MemberRole.Member;

    public bool IsAdmin(NodeId id) => RoleOf(id) != MemberRole.Member;

    public bool IsRemoved(NodeId id) => Array.IndexOf(Removed, id) >= 0;

    /// <summary>The id of a new network owned by <paramref name="ownerKey"/>.</summary>
    public static NetworkId OwnedNetworkId(ReadOnlySpan<byte> ownerKey, ReadOnlySpan<byte> nonce)
    {
        Span<byte> input = stackalloc byte[OwnerDomain.Length + P256.PublicKeySize + OwnerNonceSize];
        OwnerDomain.CopyTo(input);
        ownerKey.CopyTo(input[OwnerDomain.Length..]);
        nonce.CopyTo(input[(OwnerDomain.Length + P256.PublicKeySize)..]);
        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);
        return NetworkId.Read(digest);
    }

    /// <summary>Whether the owner named here really created <paramref name="networkId"/>.</summary>
    public bool OwnsNetwork(NetworkId networkId) =>
        !networkId.IsEmpty && HasOwner && OwnerNonce.Length == OwnerNonceSize && OwnedNetworkId(OwnerKey, OwnerNonce) == networkId;

    public NetworkPolicy Sign(StaticIdentity signer, NetworkId networkId)
    {
        NetworkPolicy unsigned = this with { SignerKey = signer.PublicKey.ToArray(), Signature = [] };
        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int length = unsigned.WriteSignedPayload(payload, networkId);
        return unsigned with { Signature = signer.Sign(payload[..length]) };
    }

    public bool VerifySignature(NetworkId networkId)
    {
        if (SignerKey.Length != P256.PublicKeySize || Signature.Length != P256.SignatureSize || !P256.IsValidPublicKey(SignerKey))
        {
            return false;
        }

        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int length = WriteSignedPayload(payload, networkId);
        return P256.VerifyValidated(SignerKey, payload[..length], Signature);
    }

    /// <summary>SHA-256 of the signed encoding; settles which of two versions with the same number wins.</summary>
    public byte[] Hash(NetworkId networkId)
    {
        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int length = WriteSignedPayload(payload, networkId);
        return SHA256.HashData(payload[..length]);
    }

    /// <summary>
    /// The same change, compared by content: ECDSA signatures aren't unique, so two encodings of one
    /// change can carry different signatures.
    /// </summary>
    public bool SameAs(NetworkPolicy other, NetworkId networkId) =>
        Version == other.Version && Hash(networkId).AsSpan().SequenceEqual(other.Hash(networkId));

    /// <summary>
    /// Whether <paramref name="next"/> may replace <paramref name="current"/>: it follows it, or it's a later
    /// version from the owner, who is believed without the versions in between.
    /// </summary>
    public static bool MayReplace(NetworkPolicy current, NetworkPolicy next) =>
        MayFollow(current, next) ||
        (next.Version > current.Version && next.HasOwner && current.HasOwner && next.Signer == next.Owner &&
         next.OwnerKey.AsSpan().SequenceEqual(current.OwnerKey) && next.OwnerNonce.AsSpan().SequenceEqual(current.OwnerNonce) &&
         next.KeyEpoch >= current.KeyEpoch && IsWellFormed(next));

    /// <summary>
    /// Whether <paramref name="next"/> may follow <paramref name="previous"/> (its version must be exactly one
    /// more). The signer must be the owner or an admin of <paramref name="previous"/>. Admins of an owned
    /// network may remove ordinary members and change the invite rule and key; only the owner changes
    /// admins or removes them. In a network without an owner, admins are all equal.
    /// </summary>
    public static bool MayFollow(NetworkPolicy previous, NetworkPolicy next)
    {
        if (next.Version != previous.Version + 1 || !IsWellFormed(next) ||
            next.HasOwner != previous.HasOwner || !next.OwnerKey.AsSpan().SequenceEqual(previous.OwnerKey) ||
            !next.OwnerNonce.AsSpan().SequenceEqual(previous.OwnerNonce))
        {
            return false;
        }

        // The key changes one step at a time, always to a new key; otherwise it stays as it was.
        bool sameKey = next.KeyEpoch == previous.KeyEpoch && next.KeyTag == previous.KeyTag;
        bool nextKey = (ulong)next.KeyEpoch == previous.KeyEpoch + 1UL && next.KeyTag != 0 && next.KeyTag != previous.KeyTag;
        if (!sameKey && !nextKey)
        {
            return false;
        }

        NodeId signer = next.Signer;
        if (!previous.IsAdmin(signer) || previous.IsRemoved(signer))
        {
            return false;
        }

        if (!next.HasOwner || signer == next.Owner)
        {
            return true;
        }

        // An admin of an owned network: the admin list stays, and no admin is removed.
        if (next.Admins.Length != previous.Admins.Length || next.Admins.Any(a => !previous.IsAdmin(a)))
        {
            return false;
        }

        return !next.Removed.Any(r => previous.IsAdmin(r) && !previous.IsRemoved(r));
    }

    /// <summary>Structure only: sizes, no duplicates, nobody both admin and removed, signer and owner not removed.</summary>
    public static bool IsWellFormed(NetworkPolicy policy)
    {
        if (policy.Version == 0 || policy.Admins.Length > MaxAdmins || policy.Removed.Length > MaxRemoved ||
            (policy.OwnerKey.Length != 0 && policy.OwnerKey.Length != P256.PublicKeySize) ||
            (policy.HasOwner && (!P256.IsValidPublicKey(policy.OwnerKey) || policy.OwnerNonce.Length != OwnerNonceSize)) ||
            (!policy.HasOwner && policy.OwnerNonce.Length != 0) ||
            policy.Admins.Any(static a => a.IsEmpty) ||
            policy.Removed.Any(static r => r.IsEmpty) ||
            policy.Admins.Distinct().Count() != policy.Admins.Length ||
            policy.Removed.Distinct().Count() != policy.Removed.Length ||
            policy.Admins.Any(policy.IsRemoved) ||
            policy.IsRemoved(policy.Signer) ||
            (policy.HasOwner && (policy.IsRemoved(policy.Owner) || Array.IndexOf(policy.Admins, policy.Owner) >= 0)))
        {
            return false;
        }

        return true;
    }

    internal void Write(ref SpanWriter w)
    {
        if ((OwnerKey.Length != 0 && OwnerKey.Length != P256.PublicKeySize) ||
            (OwnerNonce.Length != 0 && OwnerNonce.Length != OwnerNonceSize) ||
            Admins.Length > MaxAdmins ||
            Removed.Length > MaxRemoved ||
            SignerKey.Length != P256.PublicKeySize ||
            Signature.Length != P256.SignatureSize)
        {
            throw new InvalidOperationException("Cannot serialize an invalid or unsigned NetworkPolicy.");
        }

        w.U64(Version);
        w.U8((byte)OwnerKey.Length);
        w.Bytes(OwnerKey);
        w.U8((byte)OwnerNonce.Length);
        w.Bytes(OwnerNonce);
        w.U8((byte)Admins.Length);
        foreach (NodeId admin in Admins)
        {
            w.Node(admin);
        }

        w.U8((byte)Removed.Length);
        foreach (NodeId removed in Removed)
        {
            w.Node(removed);
        }

        w.U8(InvitesAdminsOnly ? FlagInvitesAdminsOnly : (byte)0);
        w.U32(KeyEpoch);
        w.U64(KeyTag);
        w.Bytes(SignerKey);
        w.Bytes(Signature);
    }

    /// <summary>Reads a policy and checks its structure and signature for <paramref name="networkId"/>.</summary>
    internal static bool TryRead(ref SpanReader r, NetworkId networkId, [NotNullWhen(true)] out NetworkPolicy? policy)
    {
        policy = null;
        if (networkId.IsEmpty)
        {
            return false;
        }

        ulong version = r.U64();
        int ownerKeyLen = r.U8();
        if (!r.Ok || (ownerKeyLen != 0 && ownerKeyLen != P256.PublicKeySize) || ownerKeyLen > r.Remaining)
        {
            return false;
        }

        ReadOnlySpan<byte> ownerKeySpan = r.Bytes(ownerKeyLen);
        int ownerNonceLen = r.U8();
        if (!r.Ok || (ownerKeyLen == 0 ? ownerNonceLen != 0 : ownerNonceLen != OwnerNonceSize) || ownerNonceLen > r.Remaining)
        {
            return false;
        }

        ReadOnlySpan<byte> ownerNonceSpan = r.Bytes(ownerNonceLen);
        int adminCount = r.U8();
        if (!r.Ok || adminCount > MaxAdmins || adminCount * NodeId.Size > r.Remaining)
        {
            return false;
        }

        NodeId[] admins = adminCount == 0 ? [] : new NodeId[adminCount];
        for (int i = 0; i < adminCount; i++)
        {
            admins[i] = r.Node();
        }

        int removedCount = r.U8();
        if (!r.Ok || removedCount > MaxRemoved || removedCount * NodeId.Size > r.Remaining)
        {
            return false;
        }

        NodeId[] removed = removedCount == 0 ? [] : new NodeId[removedCount];
        for (int i = 0; i < removedCount; i++)
        {
            removed[i] = r.Node();
        }

        if (r.Remaining < 1 + 4 + 8 + P256.PublicKeySize + P256.SignatureSize)
        {
            return false;
        }

        byte flags = r.U8();
        uint keyEpoch = r.U32();
        ulong keyTag = r.U64();
        ReadOnlySpan<byte> signerKeySpan = r.Bytes(P256.PublicKeySize);
        ReadOnlySpan<byte> signatureSpan = r.Bytes(P256.SignatureSize);
        if (!r.Ok || (flags & ~FlagInvitesAdminsOnly) != 0)
        {
            return false;
        }

        var read = new NetworkPolicy
        {
            Version = version,
            OwnerKey = ownerKeyLen == 0 ? [] : ownerKeySpan.ToArray(),
            OwnerNonce = ownerNonceLen == 0 ? [] : ownerNonceSpan.ToArray(),
            Admins = admins,
            Removed = removed,
            InvitesAdminsOnly = (flags & FlagInvitesAdminsOnly) != 0,
            KeyEpoch = keyEpoch,
            KeyTag = keyTag,
            SignerKey = signerKeySpan.ToArray(),
            Signature = signatureSpan.ToArray(),
        };

        if (!IsWellFormed(read) || (read.HasOwner && !read.OwnsNetwork(networkId)) || !read.VerifySignature(networkId))
        {
            return false;
        }

        policy = read;
        return true;
    }

    private int WriteSignedPayload(Span<byte> destination, NetworkId networkId)
    {
        var w = new SpanWriter(destination);
        w.Bytes(SignatureDomain);
        w.Network(networkId);
        w.U64(Version);
        w.U8((byte)OwnerKey.Length);
        w.Bytes(OwnerKey);
        w.U8((byte)OwnerNonce.Length);
        w.Bytes(OwnerNonce);
        w.U8((byte)Admins.Length);
        foreach (NodeId admin in Admins)
        {
            w.Node(admin);
        }

        w.U8((byte)Removed.Length);
        foreach (NodeId removed in Removed)
        {
            w.Node(removed);
        }

        w.U8(InvitesAdminsOnly ? FlagInvitesAdminsOnly : (byte)0);
        w.U32(KeyEpoch);
        w.U64(KeyTag);
        w.Bytes(SignerKey);
        return w.Position;
    }
}
