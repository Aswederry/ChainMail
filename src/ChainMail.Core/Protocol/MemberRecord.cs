using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

[Flags]
public enum MemberFlags : byte
{
    None = 0,
    Left = 1,
}

/// <summary>
/// What the mesh knows about one member. Each member authors and signs its own record with its
/// static P-256 key (bound to the network id); others pass it on through gossip and keep whichever
/// validly signed copy has the highest <see cref="Version"/>.
/// </summary>
[SkipLocalsInit]
public sealed record MemberRecord
{
    public const int MaxNameBytes = 48;
    public const int MaxCandidates = 6;
    public const int SignatureSize = P256.SignatureSize;

    private static ReadOnlySpan<byte> SignatureDomain => "ChainMail-MemberRecord-v2"u8;

    public required NodeId Id { get; init; }
    public required byte[] StaticKey { get; init; }
    public required string Name { get; init; }
    public required uint VirtualIp { get; init; }
    public required ulong Version { get; init; }
    public MemberFlags Flags { get; init; }
    public IPv4Endpoint[] Candidates { get; init; } = [];
    public byte[] Signature { get; init; } = [];

    public bool HasLeft => (Flags & MemberFlags.Left) != 0;

    public bool IsSigned => Signature.Length == SignatureSize;

    public const int MinEncodedSize =
        NodeId.Size +
        P256.PublicKeySize +
        8 +
        4 +
        1 +
        1 +
        1 +
        SignatureSize;

    public const int MaxEncodedSize =
        NodeId.Size +
        P256.PublicKeySize +
        8 +
        4 +
        1 +
        1 + MaxNameBytes +
        1 + (MaxCandidates * IPv4Endpoint.WireSize) +
        SignatureSize;

    /// <summary>Returns a copy of this record signed by <paramref name="identity"/> for <paramref name="networkId"/>.</summary>
    public MemberRecord Sign(StaticIdentity identity, NetworkId networkId)
    {
        if (identity.NodeId != Id || StaticKey.Length != P256.PublicKeySize || !identity.PublicKey.AsSpan().SequenceEqual(StaticKey))
        {
            throw new InvalidOperationException("Cannot sign a member record belonging to a different identity.");
        }

        string cleanName = SpanReader.SanitizeText(Name);
        MemberRecord normalized = cleanName == Name ? this : this with { Name = cleanName };

        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int length = WriteSignedPayload(payload, networkId, normalized.Id, normalized.StaticKey, normalized.Version, normalized.VirtualIp, normalized.Flags, normalized.Name.AsSpan(), normalized.Candidates);
        byte[] signature = identity.Sign(payload[..length]);
        return normalized with { Signature = signature };
    }

    /// <summary>Verifies the record's public key, node id, flags, and ECDSA signature for <paramref name="networkId"/>.</summary>
    public bool VerifySignature(NetworkId networkId)
    {
        if (StaticKey.Length != P256.PublicKeySize ||
            Signature.Length != SignatureSize ||
            (Flags & ~MemberFlags.Left) != 0 ||
            !P256.IsValidPublicKey(StaticKey) ||
            NodeId.FromPublicKey(StaticKey) != Id)
        {
            return false;
        }

        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int length = WriteSignedPayload(payload, networkId, Id, StaticKey, Version, VirtualIp, Flags, Name.AsSpan(), Candidates);
        return P256.VerifyValidated(StaticKey, payload[..length], Signature);
    }

    public bool Equals(MemberRecord? other)
    {
        if (other is null)
        {
            return false;
        }

        if (ReferenceEquals(this, other))
        {
            return true;
        }

        return Id == other.Id &&
               StaticKey.AsSpan().SequenceEqual(other.StaticKey) &&
               Name == other.Name &&
               VirtualIp == other.VirtualIp &&
               Version == other.Version &&
               Flags == other.Flags &&
               Candidates.AsSpan().SequenceEqual(other.Candidates) &&
               Signature.AsSpan().SequenceEqual(other.Signature);
    }

    public override int GetHashCode()
    {
        var hc = new HashCode();
        hc.Add(Id);
        hc.AddBytes(StaticKey);
        hc.Add(Name);
        hc.Add(VirtualIp);
        hc.Add(Version);
        hc.Add(Flags);
        foreach (IPv4Endpoint endpoint in Candidates)
        {
            hc.Add(endpoint);
        }

        hc.AddBytes(Signature);
        return hc.ToHashCode();
    }

    internal void Write(ref SpanWriter writer)
    {
        if (StaticKey.Length != P256.PublicKeySize)
        {
            throw new InvalidOperationException($"MemberRecord static key must be {P256.PublicKeySize} bytes.");
        }

        if (Signature.Length != SignatureSize)
        {
            throw new InvalidOperationException($"MemberRecord signature must be {SignatureSize} bytes.");
        }

        writer.Node(Id);
        writer.Bytes(StaticKey);
        writer.U64(Version);
        writer.U32(VirtualIp);
        writer.U8((byte)Flags);
        writer.Text(Name, MaxNameBytes);
        writer.Endpoints(Candidates, MaxCandidates);
        writer.Bytes(Signature);
    }

    /// <summary>
    /// Reads and cryptographically verifies a member record for <paramref name="networkId"/>.
    /// When <paramref name="knownLookup"/> returns an already-verified record whose fields and signature match
    /// byte-for-byte, that cached instance is returned directly with zero heap allocations and no ECDSA re-verification.
    /// </summary>
    internal static bool Read(
        ref SpanReader reader,
        NetworkId networkId,
        [NotNullWhen(true)] out MemberRecord? record,
        Func<NodeId, MemberRecord?>? knownLookup = null)
    {
        record = null;
        NodeId id = reader.Node();
        ReadOnlySpan<byte> staticKey = reader.Bytes(P256.PublicKeySize);
        ulong version = reader.U64();
        uint ip = reader.U32();
        var flags = (MemberFlags)reader.U8();

        Span<char> nameChars = stackalloc char[MaxNameBytes];
        int nameLen = reader.TextInto(nameChars, MaxNameBytes);
        ReadOnlySpan<char> nameSpan = nameChars[..nameLen];

        Span<IPv4Endpoint> candidateBuf = stackalloc IPv4Endpoint[MaxCandidates];
        int candidateCount = reader.EndpointsInto(candidateBuf, MaxCandidates);
        ReadOnlySpan<IPv4Endpoint> candidateSpan = candidateBuf[..candidateCount];

        ReadOnlySpan<byte> signature = reader.Bytes(SignatureSize);

        if (!reader.Ok ||
            staticKey.Length != P256.PublicKeySize ||
            signature.Length != SignatureSize ||
            (flags & ~MemberFlags.Left) != 0)
        {
            return false;
        }

        // Fast-path: byte-identical match against an already-verified record skips ECDSA and allocates 0 bytes.
        if (knownLookup?.Invoke(id) is { } known &&
            known.Version == version &&
            known.VirtualIp == ip &&
            known.Flags == flags &&
            known.IsSigned &&
            known.StaticKey.AsSpan().SequenceEqual(staticKey) &&
            known.Signature.AsSpan().SequenceEqual(signature) &&
            known.Name.AsSpan().SequenceEqual(nameSpan) &&
            known.Candidates.AsSpan().SequenceEqual(candidateSpan))
        {
            record = known;
            return true;
        }

        if (!P256.IsValidPublicKey(staticKey) || NodeId.FromPublicKey(staticKey) != id)
        {
            return false;
        }

        Span<byte> payload = stackalloc byte[SignatureDomain.Length + NetworkId.Size + MaxEncodedSize];
        int payloadLen = WriteSignedPayload(payload, networkId, id, staticKey, version, ip, flags, nameSpan, candidateSpan);
        if (!P256.VerifyValidated(staticKey, payload[..payloadLen], signature))
        {
            return false;
        }

        record = new MemberRecord
        {
            Id = id,
            StaticKey = staticKey.ToArray(),
            Name = nameLen == 0 ? "" : new string(nameSpan),
            VirtualIp = ip,
            Version = version,
            Flags = flags,
            Candidates = candidateCount == 0 ? [] : candidateSpan.ToArray(),
            Signature = signature.ToArray(),
        };
        return true;
    }

    private static int WriteSignedPayload(
        Span<byte> destination,
        NetworkId networkId,
        NodeId id,
        ReadOnlySpan<byte> staticKey,
        ulong version,
        uint virtualIp,
        MemberFlags flags,
        ReadOnlySpan<char> name,
        ReadOnlySpan<IPv4Endpoint> candidates)
    {
        var w = new SpanWriter(destination);
        w.Bytes(SignatureDomain);
        w.Network(networkId);
        w.Node(id);
        w.Bytes(staticKey);
        w.U64(version);
        w.U32(virtualIp);
        w.U8((byte)flags);
        w.Text(name, MaxNameBytes);
        w.Endpoints(candidates, MaxCandidates);
        return w.Position;
    }
}
