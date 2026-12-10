using ChainMail.Core.Resources;
using System.Security.Cryptography;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

/// <summary>
/// Tells the other members of a network where one member can be reached now, for when everyone's
/// addresses changed while they were apart and nobody can find anybody. It carries the network, the
/// member's id, an expiry and the member's current addresses. It is signed with the member's own identity
/// key, so nobody can make one in another member's name, and authenticated with an HMAC-SHA256 keyed by
/// the network key, so only members can use one. It grants nothing a member doesn't already have.
/// The same code works in both directions, so a member who receives one answers with their own.
/// </summary>
public sealed class ReconnectCode
{
    public const string Prefix = "CMC1-";
    public const int MacSize = 32;
    private const int SignatureSize = Crypto.P256.SignatureSize;
    private const byte Version = 1;
    private const int MaxCandidates = 8;
    private const int HeaderSize = 1 + NetworkId.Size + NodeId.Size;

    private static ReadOnlySpan<byte> MacDomain => "ChainMail-ReconnectCode-v1"u8;
    private static ReadOnlySpan<byte> SignatureDomain => "ChainMail-ReconnectCode-Sig-v1"u8;

    public required NetworkId NetworkId { get; init; }
    public required NodeId From { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
    public required IPv4Endpoint[] Candidates { get; init; }

    public bool IsExpired(DateTimeOffset now) => now >= ExpiresAt;

    /// <summary>Whether the text looks like a reconnect code (by its prefix), so a paste box can tell it from an invite.</summary>
    public static bool LooksLike(string? text) =>
        text is not null && text.AsSpan().TrimStart(" \t\r\n\"'`").StartsWith(Prefix, StringComparison.OrdinalIgnoreCase);

    public string Encode(ReadOnlySpan<byte> networkKey, Crypto.StaticIdentity identity)
    {
        ArgumentNullException.ThrowIfNull(identity);
        if (networkKey.Length != ControlMessages.PskSize)
        {
            throw new ArgumentException("The network key has the wrong size.", nameof(networkKey));
        }

        if (From.IsEmpty || From != identity.NodeId)
        {
            throw new InvalidOperationException("A reconnect code is made by the member it names.");
        }

        Span<byte> buffer = stackalloc byte[256];
        var w = new SpanWriter(buffer);
        w.U8(Version);
        w.Network(NetworkId);
        w.Node(From);
        w.U64((ulong)Math.Max(0, ExpiresAt.ToUnixTimeSeconds()));
        w.Endpoints(Candidates, MaxCandidates);
        w.Bytes(identity.Sign(SignedData(w.Written)));

        Span<byte> mac = stackalloc byte[MacSize];
        ComputeMac(networkKey, w.Written, mac);
        w.Bytes(mac);
        return CodeFormat.Encode(Prefix, w.Written);
    }

    /// <summary>Reads which network and member the code is for, before it can be checked against that network's key.</summary>
    public static (NetworkId Network, NodeId From) PeekHeader(string text)
    {
        byte[] payload = CodeFormat.Decode(Prefix, text, CoreStrings.Code_Reconnect);
        if (payload.Length < HeaderSize + SignatureSize + MacSize || payload[0] != Version)
        {
            throw new FormatException(CoreStrings.Code_ReconnectDamaged);
        }

        return (NetworkId.Read(payload.AsSpan(1, NetworkId.Size)), NodeId.Read(payload.AsSpan(1 + NetworkId.Size, NodeId.Size)));
    }

    /// <summary>
    /// Checks the code with a network key and the public key of the member it names, and reads it.
    /// Throws <see cref="FormatException"/> if either doesn't match.
    /// </summary>
    public static ReconnectCode Decode(string text, ReadOnlySpan<byte> networkKey, ReadOnlySpan<byte> senderPublicKey)
    {
        byte[] payload = CodeFormat.Decode(Prefix, text, CoreStrings.Code_Reconnect);
        if (payload.Length <= HeaderSize + SignatureSize + MacSize || networkKey.Length != ControlMessages.PskSize)
        {
            throw new FormatException(CoreStrings.Code_ReconnectDamaged);
        }

        ReadOnlySpan<byte> body = payload.AsSpan(0, payload.Length - MacSize);
        Span<byte> expected = stackalloc byte[MacSize];
        ComputeMac(networkKey, body, expected);
        if (!CryptographicOperations.FixedTimeEquals(expected, payload.AsSpan(payload.Length - MacSize)))
        {
            throw new FormatException(CoreStrings.Code_ReconnectMismatch);
        }

        ReadOnlySpan<byte> signed = body[..^SignatureSize];
        if (!Crypto.P256.Verify(senderPublicKey, SignedData(signed), body[^SignatureSize..]))
        {
            throw new FormatException(CoreStrings.Code_ReconnectMismatch);
        }

        var r = new SpanReader(signed);
        if (r.U8() != Version)
        {
            throw new FormatException(CoreStrings.Code_ReconnectDamaged);
        }

        NetworkId networkId = r.Network();
        NodeId from = r.Node();
        ulong expires = r.U64();
        IPv4Endpoint[] candidates = r.Endpoints(MaxCandidates);
        if (!r.Ok || r.Remaining != 0 || from.IsEmpty || expires > (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds())
        {
            throw new FormatException(CoreStrings.Code_ReconnectDamaged);
        }

        return new ReconnectCode
        {
            NetworkId = networkId,
            From = from,
            ExpiresAt = DateTimeOffset.FromUnixTimeSeconds((long)expires),
            Candidates = candidates,
        };
    }

    private static byte[] SignedData(ReadOnlySpan<byte> body)
    {
        var data = new byte[SignatureDomain.Length + body.Length];
        SignatureDomain.CopyTo(data);
        body.CopyTo(data.AsSpan(SignatureDomain.Length));
        return data;
    }

    private static void ComputeMac(ReadOnlySpan<byte> key, ReadOnlySpan<byte> body, Span<byte> destination)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, key);
        hmac.AppendData(MacDomain);
        hmac.AppendData(body);
        hmac.GetHashAndReset(destination);
    }
}
