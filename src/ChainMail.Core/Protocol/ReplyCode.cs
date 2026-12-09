using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

/// <summary>
/// What the joiner pastes back to the inviter: which invite it answers, the joiner's identity id,
/// display name, and candidate addresses, authenticated with an HMAC-SHA256 keyed by the one-time
/// invite secret so the inviter can pin the invite to the intended joiner.
/// </summary>
public sealed class ReplyCode
{
    public const string Prefix = "CMR2-";
    public const int MacSize = 32;
    private const byte Version = 2;
    private const int MaxCandidates = 8;

    private static ReadOnlySpan<byte> MacDomain => "ChainMail-ReplyCode-v2"u8;

    public required ulong InviteId { get; init; }
    public required NodeId JoinerId { get; init; }
    public required string JoinerName { get; init; }
    public required IPv4Endpoint[] Candidates { get; init; }

    public string Encode(ReadOnlySpan<byte> inviteSecret) => Encode(this, inviteSecret);

    public static string Encode(ReplyCode reply, ReadOnlySpan<byte> inviteSecret)
    {
        ArgumentNullException.ThrowIfNull(reply);
        if (inviteSecret.Length != InviteCode.SecretSize)
        {
            throw new ArgumentException($"Invite secret must be {InviteCode.SecretSize} bytes.", nameof(inviteSecret));
        }

        if (reply.JoinerId.IsEmpty)
        {
            throw new InvalidOperationException("ReplyCode JoinerId cannot be empty.");
        }

        Span<byte> buffer = stackalloc byte[256];
        var w = new SpanWriter(buffer);
        w.U8(Version);
        w.U64(reply.InviteId);
        w.Node(reply.JoinerId);
        w.Text(reply.JoinerName, MemberRecord.MaxNameBytes);
        w.Endpoints(reply.Candidates, MaxCandidates);

        Span<byte> mac = stackalloc byte[MacSize];
        ComputeMac(inviteSecret, w.Written, mac);
        w.Bytes(mac);
        return CodeFormat.Encode(Prefix, w.Written);
    }

    /// <summary>Extracts the unauthenticated <see cref="InviteId"/> header so the inviter can look up the invite secret before full verification.</summary>
    public static bool TryPeekInviteId(string text, out ulong inviteId)
    {
        inviteId = 0;
        byte[] payload;
        try
        {
            payload = CodeFormat.Decode(Prefix, text, "reply code");
        }
        catch (FormatException)
        {
            return false;
        }

        if (payload.Length < 1 + 8 + NodeId.Size + MacSize || payload[0] != Version)
        {
            return false;
        }

        inviteId = BinaryPrimitives.ReadUInt64LittleEndian(payload.AsSpan(1));
        return true;
    }

    public static bool TryDecode(string text, ReadOnlySpan<byte> inviteSecret, [NotNullWhen(true)] out ReplyCode? reply)
    {
        try
        {
            reply = Decode(text, inviteSecret);
            return true;
        }
        catch (FormatException)
        {
            reply = null;
            return false;
        }
    }

    public static ReplyCode Decode(string text, ReadOnlySpan<byte> inviteSecret)
    {
        if (inviteSecret.Length != InviteCode.SecretSize)
        {
            throw new FormatException("The reply code could not be verified.");
        }

        byte[] payload = CodeFormat.Decode(Prefix, text, "reply code");
        if (payload.Length <= MacSize)
        {
            throw new FormatException("The reply code is damaged.");
        }

        ReadOnlySpan<byte> body = payload.AsSpan(0, payload.Length - MacSize);
        ReadOnlySpan<byte> providedMac = payload.AsSpan(payload.Length - MacSize, MacSize);
        Span<byte> expectedMac = stackalloc byte[MacSize];
        ComputeMac(inviteSecret, body, expectedMac);
        if (!CryptographicOperations.FixedTimeEquals(expectedMac, providedMac))
        {
            throw new FormatException("The reply code doesn't match this invite.");
        }

        var r = new SpanReader(body);
        if (r.U8() != Version)
        {
            throw new FormatException("This reply code was made by a different version of ChainMail.");
        }

        var code = new ReplyCode
        {
            InviteId = r.U64(),
            JoinerId = r.Node(),
            JoinerName = r.Text(MemberRecord.MaxNameBytes),
            Candidates = r.Endpoints(MaxCandidates),
        };

        if (!r.Ok || r.Remaining != 0 || code.JoinerId.IsEmpty)
        {
            throw new FormatException("The reply code is damaged.");
        }

        return code;
    }

    private static void ComputeMac(ReadOnlySpan<byte> inviteSecret, ReadOnlySpan<byte> body, Span<byte> destination)
    {
        if (body.Length <= 256)
        {
            Span<byte> combined = stackalloc byte[MacDomain.Length + body.Length];
            try
            {
                MacDomain.CopyTo(combined);
                body.CopyTo(combined[MacDomain.Length..]);
                HMACSHA256.HashData(inviteSecret, combined, destination);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(combined);
            }

            return;
        }

        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, inviteSecret);
        hmac.AppendData(MacDomain);
        hmac.AppendData(body);
        hmac.GetHashAndReset(destination);
    }
}
