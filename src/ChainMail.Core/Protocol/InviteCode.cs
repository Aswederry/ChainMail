using ChainMail.Core.Resources;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using ChainMail.Core.Crypto;
using ChainMail.Core.Model;
using ChainMail.Core.Net;

namespace ChainMail.Core.Protocol;

/// <summary>
/// What an inviter pastes to someone who wants to join. It carries the inviter's identity key and
/// addresses plus a one-time secret. The network key itself is never in the code: the joiner only
/// receives it over the encrypted session once the handshake with the inviter succeeds.
/// </summary>
public sealed class InviteCode
{
    public const string Prefix = "CMI2-";
    public const int SecretSize = 32;
    private const byte Version = 2;
    private const int MaxCandidates = 8;

    public required NetworkId NetworkId { get; init; }
    public required string NetworkName { get; init; }
    public required ulong InviteId { get; init; }
    public required byte[] Secret { get; init; }
    public required byte[] InviterStaticKey { get; init; }
    public required string InviterName { get; init; }
    public required DateTimeOffset ExpiresAt { get; init; }
    public required IPv4Endpoint[] Candidates { get; init; }

    public NodeId InviterId => NodeId.FromPublicKey(InviterStaticKey);

    public string Encode()
    {
        if (Secret.Length != SecretSize)
        {
            throw new InvalidOperationException($"Invite secret must be {SecretSize} bytes.");
        }

        if (!P256.IsValidPublicKey(InviterStaticKey))
        {
            throw new InvalidOperationException("Inviter static key is invalid.");
        }

        long expiresUnixSeconds = ExpiresAt.ToUnixTimeSeconds();
        if (expiresUnixSeconds < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(ExpiresAt), "Expiration timestamp cannot be negative.");
        }

        Span<byte> buffer = stackalloc byte[1024];
        try
        {
            var w = new SpanWriter(buffer);
            w.U8(Version);
            w.Network(NetworkId);
            w.U64(InviteId);
            w.Bytes(Secret);
            w.Bytes(InviterStaticKey);
            w.U64((ulong)expiresUnixSeconds);
            w.Text(NetworkName, 64);
            w.Text(InviterName, MemberRecord.MaxNameBytes);
            w.Endpoints(Candidates, MaxCandidates);
            return CodeFormat.Encode(Prefix, w.Written);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    public static bool TryDecode(string text, [NotNullWhen(true)] out InviteCode? code)
    {
        try
        {
            code = Decode(text);
            return true;
        }
        catch (FormatException)
        {
            code = null;
            return false;
        }
    }

    public static InviteCode Decode(string text)
    {
        byte[] payload = CodeFormat.Decode(Prefix, text, CoreStrings.Code_Invite);
        try
        {
            var r = new SpanReader(payload);
            if (r.U8() != Version)
            {
                throw new FormatException(CoreStrings.Code_InviteVersion);
            }

            NetworkId networkId = r.Network();
            ulong inviteId = r.U64();
            byte[] secret = r.Bytes(SecretSize).ToArray();
            byte[] inviterStaticKey = r.Bytes(P256.PublicKeySize).ToArray();
            ulong expiresUnixSeconds = r.U64();
            string networkName = r.Text(64);
            string inviterName = r.Text(MemberRecord.MaxNameBytes);
            IPv4Endpoint[] candidates = r.Endpoints(MaxCandidates);

            if (!r.Ok ||
                r.Remaining != 0 ||
                secret.Length != SecretSize ||
                !P256.IsValidPublicKey(inviterStaticKey) ||
                expiresUnixSeconds > (ulong)DateTimeOffset.MaxValue.ToUnixTimeSeconds())
            {
                CryptographicOperations.ZeroMemory(secret);
                throw new FormatException(CoreStrings.Code_InviteDamaged);
            }

            return new InviteCode
            {
                NetworkId = networkId,
                InviteId = inviteId,
                Secret = secret,
                InviterStaticKey = inviterStaticKey,
                ExpiresAt = DateTimeOffset.FromUnixTimeSeconds((long)expiresUnixSeconds),
                NetworkName = networkName,
                InviterName = inviterName,
                Candidates = candidates,
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }
}
