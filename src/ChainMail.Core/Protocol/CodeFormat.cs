using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace ChainMail.Core.Protocol;

/// <summary>
/// Text encoding for codes people paste into chat: a prefix, then base64url of the payload plus
/// a 4-byte SHA-256 checksum so a damaged or truncated paste is caught with a clear message.
/// </summary>
internal static class CodeFormat
{
    public const int MaxInputLength = 4096;
    private const int ChecksumSize = 4;

    public static string Encode(string prefix, ReadOnlySpan<byte> payload)
    {
        var data = new byte[payload.Length + ChecksumSize];
        try
        {
            payload.CopyTo(data);
            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(payload, hash);
            hash[..ChecksumSize].CopyTo(data.AsSpan(payload.Length));
            return prefix + Base64Url.EncodeToString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public static byte[] Decode(string prefix, string text, string what)
    {
        if (text is null)
        {
            throw new FormatException($"That doesn't look like a ChainMail {what} (it should start with \"{prefix}\").");
        }

        if (text.Length > MaxInputLength)
        {
            throw new FormatException($"The {what} is too long.");
        }

        string cleaned = Clean(text);
        if (!cleaned.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException($"That doesn't look like a ChainMail {what} (it should start with \"{prefix}\").");
        }

        byte[] data;
        try
        {
            data = Base64Url.DecodeFromChars(cleaned.AsSpan(prefix.Length));
        }
        catch (FormatException)
        {
            throw new FormatException($"The {what} is damaged. Copy it again, all of it.");
        }

        try
        {
            if (data.Length <= ChecksumSize)
            {
                throw new FormatException($"The {what} is incomplete. Copy it again, all of it.");
            }

            ReadOnlySpan<byte> payload = data.AsSpan(0, data.Length - ChecksumSize);
            Span<byte> hash = stackalloc byte[32];
            SHA256.HashData(payload, hash);
            if (!hash[..ChecksumSize].SequenceEqual(data.AsSpan(data.Length - ChecksumSize)))
            {
                throw new FormatException($"The {what} is damaged or incomplete. Copy it again, all of it.");
            }

            return payload.ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>Removes whitespace, line breaks and the quotes/backticks chat apps like to add.</summary>
    private static string Clean(string text)
    {
        bool dirty = false;
        foreach (char c in text)
        {
            if (char.IsWhiteSpace(c) || c is '`' or '"' or '\'' or '<' or '>')
            {
                dirty = true;
                break;
            }
        }

        if (!dirty)
        {
            return text;
        }

        var sb = new StringBuilder(text.Length);
        foreach (char c in text)
        {
            if (!char.IsWhiteSpace(c) && c is not ('`' or '"' or '\'' or '<' or '>'))
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }
}
