using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using ChainMail.Core.Net;
using ChainMail.Core.Transport;

namespace ChainMail.Core.Nat;

/// <summary>
/// Asks a STUN server which public address and port our UDP socket appears to come from.
/// Requests go out through the node's own socket; responses are routed back here by the receive dispatcher.
/// </summary>
public sealed class StunClient(UdpTransport transport)
{
    private const int DefaultStunPort = 3478;
    private const int DnsTimeoutMs = 4_000;
    private const int MaxHostLength = 255;

    private readonly ConcurrentDictionary<UInt128, PendingQuery> _pending = new();

    private readonly record struct PendingQuery(IPv4Endpoint Server, TaskCompletionSource<IPv4Endpoint> Completion);

    /// <summary>Called on the receive thread for every STUN-looking datagram.</summary>
    public void OnPacket(ReadOnlySpan<byte> datagram, IPv4Endpoint from)
    {
        if (!from.IsValid)
        {
            return;
        }

        Span<byte> transactionId = stackalloc byte[StunMessage.TransactionIdSize];
        if (!StunMessage.TryParseBindingSuccess(datagram, transactionId, out IPv4Endpoint mapped))
        {
            return;
        }

        UInt128 key = Key(transactionId);
        if (_pending.TryGetValue(key, out PendingQuery entry) &&
            entry.Server == from &&
            _pending.TryRemove(new KeyValuePair<UInt128, PendingQuery>(key, entry)))
        {
            entry.Completion.TrySetResult(mapped);
        }
    }

    public async Task<IPv4Endpoint?> QueryAsync(IPv4Endpoint server, CancellationToken cancellationToken)
    {
        if (!server.IsValid)
        {
            return null;
        }

        byte[] request = BuildRequest(out UInt128 key);
        var completion = new TaskCompletionSource<IPv4Endpoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var entry = new PendingQuery(server, completion);
        _pending[key] = entry;
        try
        {
            for (int attempt = 1; attempt <= 3; attempt++)
            {
                if (!transport.Send(request, server))
                {
                    return null;
                }

                try
                {
                    return await completion.Task
                        .WaitAsync(TimeSpan.FromMilliseconds(400 * attempt), cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (TimeoutException)
                {
                }
            }

            return null;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        finally
        {
            _pending.TryRemove(new KeyValuePair<UInt128, PendingQuery>(key, entry));
        }
    }

    private static byte[] BuildRequest(out UInt128 key)
    {
        Span<byte> transactionId = stackalloc byte[StunMessage.TransactionIdSize];
        RandomNumberGenerator.Fill(transactionId);
        key = Key(transactionId);
        var request = new byte[StunMessage.HeaderSize];
        StunMessage.WriteBindingRequest(request, transactionId);
        return request;
    }

    /// <summary>Resolves "host:port" (port defaults to 3478) to a public unicast IPv4 endpoint with a bounded DNS timeout.</summary>
    public static async Task<IPv4Endpoint?> ResolveAsync(string server, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(server))
        {
            return null;
        }

        string host = server.Trim();
        int port = DefaultStunPort;
        int colon = host.LastIndexOf(':');
        if (colon > 0)
        {
            ReadOnlySpan<char> portSpan = host.AsSpan(colon + 1);
            if (!ushort.TryParse(portSpan, NumberStyles.None, CultureInfo.InvariantCulture, out ushort parsed) ||
                parsed == 0 ||
                (portSpan.Length > 1 && portSpan[0] == '0'))
            {
                return null;
            }

            port = parsed;
            host = host[..colon];
        }

        if (host.Length == 0 || host.Length > MaxHostLength || host.Contains(':'))
        {
            return null;
        }

        if (IPv4.TryParse(host, out uint literal))
        {
            return IPv4.IsPublicUnicast(literal) ? new IPv4Endpoint(literal, (ushort)port) : null;
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(DnsTimeoutMs);
        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, timeoutCts.Token).ConfigureAwait(false);
            foreach (IPAddress candidate in addresses)
            {
                if (candidate.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                uint ip = IPv4.FromIPAddress(candidate);
                if (IPv4.IsPublicUnicast(ip))
                {
                    return new IPv4Endpoint(ip, (ushort)port);
                }
            }

            return null;
        }
        catch (SocketException)
        {
            return null;
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null;
        }
    }

    private static UInt128 Key(ReadOnlySpan<byte> transactionId) =>
        new(BinaryPrimitives.ReadUInt64BigEndian(transactionId), BinaryPrimitives.ReadUInt32BigEndian(transactionId[8..]));
}
