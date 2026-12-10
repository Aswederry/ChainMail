using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Resources;

namespace ChainMail.Core.Names;

/// <summary>
/// A minimal DNS server on a loopback address that answers only names under .chainmail; Windows
/// sends it those names through a name resolution policy rule, and everything else elsewhere.
/// </summary>
public sealed class NameServer : IDisposable
{
    /// <summary>The address Windows is told to ask: loopback, so nothing outside this computer can reach it.</summary>
    public static readonly IPEndPoint DefaultEndpoint = new(IPAddress.Parse("127.77.77.77"), 53);

    private const int HeaderSize = 12;
    private const ushort TypeA = 1;
    private const ushort TypeAny = 255;
    private const ushort ClassIn = 1;
    private const uint TtlSeconds = 10;
    private const int SioUdpConnReset = -1744830452;

    private readonly Socket _socket;
    private readonly Func<string, uint?> _resolve;
    private readonly NodeLog _log;
    private readonly Thread _thread;
    private volatile bool _stopping;

    private NameServer(Socket socket, Func<string, uint?> resolve, NodeLog log)
    {
        _socket = socket;
        _resolve = resolve;
        _log = log;
        _thread = new Thread(Run, maxStackSize: 128 * 1024) { IsBackground = true, Name = "ChainMail names" };
        _thread.Start();
    }

    public IPEndPoint Endpoint => (IPEndPoint)_socket.LocalEndPoint!;

    /// <summary>Starts answering on <paramref name="endpoint"/>. Throws <see cref="SocketException"/> if the port is taken.</summary>
    /// <param name="resolve">Name to IPv4 address (host order), or null if there is no such member.</param>
    public static NameServer Start(IPEndPoint endpoint, Func<string, uint?> resolve, NodeLog log)
    {
        if (!IPAddress.IsLoopback(endpoint.Address))
        {
            throw new ArgumentException("The name server answers on loopback only.", nameof(endpoint));
        }

        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { ExclusiveAddressUse = true };
        try
        {
            socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null); // an unreachable client mustn't break receiving
            socket.Bind(endpoint);
            return new NameServer(socket, resolve, log);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        _stopping = true;
        _socket.Dispose();
        _thread.Join(1000);
    }

    private void Run()
    {
        byte[] request = new byte[4096]; // EDNS queries can be longer than 512 bytes
        byte[] response = new byte[512];
        EndPoint from = new IPEndPoint(IPAddress.Any, 0);
        while (!_stopping)
        {
            int length;
            try
            {
                length = _socket.ReceiveFrom(request, ref from);
            }
            catch (SocketException ex) when (!_stopping)
            {
                // An oversized or odd packet, or a client that's gone: skip it and keep answering.
                if (ex.SocketErrorCode is not (SocketError.ConnectionReset or SocketError.MessageSize))
                {
                    _log.Debug(Loc.F(CoreStrings.Names_QueryFailed, ex.Message));
                    Thread.Sleep(50); // no busy loop if the error persists
                }

                continue;
            }
            catch (Exception) when (_stopping)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            try
            {
                int answer = Answer(request.AsSpan(0, length), response, _resolve);
                if (answer > 0)
                {
                    _socket.SendTo(response.AsSpan(0, answer), from);
                }
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                if (_stopping)
                {
                    return;
                }
            }
            catch (Exception ex)
            {
                _log.Warn(Loc.F(CoreStrings.Names_QueryFailed, ex.Message));
            }
        }
    }

    /// <summary>Builds the reply to a DNS query. Returns its length, or 0 to stay silent.</summary>
    internal static int Answer(ReadOnlySpan<byte> query, Span<byte> reply, Func<string, uint?> resolve)
    {
        if (query.Length < HeaderSize)
        {
            return 0;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(query[2..]);
        if ((flags & 0x8000) != 0)
        {
            return 0; // a response, not a query
        }

        int opcode = (flags >> 11) & 0xF;
        ushort questions = BinaryPrimitives.ReadUInt16BigEndian(query[4..]);
        int end = HeaderSize;
        string? name = null;
        ushort type = 0, cls = 0;
        if (opcode == 0 && questions == 1 && TryReadName(query, ref end, out name) && end + 4 <= query.Length)
        {
            type = BinaryPrimitives.ReadUInt16BigEndian(query[end..]);
            cls = BinaryPrimitives.ReadUInt16BigEndian(query[(end + 2)..]);
            end += 4;
        }
        else
        {
            name = null;
        }

        int rcode;
        uint? address = null;
        if (opcode != 0)
        {
            rcode = 4; // not implemented
        }
        else if (name is null)
        {
            rcode = 1; // format error
        }
        else if (!NameTable.IsOurs(name))
        {
            rcode = 5; // refused: only .chainmail is answered here
        }
        else
        {
            address = resolve(name);
            rcode = address is null ? 3 : 0; // no such name, or found
        }

        bool answers = address is not null && (type == TypeA || type == TypeAny) && (cls == ClassIn || cls == TypeAny);
        int questionLength = name is null ? 0 : end - HeaderSize;
        if (HeaderSize + questionLength + (answers ? 16 : 0) > reply.Length)
        {
            return 0;
        }

        query[..2].CopyTo(reply); // id
        BinaryPrimitives.WriteUInt16BigEndian(reply[2..], (ushort)(0x8000 | (opcode << 11) | 0x0400 | (flags & 0x0100) | rcode));
        BinaryPrimitives.WriteUInt16BigEndian(reply[4..], (ushort)(name is null ? 0 : 1));
        BinaryPrimitives.WriteUInt16BigEndian(reply[6..], (ushort)(answers ? 1 : 0));
        BinaryPrimitives.WriteUInt32BigEndian(reply[8..], 0); // authority and additional
        if (name is not null)
        {
            query[HeaderSize..end].CopyTo(reply[HeaderSize..]);
        }
        int position = HeaderSize + questionLength;
        if (answers)
        {
            Span<byte> a = reply[position..];
            BinaryPrimitives.WriteUInt16BigEndian(a, 0xC000 | HeaderSize); // the name in the question
            BinaryPrimitives.WriteUInt16BigEndian(a[2..], TypeA);
            BinaryPrimitives.WriteUInt16BigEndian(a[4..], ClassIn);
            BinaryPrimitives.WriteUInt32BigEndian(a[6..], TtlSeconds);
            BinaryPrimitives.WriteUInt16BigEndian(a[10..], 4);
            BinaryPrimitives.WriteUInt32BigEndian(a[12..], address!.Value);
            position += 16;
        }

        return position;
    }

    private static bool TryReadName(ReadOnlySpan<byte> message, ref int position, out string? name)
    {
        var sb = new StringBuilder();
        name = null;
        while (position < message.Length)
        {
            int length = message[position++];
            if (length == 0)
            {
                name = sb.ToString();
                return name.Length > 0;
            }

            int sep = sb.Length > 0 ? 1 : 0;
            if (length > 63 || position + length > message.Length || sb.Length + sep + length > 253)
            {
                return false; // compression pointers have no place in a question
            }

            if (sb.Length > 0)
            {
                sb.Append('.');
            }

            foreach (byte b in message.Slice(position, length))
            {
                if (b is < 0x21 or > 0x7E or (byte)'.')
                {
                    return false;
                }

                sb.Append((char)b);
            }

            position += length;
        }

        return false;
    }
}
