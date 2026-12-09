using ChainMail.Core.Resources;
using System.Net;
using System.Net.Sockets;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Net;

namespace ChainMail.Core.Transport;

public interface IDatagramHandler
{
    /// <summary>Called on the receive thread. <paramref name="datagram"/> is only valid during the call.</summary>
    void OnDatagram(ReadOnlySpan<byte> datagram, IPv4Endpoint from);
}

/// <summary>
/// The single UDP socket a node uses for everything (STUN, hole punching, handshakes, traffic),
/// so the public address learned for it is the one peers actually reach. Receives on a dedicated
/// thread into native memory; sends are allocation-free and safe from any thread.
/// </summary>
public sealed class UdpTransport : IDisposable
{
    private const int SioUdpConnReset = unchecked((int)0x9800000C);
    private const int ReceiveSocketBufferSize = 1 * 1024 * 1024;
    private const int SendSocketBufferSize = 512 * 1024;
    private const int ReceiveBufferSize = 4096;
    private const int ThreadStackSize = 256 * 1024;
    private const long ErrorLogThrottleMs = 5_000;

    [ThreadStatic] private static SocketAddress? t_sendAddress;
    [ThreadStatic] private static ulong t_lastSendPacked;

    private readonly Socket _socket;
    private readonly NativeBuffer _receiveBuffer = new(ReceiveBufferSize);
    private readonly NodeLog _log;
    private readonly Lock _lifecycleGate = new();
    private Thread? _thread;
    private int _disposed;
    private long _lastSocketErrorLog = long.MinValue / 2;
    private long _lastHandlerErrorLog = long.MinValue / 2;

    private UdpTransport(Socket socket, NodeLog log)
    {
        _socket = socket;
        _log = log;
        LocalEndpoint = IPv4Endpoint.FromIPEndPoint((IPEndPoint)socket.LocalEndPoint!);
    }

    public IPv4Endpoint LocalEndpoint { get; }

    private bool IsDisposed => Volatile.Read(ref _disposed) != 0;

    /// <summary>Test hook: return true to silently drop a datagram addressed to that endpoint.</summary>
    internal Func<IPv4Endpoint, bool>? DropOutgoing { get; set; }

    /// <summary>Binds to <paramref name="preferredPort"/>, falling back to a random port if it's invalid or taken.</summary>
    public static UdpTransport Bind(IPAddress address, int preferredPort, NodeLog log)
    {
        if (preferredPort is < 0 or > 65535)
        {
            log.Warn(Loc.F(CoreStrings.Udp_BadPort, preferredPort));
            preferredPort = 0;
        }

        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            // Prevent unprivileged local processes from hijacking the bound UDP port on Windows.
            socket.ExclusiveAddressUse = true;

            // Without this, an ICMP "port unreachable" makes the next ReceiveFrom throw on Windows.
            socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
            socket.ReceiveBufferSize = ReceiveSocketBufferSize;
            socket.SendBufferSize = SendSocketBufferSize;
            try
            {
                socket.Bind(new IPEndPoint(address, preferredPort));
            }
            catch (SocketException) when (preferredPort != 0)
            {
                log.Warn(Loc.F(CoreStrings.Udp_PortInUse, preferredPort));
                socket.Bind(new IPEndPoint(address, 0));
            }
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        return new UdpTransport(socket, log);
    }

    public void Start(IDatagramHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        lock (_lifecycleGate)
        {
            ObjectDisposedException.ThrowIf(IsDisposed, this);
            if (_thread is not null)
            {
                throw new InvalidOperationException("Already started.");
            }

            var thread = new Thread(() => ReceiveLoop(handler), ThreadStackSize)
            {
                IsBackground = true,
                Name = "ChainMail UDP receive",
                Priority = ThreadPriority.AboveNormal,
            };
            _thread = thread;
            thread.Start();
        }
    }

    public bool Send(ReadOnlySpan<byte> datagram, IPv4Endpoint to)
    {
        if (IsDisposed || to.IsEmpty)
        {
            return false;
        }

        if (DropOutgoing?.Invoke(to) == true)
        {
            return true;
        }

        SocketAddress? address = t_sendAddress;
        ulong packed = to.Pack();
        if (address is null)
        {
            address = new SocketAddress(AddressFamily.InterNetwork);
            t_sendAddress = address;
            to.WriteTo(address);
            t_lastSendPacked = packed;
        }
        else if (t_lastSendPacked != packed)
        {
            to.WriteTo(address);
            t_lastSendPacked = packed;
        }
        try
        {
            _socket.SendTo(datagram, SocketFlags.None, address);
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
        catch (ObjectDisposedException)
        {
            return false;
        }
    }

    private void ReceiveLoop(IDatagramHandler handler)
    {
        try
        {
            var from = new SocketAddress(AddressFamily.InterNetwork);
            Span<byte> buffer = _receiveBuffer.Span;
            while (!IsDisposed)
            {
                int length;
                try
                {
                    length = _socket.ReceiveFrom(buffer, SocketFlags.None, from);
                }
                catch (SocketException) when (IsDisposed)
                {
                    break;
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.MessageSize or SocketError.NetworkReset)
                {
                    continue;
                }
                catch (SocketException ex) when (ex.SocketErrorCode is SocketError.NotSocket or SocketError.InvalidArgument or SocketError.OperationAborted or SocketError.Shutdown)
                {
                    if (!IsDisposed)
                    {
                        _log.Error(Loc.F(CoreStrings.Udp_Stopped, ex.SocketErrorCode));
                    }

                    break;
                }
                catch (SocketException ex)
                {
                    long now = Environment.TickCount64;
                    if (now - _lastSocketErrorLog > ErrorLogThrottleMs)
                    {
                        _lastSocketErrorLog = now;
                        _log.Warn(Loc.F(CoreStrings.Udp_ReceiveError, ex.SocketErrorCode));
                    }

                    Thread.Sleep(10);
                    continue;
                }

                try
                {
                    handler.OnDatagram(buffer[..length], IPv4Endpoint.FromSocketAddress(from));
                }
                catch (Exception ex)
                {
                    long now = Environment.TickCount64;
                    if (now - _lastHandlerErrorLog > ErrorLogThrottleMs)
                    {
                        _lastHandlerErrorLog = now;
                        _log.Error(Loc.F(CoreStrings.Udp_PacketError, ex));
                    }
                }
            }
        }
        finally
        {
            // Disposing here guarantees _receiveBuffer is never freed while ReceiveLoop is still reading it.
            _receiveBuffer.Dispose();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Thread? thread;
        lock (_lifecycleGate)
        {
            thread = _thread;
        }

        _socket.Dispose();
        if (thread is null)
        {
            _receiveBuffer.Dispose();
        }
        else
        {
            thread.Join(5000);
        }
    }
}
