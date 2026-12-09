using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace ChainMail.Core.Sharing;

/// <summary>Accepts TCP connections from members and joins each to a new connection to the device.</summary>
internal sealed class TcpForwarder : IDisposable
{
    private const int MaxConnections = 64;
    private const int MaxConnectionsPerMember = 16;
    private const int BufferSize = 16 * 1024;
    private const int ConnectTimeoutMs = 5000;

    private readonly Socket _listener;
    private readonly IPEndPoint _device;
    private readonly Func<IPAddress, bool> _admit;
    private readonly CancellationTokenSource _cts = new();
    private readonly System.Collections.Concurrent.ConcurrentDictionary<Socket, IPAddress> _clients = new();
    private int _active;

    private TcpForwarder(Socket listener, IPEndPoint device, Func<IPAddress, bool> admit)
    {
        _listener = listener;
        _device = device;
        _admit = admit;
    }

    /// <summary>Starts listening; throws <see cref="SocketException"/> if the address or port can't be used.</summary>
    public static TcpForwarder Start(IPEndPoint listen, IPEndPoint device, Func<IPAddress, bool> admit)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ExclusiveAddressUse = true };
        try
        {
            socket.Bind(listen);
            socket.Listen(16);
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        var forwarder = new TcpForwarder(socket, device, admit);
        _ = forwarder.AcceptLoop();
        return forwarder;
    }

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Dispose();
        foreach (Socket client in _clients.Keys)
        {
            client.Dispose();
        }
    }

    /// <summary>Closes the connections of anyone who is no longer a member.</summary>
    public void Recheck()
    {
        foreach ((Socket client, IPAddress member) in _clients)
        {
            if (!_admit(member))
            {
                client.Dispose();
            }
        }
    }

    private async Task AcceptLoop()
    {
        CancellationToken ct = _cts.Token;
        while (!ct.IsCancellationRequested)
        {
            Socket client;
            try
            {
                client = await _listener.AcceptAsync(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or SocketException)
            {
                if (ct.IsCancellationRequested || ex is ObjectDisposedException)
                {
                    return;
                }

                await Task.Delay(10, CancellationToken.None).ConfigureAwait(false); // no busy loop if the error persists
                continue;
            }

            if (client.RemoteEndPoint is not IPEndPoint remote || !_admit(remote.Address))
            {
                client.Dispose();
                continue;
            }

            if (Interlocked.Increment(ref _active) > MaxConnections ||
                _clients.Values.Count(m => m.Equals(remote.Address)) >= MaxConnectionsPerMember)
            {
                Interlocked.Decrement(ref _active);
                client.Dispose();
                continue;
            }

            _clients[client] = remote.Address;
            _ = Serve(client, ct);
        }
    }

    private async Task Serve(Socket client, CancellationToken ct)
    {
        var device = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            using (var connect = CancellationTokenSource.CreateLinkedTokenSource(ct))
            {
                connect.CancelAfter(ConnectTimeoutMs);
                await device.ConnectAsync(_device, connect.Token).ConfigureAwait(false);
            }

            client.NoDelay = true;
            device.NoDelay = true;
            client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true); // notice members that vanish
            device.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            await Task.WhenAll(Pump(client, device, ct), Pump(device, client, ct)).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // the device refused or didn't answer, or either side went away
        }
        finally
        {
            _clients.TryRemove(client, out _);
            client.Dispose();
            device.Dispose();
            Interlocked.Decrement(ref _active);
        }
    }

    /// <summary>Copies one direction until it ends, then passes the end on; an error closes both sides.</summary>
    private static async Task Pump(Socket from, Socket to, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            while (true)
            {
                int read = await from.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, ct).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                int sent = 0;
                while (sent < read)
                {
                    sent += await to.SendAsync(buffer.AsMemory(sent, read - sent), SocketFlags.None, ct).ConfigureAwait(false);
                }
            }

            to.Shutdown(SocketShutdown.Send);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            from.Dispose();
            to.Dispose();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }
}
