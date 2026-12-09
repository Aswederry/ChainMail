using System.Buffers;
using System.Net;
using System.Net.Sockets;

namespace ChainMail.Core.Sharing;

/// <summary>
/// Forwards UDP between members and the device: each member address gets its own socket toward the
/// device, so replies find their way back. A member that goes quiet is forgotten after a minute.
/// </summary>
internal sealed class UdpForwarder : IDisposable
{
    private const int MaxSessions = 64;
    private const int MaxSessionsPerMember = 16;
    private const int ReceiveBufferSize = 65_536;

    // Replies come through the virtual adapter, whose packets are far smaller than this.
    private const int ReplyBufferSize = 16 * 1024;
    private const long IdleMs = 60_000;
    private const int SioUdpConnReset = -1744830452;

    private readonly Socket _socket;
    private readonly IPEndPoint _device;
    private readonly Func<IPAddress, bool> _admit;
    private readonly CancellationTokenSource _cts = new();
    private readonly Lock _gate = new();
    private readonly Dictionary<SocketAddress, Session> _sessions = new();

    private UdpForwarder(Socket socket, IPEndPoint device, Func<IPAddress, bool> admit)
    {
        _socket = socket;
        _device = device;
        _admit = admit;
    }

    private sealed class Session(Socket socket, SocketAddress client, IPAddress member)
    {
        public Socket Socket { get; } = socket;
        public SocketAddress Client { get; } = client;
        public IPAddress Member { get; } = member;
        public long LastActive { get; set; } = Environment.TickCount64;
    }

    public static UdpForwarder Start(IPEndPoint listen, IPEndPoint device, Func<IPAddress, bool> admit)
    {
        Socket socket = NewSocket();
        try
        {
            socket.ExclusiveAddressUse = true;
            socket.Bind(listen);
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        var forwarder = new UdpForwarder(socket, device, admit);
        _ = forwarder.ReceiveLoop();
        return forwarder;
    }

    /// <summary>Forgets members that have been quiet for a while, or are no longer members.</summary>
    public void Sweep()
    {
        long now = Environment.TickCount64;
        List<Session> sessions;
        lock (_gate)
        {
            sessions = _sessions.Values.ToList();
        }

        foreach (Session session in sessions)
        {
            if (now - session.LastActive > IdleMs || !_admit(session.Member))
            {
                Drop(session);
            }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        _socket.Dispose();
        lock (_gate)
        {
            foreach (Session session in _sessions.Values)
            {
                session.Socket.Dispose();
            }

            _sessions.Clear();
        }

        _cts.Dispose();
    }

    private static Socket NewSocket()
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null); // an unreachable port mustn't break receiving
        return socket;
    }

    private void Drop(Session session)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(session.Client, out Session? current) && current == session)
            {
                _sessions.Remove(session.Client);
            }
        }

        session.Socket.Dispose();
    }

    private async Task ReceiveLoop()
    {
        CancellationToken ct = _cts.Token;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReceiveBufferSize);
        var from = new SocketAddress(AddressFamily.InterNetwork);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await _socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, from, ct).ConfigureAwait(false);
                }
                catch (SocketException) when (!ct.IsCancellationRequested)
                {
                    await Task.Delay(10, ct).ConfigureAwait(false); // no busy loop if the error persists
                    continue;
                }

                Session? session = SessionFor(from);
                if (session is null)
                {
                    continue;
                }

                session.LastActive = Environment.TickCount64;
                try
                {
                    await session.Socket.SendAsync(buffer.AsMemory(0, read), SocketFlags.None, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (!ct.IsCancellationRequested && ex is SocketException or ObjectDisposedException)
                {
                    // the device isn't listening, or the session was just swept: the member will retry
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private Session? SessionFor(SocketAddress from)
    {
        lock (_gate)
        {
            if (_sessions.TryGetValue(from, out Session? existing))
            {
                return existing;
            }
        }

        var client = new SocketAddress(from.Family, from.Size);
        from.Buffer.CopyTo(client.Buffer);
        IPAddress member;
        try
        {
            if (new IPEndPoint(IPAddress.Any, 0).Create(client) is not IPEndPoint endpoint || !_admit(endpoint.Address))
            {
                return null;
            }

            member = endpoint.Address;
        }
        catch (ArgumentException)
        {
            return null;
        }

        lock (_gate)
        {
            if (_sessions.Count >= MaxSessions || _sessions.Values.Count(s => s.Member.Equals(member)) >= MaxSessionsPerMember)
            {
                return null;
            }
        }

        Socket socket = NewSocket();
        try
        {
            socket.Connect(_device);
        }
        catch (SocketException)
        {
            socket.Dispose();
            return null;
        }

        var session = new Session(socket, client, member);
        lock (_gate)
        {
            if (_cts.IsCancellationRequested)
            {
                socket.Dispose();
                return null;
            }

            _sessions[client] = session;
        }

        _ = ReplyLoop(session);
        return session;
    }

    /// <summary>Sends the device's replies back to the member; ends (and forgets the session) when it's swept.</summary>
    private async Task ReplyLoop(Session session)
    {
        CancellationToken ct = _cts.Token;
        byte[] buffer = ArrayPool<byte>.Shared.Rent(ReplyBufferSize);
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int read;
                try
                {
                    read = await session.Socket.ReceiveAsync(buffer.AsMemory(), SocketFlags.None, ct).ConfigureAwait(false);
                }
                catch (SocketException) when (!ct.IsCancellationRequested)
                {
                    await Task.Delay(10, ct).ConfigureAwait(false);
                    continue;
                }

                session.LastActive = Environment.TickCount64;
                try
                {
                    await _socket.SendToAsync(buffer.AsMemory(0, read), SocketFlags.None, session.Client, ct).ConfigureAwait(false);
                }
                catch (SocketException) when (!ct.IsCancellationRequested)
                {
                    // the member is briefly unreachable; later replies may get through
                }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
        {
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
            if (!ct.IsCancellationRequested)
            {
                Drop(session);
            }
        }
    }
}
