using System.Net;
using System.Net.Sockets;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Resources;

namespace ChainMail.Core.Mesh;

/// <summary>
/// ChainMail asks Windows to send broadcasts and multicast through its adapter, so that games find members.
/// Windows then sends them nowhere else, and other computers at home stop seeing games hosted here. This
/// sends a copy of each such packet out of every home adapter (not virtual ones), from that adapter's own
/// address: broadcasts as a broadcast to that home network only, which Windows can't route back into
/// ChainMail, and multicast out of that adapter. Needs administrator rights (a raw socket); without them,
/// it logs once and does nothing.
/// </summary>
internal sealed class LanMirror(NodeLog log) : IDisposable
{
    private readonly Lock _gate = new();
    private readonly SocketAddress _address = new(AddressFamily.InterNetwork);
    private Socket? _socket;
    private bool _unavailable;
    private bool _disposed;

    /// <summary>Copies a discovery packet onto the home networks. Called on the adapter's read thread.</summary>
    public void Send(ReadOnlySpan<byte> packet, int headerLength, uint destination, IReadOnlyList<LocalNetwork> homes)
    {
        if (homes.Count == 0)
        {
            return;
        }

        bool multicast = IPv4.IsMulticast(destination);
        lock (_gate)
        {
            Socket? socket = Open();
            if (socket is null)
            {
                return;
            }

            for (int i = 0; i < homes.Count; i++)
            {
                LocalNetwork home = homes[i];
                if (home.PrefixLength is < 8 or > 30)
                {
                    continue; // no broadcast address
                }

                uint target = multicast ? destination : home.Base | ~LocalNetwork.MaskFor(home.PrefixLength);
                Span<byte> buffer = Scratch.Build;
                int length = Discovery.CopyWithAddresses(packet, headerLength, home.Address, target, buffer);
                if (length == 0)
                {
                    continue;
                }

                try
                {
                    if (multicast)
                    {
                        socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, (int)IPAddress.HostToNetworkOrder((int)home.Address));
                    }

                    new IPv4Endpoint(target, 0).WriteTo(_address);
                    socket.SendTo(buffer[..length], SocketFlags.None, _address);
                }
                catch (SocketException ex)
                {
                    log.Warn(Loc.F(CoreStrings.LanMirror_SendFailed, home.Adapter, ex.Message));
                }
            }
        }
    }

    private Socket? Open()
    {
        if (_socket is not null || _unavailable || _disposed)
        {
            return _socket;
        }

        Socket? socket = null;
        try
        {
            socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Udp);
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
            socket.EnableBroadcast = true;
            socket.MulticastLoopback = false;
            socket.Bind(new IPEndPoint(IPAddress.Any, 0));
            try
            {
                socket.ReceiveBufferSize = 0; // it would otherwise queue a copy of every UDP packet
                socket.Shutdown(SocketShutdown.Receive);
            }
            catch (SocketException)
            {
                // Not needed for sending.
            }
            _socket = socket;
            log.Info(CoreStrings.LanMirror_On);
            return socket;
        }
        catch (SocketException ex)
        {
            socket?.Dispose();
            _unavailable = true;
            log.Warn(Loc.F(CoreStrings.LanMirror_Unavailable, ex.Message));
            return null;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _socket?.Dispose();
            _socket = null;
        }
    }
}
