using System.Net;
using System.Net.Sockets;
using ChainMail.Core.Buffers;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Resources;

namespace ChainMail.Core.Sharing;

/// <summary>
/// Shared devices: tells members which devices this computer shares, remembers theirs, and runs the
/// forwarders for ours. Forwarders listen on this computer's address in each network, which only
/// that network's traffic reaches, and admit only its members. Methods run under the node lock.
/// </summary>
internal sealed class ShareService(MeshContext ctx, IPAddress? listenOverrideForTests)
{
    private const long RetryMs = 10_000;

    private readonly Dictionary<(NetworkId, uint), Running> _running = new();
    private readonly Dictionary<(NetworkId, uint), (string Problem, long At)> _problems = new();
    private long _lastSweep;

    private sealed record Running(SharedDevice Share, TcpForwarder? Tcp, UdpForwarder? Udp) : IDisposable
    {
        public void Dispose()
        {
            Tcp?.Dispose();
            Udp?.Dispose();
        }
    }

    /// <summary>Why a share isn't working right now, if it isn't.</summary>
    public string? ProblemOf(NetworkId network, uint id) =>
        _problems.TryGetValue((network, id), out var problem) ? problem.Problem : null;

    public void SendTo(Peer peer)
    {
        Span<byte> buffer = Scratch.Build;
        int length = ControlMessages.WriteShares(buffer, peer.Network.Shares);
        ctx.Sender.Send(peer, buffer[..length]);
    }

    /// <summary>Tells every connected member of the network about a change to our shares.</summary>
    public void Announce(MeshNetwork network)
    {
        long now = MeshContext.Now;
        foreach (Peer peer in network.PeerArray)
        {
            if (!network.IsRemoved(peer.Id) && peer.IsAlive(now, ctx.Timings.SessionTimeoutMs))
            {
                SendTo(peer);
            }
        }
    }

    public void OnShares(Peer from, ReadOnlySpan<byte> body)
    {
        if (!from.Network.IsJoining && !from.Network.IsRemoved(from.Id) && ControlMessages.TryReadShares(body, out List<SharedDeviceInfo> shares))
        {
            from.Shares = shares;
        }
    }

    /// <summary>Starts and stops forwarders to match the shares of the networks that are on.</summary>
    public void Tick(long now)
    {
        var wanted = new Dictionary<(NetworkId, uint), (MeshNetwork Network, SharedDevice Share)>();
        foreach (MeshNetwork network in ctx.Networks.Values)
        {
            if (network.IsJoining || network.MyIp == 0)
            {
                continue;
            }

            foreach (SharedDevice share in network.Shares)
            {
                wanted[(network.Id, share.Id)] = (network, share);
            }
        }

        foreach (((NetworkId, uint) key, Running running) in _running.ToList())
        {
            if (!wanted.TryGetValue(key, out var want) || want.Share != running.Share)
            {
                running.Dispose();
                _running.Remove(key);
            }
        }

        foreach (var key in _problems.Keys.Where(k => !wanted.ContainsKey(k)).ToList())
        {
            _problems.Remove(key);
        }

        foreach (((NetworkId, uint) key, (MeshNetwork network, SharedDevice share)) in wanted)
        {
            if (_running.ContainsKey(key) || (_problems.TryGetValue(key, out var problem) && now - problem.At < RetryMs))
            {
                continue;
            }

            Start(key, network, share, now);
        }

        if (now - _lastSweep >= 15_000)
        {
            _lastSweep = now;
            foreach (Running running in _running.Values)
            {
                running.Udp?.Sweep();
                running.Tcp?.Recheck(); // a removed member's connections end
            }
        }
    }

    public void StopForNetwork(NetworkId networkId)
    {
        List<(NetworkId, uint)>? toStop = null;
        foreach ((NetworkId, uint) key in _running.Keys)
        {
            if (key.Item1 == networkId)
            {
                (toStop ??= []).Add(key);
            }
        }

        if (toStop is not null)
        {
            for (int i = 0; i < toStop.Count; i++)
            {
                (NetworkId, uint) key = toStop[i];
                if (_running.Remove(key, out Running? running))
                {
                    running.Dispose();
                }
            }
        }

        List<(NetworkId, uint)>? toDropProblems = null;
        foreach ((NetworkId, uint) key in _problems.Keys)
        {
            if (key.Item1 == networkId)
            {
                (toDropProblems ??= []).Add(key);
            }
        }

        if (toDropProblems is not null)
        {
            for (int i = 0; i < toDropProblems.Count; i++)
            {
                _problems.Remove(toDropProblems[i]);
            }
        }
    }

    public void Dispose()
    {
        foreach (Running running in _running.Values)
        {
            running.Dispose();
        }

        _running.Clear();
    }

    private void Start((NetworkId, uint) key, MeshNetwork network, SharedDevice share, long now)
    {
        if (ctx.Tunnel is null && listenOverrideForTests is null)
        {
            _problems[key] = (CoreStrings.Share_NoAdapter, now);
            return;
        }

        var listen = new IPEndPoint(listenOverrideForTests ?? IPv4.ToIPAddress(network.MyIp), share.Port);
        var device = new IPEndPoint(IPv4.ToIPAddress(share.DeviceAddress), share.DevicePort);
        NetworkId networkId = network.Id;
        Func<IPAddress, bool> admit = address => IsMember(networkId, address);
        TcpForwarder? tcp = null;
        UdpForwarder? udp = null;
        try
        {
            if (share.Protocols.HasFlag(ShareProtocols.Tcp))
            {
                tcp = TcpForwarder.Start(listen, device, admit);
            }

            if (share.Protocols.HasFlag(ShareProtocols.Udp))
            {
                udp = UdpForwarder.Start(listen, device, admit);
            }
        }
        catch (SocketException ex)
        {
            tcp?.Dispose();
            udp?.Dispose();
            string problem = ex.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied
                ? Loc.F(CoreStrings.Share_PortInUse, share.Port)
                : ex.Message;
            if (!_problems.TryGetValue(key, out var earlier) || earlier.Problem != problem)
            {
                SeenNames.Add(share.Name);
                ctx.Log.Warn(Loc.F(CoreStrings.Share_StartFailed, share.Name, network.Name, problem));
            }

            _problems[key] = (problem, now);
            return;
        }

        _problems.Remove(key);
        _running[key] = new Running(share, tcp, udp);
        SeenNames.Add(share.Name);
        ctx.Log.Info(Loc.F(CoreStrings.Share_Started, share.Name, network.Name, share.Port));
    }

    /// <summary>Whether a connection comes from a member of the network (called from socket threads).</summary>
    private bool IsMember(NetworkId networkId, IPAddress address)
    {
        if (listenOverrideForTests is not null)
        {
            return true; // tests connect over loopback
        }

        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        uint ip = IPv4.FromIPAddress(address);
        lock (ctx.Sync)
        {
            if (!ctx.Networks.TryGetValue(networkId, out MeshNetwork? network) || network.IsJoining)
            {
                return false;
            }

            foreach (Peer peer in network.PeerArray)
            {
                if (peer.Record.VirtualIp == ip && !peer.Record.HasLeft && !network.IsRemoved(peer.Id))
                {
                    return true;
                }
            }

            return false;
        }
    }
}
