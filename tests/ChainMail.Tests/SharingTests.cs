using System.Net;
using System.Net.Sockets;
using System.Text;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Sharing;

namespace ChainMail.Tests;

public class SharingTests
{
    private static int FreePort(SocketType type)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, type, type == SocketType.Stream ? ProtocolType.Tcp : ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        return ((IPEndPoint)socket.LocalEndPoint!).Port;
    }

    private static (TcpListener Listener, int Port) TcpEcho()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = Task.Run(async () =>
        {
            while (true)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync();
                }
                catch (Exception)
                {
                    return;
                }

                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        NetworkStream stream = client.GetStream();
                        byte[] buffer = new byte[1024];
                        int read;
                        while ((read = await stream.ReadAsync(buffer)) > 0)
                        {
                            await stream.WriteAsync(buffer.AsMemory(0, read));
                        }
                    }
                });
            }
        });
        return (listener, ((IPEndPoint)listener.LocalEndpoint).Port);
    }

    private static (UdpClient Server, int Port) UdpEcho()
    {
        var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        _ = Task.Run(async () =>
        {
            while (true)
            {
                try
                {
                    UdpReceiveResult packet = await server.ReceiveAsync();
                    await server.SendAsync(packet.Buffer, packet.RemoteEndPoint);
                }
                catch (Exception)
                {
                    return;
                }
            }
        });
        return (server, ((IPEndPoint)server.Client.LocalEndPoint!).Port);
    }

    [Fact]
    public async Task SharedDevice_IsListedForMembers_AndForwardsTcpAndUdp()
    {
        (TcpListener tcpEcho, int tcpDevicePort) = TcpEcho();
        (UdpClient udpEcho, int udpDevicePort) = UdpEcho();
        using (tcpEcho.Server)
        using (udpEcho)
        {
            using var alex = new TestNode("Alex", shareListen: IPAddress.Loopback);
            using var sam = new TestNode("Sam");
            NetworkId net = alex.Node.CreateNetwork("LAN party");
            await TestMesh.InviteAsync(alex, net, sam);
            await TestMesh.WaitUntil(() => alex.IsConnectedTo(net, sam), "connected");

            int tcpPort = FreePort(SocketType.Stream);
            int udpPort = FreePort(SocketType.Dgram);
            alex.Node.ShareDevice(net, "Echo server", "127.0.0.1", tcpDevicePort, tcpPort, ShareProtocols.Tcp);
            alex.Node.ShareDevice(net, "Game", "127.0.0.1", udpDevicePort, udpPort, ShareProtocols.Udp);

            await TestMesh.WaitUntil(() => sam.Network(net).Devices.Count == 2, "Sam sees both devices");
            DeviceSnapshot echo = sam.Network(net).Devices.Single(d => d.Name == "Echo server");
            Assert.Equal(tcpPort, echo.Port);
            Assert.Equal(ShareProtocols.Tcp, echo.Protocols);
            Assert.False(echo.Mine);
            Assert.True(echo.Available);
            Assert.Equal("alex.chainmail", echo.OwnerAddress);
            Assert.Null(echo.Device); // where the device really is stays with Alex
            DeviceSnapshot mine = alex.Network(net).Devices.Single(d => d.Name == "Echo server");
            Assert.True(mine.Mine);
            Assert.Equal($"127.0.0.1:{tcpDevicePort}", mine.Device);
            Assert.Null(mine.Problem);

            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, tcpPort);
                NetworkStream stream = client.GetStream();
                await stream.WriteAsync(Encoding.UTF8.GetBytes("hello over tcp"));
                byte[] reply = new byte[64];
                int read = await stream.ReadAsync(reply).AsTask().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal("hello over tcp", Encoding.UTF8.GetString(reply, 0, read));
            }

            using (var client = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            {
                await client.SendAsync(Encoding.UTF8.GetBytes("hello over udp"), new IPEndPoint(IPAddress.Loopback, udpPort));
                UdpReceiveResult reply = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
                Assert.Equal("hello over udp", Encoding.UTF8.GetString(reply.Buffer));
            }

            alex.Node.StopSharing(net, mine.Id);
            await TestMesh.WaitUntil(() => sam.Network(net).Devices.Count == 1, "Sam sees the share go");
        }
    }

    [Fact]
    public void BadShares_AreRefused()
    {
        using var alex = new TestNode("Alex", shareListen: IPAddress.Loopback);
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        string myIp = alex.Network(net).MyIp;

        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, " ", "192.168.1.20", 80, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "NAS", "not an address", 80, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "NAS", "224.0.0.1", 80, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "Cloud", "169.254.169.254", 80, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "Names", "127.77.77.77", 53, 5353, ShareProtocols.Udp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "Zero", "0.1.2.3", 80, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "NAS", "192.168.1.20", 0, 8080, ShareProtocols.Tcp));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "NAS", "192.168.1.20", 80, 8080, ShareProtocols.None));
        Assert.Throws<ArgumentException>(() => alex.Node.ShareDevice(net, "Me", myIp, 80, 8080, ShareProtocols.Tcp));

        alex.Node.ShareDevice(net, "NAS", "192.168.1.20", 80, 8080, ShareProtocols.Tcp);
        Assert.Throws<InvalidOperationException>(() => alex.Node.ShareDevice(net, "Other", "192.168.1.21", 80, 8080, ShareProtocols.Both));
        alex.Node.ShareDevice(net, "Other", "192.168.1.21", 80, 8080, ShareProtocols.Udp); // same port, other protocol
    }

    [Fact]
    public void Shares_AreKept_AfterARestart()
    {
        var alex = new TestNode("Alex", shareListen: IPAddress.Loopback);
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        alex.Node.ShareDevice(net, "NAS", "192.168.1.20", 445, 4450, ShareProtocols.Tcp);
        alex.Dispose();

        using var restarted = new TestNode("Alex", alex.Store, shareListen: IPAddress.Loopback);
        DeviceSnapshot share = Assert.Single(restarted.Network(net).Devices);
        Assert.Equal("NAS", share.Name);
        Assert.Equal(4450, share.Port);
        Assert.Equal("192.168.1.20:445", share.Device);
    }
}
