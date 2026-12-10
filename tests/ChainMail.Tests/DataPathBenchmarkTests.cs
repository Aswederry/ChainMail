using System.Diagnostics;
using ChainMail.Core.Model;

namespace ChainMail.Tests;

/// <summary>
/// The packet path between members: encrypt, send over UDP, receive, decrypt, check, deliver. Guards the
/// rule that forwarding a packet allocates nothing, and reports how fast packets go through on loopback.
/// </summary>
public class DataPathBenchmarkTests
{
    /// <summary>A full-size packet for ChainMail's adapter (MTU 1280).</summary>
    private const int FullPacket = 1280;

    [Fact]
    public async Task SendingAPacket_AllocatesNothing()
    {
        (TestNode alex, TestNode sam, NetworkId net) = await ConnectedPairAsync();
        using (alex)
        using (sam)
        {
            byte[] packet = TestMesh.UdpPacket(alex.MyIp(net), sam.MyIp(net), 25565, new byte[FullPacket - 28]);
            int received = 0;
            sam.Node.DataPlane.InboundObserver = _ => Interlocked.Increment(ref received);

            for (int i = 0; i < 1000; i++)
            {
                alex.Node.DataPlane.OnOutboundPacket(packet); // first use creates per-thread buffers
            }

            long before = GC.GetAllocatedBytesForCurrentThread();
            for (int i = 0; i < 10_000; i++)
            {
                alex.Node.DataPlane.OnOutboundPacket(packet);
            }

            // Any allocation per packet would be at least 24 bytes each, 240 KB in all. The runtime may allocate a
            // little once while it optimizes code mid-loop, which isn't the packet path's doing.
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.True(allocated < 10_000, $"Sending 10,000 packets allocated {allocated} bytes.");
            await TestMesh.WaitUntil(() => Volatile.Read(ref received) > 0, "packets arrived");
        }
    }

    [Fact]
    public async Task Throughput_FullSizePackets()
    {
        (TestNode alex, TestNode sam, NetworkId net) = await ConnectedPairAsync();
        using (alex)
        using (sam)
        {
            byte[] packet = TestMesh.UdpPacket(alex.MyIp(net), sam.MyIp(net), 25565, new byte[FullPacket - 28]);
            int received = 0;
            sam.Node.DataPlane.InboundObserver = _ => Interlocked.Increment(ref received);

            // Keeps at most a window of packets in flight, as TCP would, so the receive buffer never overflows
            // and the figure is what the whole path sustains.
            const int Total = 40_000;
            const int Window = 256;
            var clock = Stopwatch.StartNew();
            int sent = 0;
            while (sent < Total)
            {
                while (sent - Volatile.Read(ref received) >= Window)
                {
                    if (clock.Elapsed > TimeSpan.FromSeconds(30))
                    {
                        Assert.Fail($"Stalled: {Volatile.Read(ref received)} of {sent} packets arrived.");
                    }

                    Thread.SpinWait(50);
                }

                alex.Node.DataPlane.OnOutboundPacket(packet);
                sent++;
            }

            await TestMesh.WaitUntil(() => Volatile.Read(ref received) >= Total * 99 / 100, "packets arrived", 30_000);
            clock.Stop();

            double seconds = clock.Elapsed.TotalSeconds;
            double megabitsPerSecond = Volatile.Read(ref received) * (double)FullPacket * 8 / seconds / 1_000_000;
            TestContext.Current.TestOutputHelper?.WriteLine(
                $"Data path on loopback: {Total / seconds:N0} packets/s, {megabitsPerSecond:N0} Mbit/s of full-size packets.");

            // Far below what any machine does; catches a path that became drastically slower.
            Assert.True(megabitsPerSecond > 100, $"Only {megabitsPerSecond:N0} Mbit/s.");
        }
    }

    private static async Task<(TestNode, TestNode, NetworkId)> ConnectedPairAsync()
    {
        var alex = new TestNode("Alex");
        var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(
            () => alex.IsConnectedTo(net, sam) && sam.IsConnectedTo(net, alex) &&
                  alex.MyIp(net) != 0 && sam.MyIp(net) != 0 &&
                  alex.Member(net, sam) is { VirtualIp.Length: > 0 } && sam.Member(net, alex) is { VirtualIp.Length: > 0 },
            "Alex and Sam connected");
        return (alex, sam, net);
    }
}
