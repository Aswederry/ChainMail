using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Names;
using ChainMail.Core.Net;

namespace ChainMail.Tests;

public class NameTests
{
    private static uint Ip(string text) => IPv4.TryParse(text, out uint address) ? address : throw new FormatException(text);

    private static readonly NetworkId Lan = NetworkId.Parse("0102030405060708090a0b0c0d0e0f10");
    private static readonly NetworkId Work = NetworkId.Parse("a102030405060708090a0b0c0d0e0f10");

    private static NodeId Node(byte b)
    {
        byte[] key = new byte[64];
        key[0] = b;
        return NodeId.FromPublicKey(key);
    }

    [Theory]
    [InlineData("Alex", "alex")]
    [InlineData("Zoë's PC", "zoe-s-pc")]
    [InlineData("  --Big   Box--  ", "big-box")]
    [InlineData("Ünïcödé", "unicode")]
    [InlineData("日本", "fallback")]
    public void Labels_AreDnsSafe(string name, string label) => Assert.Equal(label, NameTable.Label(name, "fallback"));

    [Fact]
    public void Table_GivesShortNames_WhenUnique_AndNetworkNamesAlways()
    {
        NodeId alex = Node(1), sam = Node(2), sam2 = Node(3);
        NameTable table = NameTable.Build(
        [
            new NameEntry(Lan, "LAN party", alex, "Alex", Ip("10.77.0.1")),
            new NameEntry(Lan, "LAN party", sam, "Sam", Ip("10.77.0.2")),
            new NameEntry(Work, "Work", sam2, "Sam", Ip("10.88.0.2")),
        ]);

        Assert.True(table.TryResolve("ALEX.chainmail.", out uint a));
        Assert.Equal(Ip("10.77.0.1"), a);
        Assert.True(table.TryResolve("alex.lan-party.chainmail", out _));
        Assert.False(table.TryResolve("sam.chainmail", out _)); // two networks have a Sam
        Assert.True(table.TryResolve("sam.work.chainmail", out uint s));
        Assert.Equal(Ip("10.88.0.2"), s);
        Assert.Equal("alex.chainmail", table.NameOf(Lan, alex));
        Assert.Equal("sam.lan-party.chainmail", table.NameOf(Lan, sam));
    }

    [Fact]
    public void Table_TellsApartTwoMembersWithTheSameName()
    {
        NodeId one = Node(1), two = Node(2);
        NameTable table = NameTable.Build(
        [
            new NameEntry(Lan, "LAN", one, "Sam", 1),
            new NameEntry(Lan, "LAN", two, "Sam", 2),
        ]);

        string first = table.NameOf(Lan, one)!, second = table.NameOf(Lan, two)!;
        Assert.NotEqual(first, second);
        Assert.StartsWith("sam-", first);
        Assert.True(table.TryResolve(first, out uint a) && a == 1);
        Assert.True(table.TryResolve(second, out uint b) && b == 2);
    }

    [Fact]
    public void Table_NeverLetsOneMemberTakeAnothersName()
    {
        NodeId one = Node(1), two = Node(2), impostor = Node(3);
        string disambiguated = "sam-" + one.ToShortString();
        NameTable table = NameTable.Build(
        [
            new NameEntry(Lan, "LAN", one, "Sam", 1),
            new NameEntry(Lan, "LAN", two, "Sam", 2),
            new NameEntry(Lan, "LAN", impostor, disambiguated, 3),
        ]);

        // The impostor's chosen name equals Sam's disambiguated one: it resolves to nobody.
        Assert.False(table.TryResolve(disambiguated + ".chainmail", out _));
        Assert.False(table.TryResolve(disambiguated + ".lan.chainmail", out _));
        Assert.True(table.TryResolve(table.NameOf(Lan, two)!, out uint b) && b == 2);
    }

    private static byte[] Query(string name, ushort type = 1, ushort id = 0x1234)
    {
        var bytes = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (string label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(label.Select(c => (byte)c));
        }

        bytes.AddRange(new byte[] { 0, (byte)(type >> 8), (byte)type, 0, 1 });
        return bytes.ToArray();
    }

    private static (int Rcode, uint? Address) Parse(ReadOnlySpan<byte> reply, int questionLength)
    {
        int rcode = reply[3] & 0xF;
        int answers = BinaryPrimitives.ReadUInt16BigEndian(reply[6..]);
        return answers == 0 ? (rcode, null) : (rcode, BinaryPrimitives.ReadUInt32BigEndian(reply[(12 + questionLength + 12)..]));
    }

    [Fact]
    public void Server_Answers_OnlyChainmailNames()
    {
        Func<string, uint?> resolve = name => name.Equals("alex.chainmail", StringComparison.OrdinalIgnoreCase) ? Ip("10.77.0.1") : null;
        byte[] reply = new byte[512];

        byte[] q = Query("alex.chainmail");
        int length = NameServer.Answer(q, reply, resolve);
        Assert.Equal((0, (uint?)Ip("10.77.0.1")), Parse(reply.AsSpan(0, length), q.Length - 12));
        Assert.Equal(0x12, reply[0]);
        Assert.Equal(0x34, reply[1]);

        q = Query("nobody.chainmail");
        length = NameServer.Answer(q, reply, resolve);
        Assert.Equal((3, (uint?)null), Parse(reply.AsSpan(0, length), q.Length - 12));

        q = Query("example.com");
        length = NameServer.Answer(q, reply, resolve);
        Assert.Equal((5, (uint?)null), Parse(reply.AsSpan(0, length), q.Length - 12));

        q = Query("alex.chainmail", type: 28); // IPv6: the name exists, without an address of that kind
        length = NameServer.Answer(q, reply, resolve);
        Assert.Equal((0, (uint?)null), Parse(reply.AsSpan(0, length), q.Length - 12));

        Assert.Equal(0, NameServer.Answer(new byte[5], reply, resolve));
    }

    [Fact]
    public async Task Node_AnswersMembersNames_OverUdp()
    {
        using var alex = new TestNode("Alex", nameServer: new IPEndPoint(IPAddress.Loopback, 0));
        using var sam = new TestNode("Sam");
        NetworkId net = alex.Node.CreateNetwork("LAN party");
        await TestMesh.InviteAsync(alex, net, sam);
        await TestMesh.WaitUntil(() => alex.Member(net, sam) is { DnsName: "sam.chainmail" }, "Sam has a name");

        using var client = new UdpClient(AddressFamily.InterNetwork);
        await client.SendAsync(new byte[1500], alex.Node.NameServerEndpoint!); // too long for an old-style DNS buffer
        await client.SendAsync(new byte[] { 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 70, 1, 2 }, alex.Node.NameServerEndpoint!); // a broken question
        byte[] q = Query("sam.chainmail");
        await client.SendAsync(q, alex.Node.NameServerEndpoint!);
        UdpReceiveResult result;
        do
        {
            result = await client.ReceiveAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
        while (result.Buffer[0] != 0x12 || result.Buffer[1] != 0x34); // the broken question gets its own answer first
        (int rcode, uint? address) = Parse(result.Buffer, q.Length - 12);
        Assert.Equal(0, rcode);
        Assert.Equal(sam.Network(net).MyIp, IPv4.Format(address!.Value));

        Assert.Equal("alex.chainmail", alex.Network(net).MyDnsName);
    }
}
