using ChainMail.Core.Mesh;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;

namespace ChainMail.Tests;

public class AddressRangeTests
{
    private static uint Ip(string text) => IPv4.TryParse(text, out uint address) ? address : throw new FormatException(text);

    private static LocalNetwork Local(string address, int prefix) => new(Ip(address), prefix, "Ethernet");

    [Theory]
    [InlineData("10.5.3.2", 24, "10.5.0.0", true, true)]       // home router on 10.5.3.x: inside the range
    [InlineData("10.5.0.7", 16, "10.5.0.0", true, true)]       // the same /16
    [InlineData("10.200.1.1", 8, "10.5.0.0", true, false)]     // company 10.0.0.0/8: the range lies within it
    [InlineData("10.6.0.1", 16, "10.5.0.0", false, false)]     // next /16 over
    [InlineData("192.168.1.10", 24, "10.5.0.0", false, false)]
    [InlineData("10.5.9.9", 32, "10.5.0.0", true, true)]       // a VPN's single address
    public void LocalNetwork_OverlapAndInside(string address, int prefix, string range, bool overlaps, bool inside)
    {
        LocalNetwork local = Local(address, prefix);
        Assert.Equal(overlaps, local.Overlaps(Ip(range), 16));
        Assert.Equal(inside, local.IsInside(Ip(range), 16));
    }

    [Fact]
    public void LocalNetwork_PrintsItsRange() =>
        Assert.Equal("10.20.0.0/14", Local("10.21.4.5", 14).ToString());

    [Fact]
    public void PickSubnet_AvoidsOverlappingLocalNetworks()
    {
        LocalNetwork[] locals = [Local("10.64.1.1", 10), Local("10.130.0.5", 16)]; // 10.64-127 and 10.130
        for (int i = 0; i < 200; i++)
        {
            uint subnet = AddressAllocator.PickSubnet([], locals);
            Assert.DoesNotContain(locals, l => l.Overlaps(subnet, 16));
        }
    }

    [Fact]
    public void PickSubnet_UnderACompanyWideNetwork_StillFindsARange()
    {
        LocalNetwork[] locals = [Local("10.70.0.9", 8), Local("10.100.3.4", 24)];
        for (int i = 0; i < 50; i++)
        {
            uint subnet = AddressAllocator.PickSubnet([], locals);
            Assert.DoesNotContain(locals, l => l.IsInside(subnet, 16));
        }
    }
}
