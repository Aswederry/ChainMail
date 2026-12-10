using ChainMail.Core.Diagnostics;

namespace ChainMail.Tests;

public class RedactorTests
{
    [Fact]
    public void RemovesNames_AddressesIdsAndCodes()
    {
        var redactor = new Redactor("aswin");
        redactor.AddName("Sam", "Member 1");
        redactor.AddName("LAN party", "Network 1");
        redactor.AddName("Sam Jr", "Member 2");

        string text = "Sam Jr and Sam joined “LAN party” from 81.2.69.160:41000 via 192.168.1.20:37373 (10.70.1.2), " +
                      "id 3f9a2c4b11d0e7a6, sam.lan-party.chainmail, code CMC1-AbC_d-123, log in C:\\Users\\aswin\\AppData. Samuel stays.";
        string result = redactor.Apply(text);

        Assert.Equal(
            "Member 2 and Member 1 joined “Network 1” from [public address]:41000 via 192.168.1.20:37373 (10.70.1.2), " +
            "id [id], [name].chainmail, code [code], log in C:\\Users\\[user]\\AppData. Samuel stays.",
            result);
    }

    [Fact]
    public void KeepsVersionsAndShortNumbers()
    {
        var redactor = new Redactor();
        Assert.Equal("ChainMail 0.6.0, protocol 4, port 37373, 34 ms", redactor.Apply("ChainMail 0.6.0, protocol 4, port 37373, 34 ms"));
    }
}
