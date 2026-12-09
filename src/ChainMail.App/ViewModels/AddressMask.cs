using ChainMail.App.Resources;
using System.Text.RegularExpressions;
using ChainMail.Core.Net;

namespace ChainMail.App.ViewModels;

/// <summary>Hides public IPv4 addresses (and their ports) in text shown on screen. LAN and ChainMail addresses stay visible.</summary>
internal static partial class AddressMask
{
    public static string Hidden => Strings.Log_HiddenAddress;

    public static string Mask(string text)
    {
        if (!text.Contains('.'))
        {
            return text;
        }

        return Ipv4Pattern().Replace(text, static match =>
            IPv4.TryParse(match.Groups["ip"].ValueSpan, out uint address) && IsPublicUnicast(address)
                ? Hidden
                : match.Value);
    }

    // 0.x.x.x never belongs to a host (and keeps version numbers like 0.1.0.0 readable); 224+ is multicast/reserved.
    private static bool IsPublicUnicast(uint address) => !IPv4.IsPrivate(address) && (address >> 24) is > 0 and < 224;

    [GeneratedRegex(@"(?<![\d.])(?<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\d{1,5})?(?![\d.])")]
    private static partial Regex Ipv4Pattern();
}
