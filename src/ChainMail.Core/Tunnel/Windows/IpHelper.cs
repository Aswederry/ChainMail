using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace ChainMail.Core.Tunnel.Windows;

/// <summary>
/// IP Helper API calls that configure our adapter: assign its addresses, MTU, metric, and GUID lookup.
/// Struct layouts mirror the x64 Windows SDK definitions.
/// </summary>
internal static unsafe partial class IpHelper
{
    private const ushort AfInet = 2;
    private const int IpDadStatePreferred = 4;
    private const int ErrorObjectAlreadyExists = 5010;
    private const int ErrorNotFound = 1168;

    /// <summary>MIB_UNICASTIPADDRESS_ROW (80 bytes).</summary>
    [StructLayout(LayoutKind.Explicit, Size = 80)]
    private struct MibUnicastIpAddressRow
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(2)] public ushort Port;
        [FieldOffset(4)] public uint Address;
        [FieldOffset(32)] public ulong InterfaceLuid;
        [FieldOffset(40)] public uint InterfaceIndex;
        [FieldOffset(44)] public int PrefixOrigin;
        [FieldOffset(48)] public int SuffixOrigin;
        [FieldOffset(52)] public uint ValidLifetime;
        [FieldOffset(56)] public uint PreferredLifetime;
        [FieldOffset(60)] public byte OnLinkPrefixLength;
        [FieldOffset(61)] public byte SkipAsSource;
        [FieldOffset(64)] public int DadState;
        [FieldOffset(68)] public uint ScopeId;
        [FieldOffset(72)] public long CreationTimeStamp;
    }

    /// <summary>MIB_IPINTERFACE_ROW (168 bytes); only the fields we touch are named.</summary>
    [StructLayout(LayoutKind.Explicit, Size = 168)]
    private struct MibIpInterfaceRow
    {
        [FieldOffset(0)] public ushort Family;
        [FieldOffset(8)] public ulong InterfaceLuid;
        [FieldOffset(16)] public uint InterfaceIndex;
        [FieldOffset(44)] public byte UseAutomaticMetric;
        [FieldOffset(144)] public uint SitePrefixLength;
        [FieldOffset(148)] public uint Metric;
        [FieldOffset(152)] public uint NlMtu;
    }

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void InitializeUnicastIpAddressEntry(MibUnicastIpAddressRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CreateUnicastIpAddressEntry(MibUnicastIpAddressRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int DeleteUnicastIpAddressEntry(MibUnicastIpAddressRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void InitializeIpInterfaceEntry(MibIpInterfaceRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetIpInterfaceEntry(MibIpInterfaceRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int SetIpInterfaceEntry(MibIpInterfaceRow* row);

    [LibraryImport("iphlpapi.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ConvertInterfaceLuidToGuid(ulong* interfaceLuid, Guid* interfaceGuid);

    /// <summary>Converts an interface LUID to its interface GUID.</summary>
    public static bool TryGetInterfaceGuid(ulong luid, out Guid guid)
    {
        Guid result = default;
        int error = ConvertInterfaceLuidToGuid(&luid, &result);
        guid = result;
        return error == 0;
    }

    /// <summary>Adds an IPv4 address with an on-link route for its prefix. Returns a Win32 error code (0 = ok).</summary>
    public static int AddAddress(ulong luid, uint address, byte prefixLength)
    {
        MibUnicastIpAddressRow row = MakeRow(luid, address, prefixLength);
        int error = CreateUnicastIpAddressEntry(&row);
        return error == ErrorObjectAlreadyExists ? 0 : error;
    }

    public static int RemoveAddress(ulong luid, uint address, byte prefixLength)
    {
        MibUnicastIpAddressRow row = MakeRow(luid, address, prefixLength);
        int error = DeleteUnicastIpAddressEntry(&row);
        return error == ErrorNotFound ? 0 : error;
    }

    /// <summary>Sets the IPv4 MTU and, when given, a fixed interface metric (lower = preferred).</summary>
    public static int ConfigureInterface(ulong luid, uint mtu, uint? metric)
    {
        MibIpInterfaceRow row;
        InitializeIpInterfaceEntry(&row);
        row.Family = AfInet;
        row.InterfaceLuid = luid;
        int error = GetIpInterfaceEntry(&row);
        if (error != 0)
        {
            return error;
        }

        if (metric is uint m)
        {
            row.UseAutomaticMetric = 0;
            row.Metric = m;
        }

        row.NlMtu = mtu;
        row.SitePrefixLength = 0; // Must be zero for IPv4 or SetIpInterfaceEntry rejects the row.
        return SetIpInterfaceEntry(&row);
    }

    private static MibUnicastIpAddressRow MakeRow(ulong luid, uint address, byte prefixLength)
    {
        MibUnicastIpAddressRow row;
        InitializeUnicastIpAddressEntry(&row);
        row.Family = AfInet;
        row.Address = BinaryPrimitives.ReverseEndianness(address); // stored in network byte order
        row.InterfaceLuid = luid;
        row.OnLinkPrefixLength = prefixLength;
        row.DadState = IpDadStatePreferred;
        row.ValidLifetime = uint.MaxValue;
        row.PreferredLifetime = uint.MaxValue;
        return row;
    }
}
