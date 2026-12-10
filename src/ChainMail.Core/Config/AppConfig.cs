using System.Text.Json.Serialization;

namespace ChainMail.Core.Config;

/// <summary>Everything ChainMail remembers between runs. Secrets are plain base64 in memory and DPAPI-protected on disk.</summary>
public sealed class AppConfig
{
    public const int DefaultUdpPort = 37373;

    private string _displayName = Environment.MachineName;
    private List<string> _stunServers = ["stun.cloudflare.com:3478", "stun.l.google.com:19302"];
    private List<NetworkConfig> _networks = [];

    public string DisplayName
    {
        get => _displayName;
        set => _displayName = value ?? "";
    }

    /// <summary>The node's static private key (base64). Protected on disk.</summary>
    public string? IdentityPrivateKey { get; set; }

    public string? IdentityPublicKey { get; set; }

    /// <summary>Fixed local UDP port. Keeping it fixed lets peers find us again after a restart.</summary>
    public int UdpPort { get; set; } = DefaultUdpPort;

    /// <summary>Used only to learn this PC's public address when making or answering an invite.</summary>
    public List<string> StunServers
    {
        get => _stunServers;
        set => _stunServers = value ?? [];
    }

    public bool PreferAdapterForBroadcast { get; set; } = true;

    private List<string> _lastPublicEndpoints = [];

    /// <summary>
    /// The public address(es) this computer was last seen at, kept advertised after a restart until a new
    /// one is known, so that members can still find it. Ignored once <see cref="LastPublicAt"/> is a day old.
    /// </summary>
    public List<string> LastPublicEndpoints
    {
        get => _lastPublicEndpoints;
        set => _lastPublicEndpoints = value ?? [];
    }

    public DateTimeOffset? LastPublicAt { get; set; }

    public bool MarkAdapterPrivate { get; set; } = true;

    public List<NetworkConfig> Networks
    {
        get => _networks;
        set => _networks = value ?? [];
    }

    internal void Normalize()
    {
        _stunServers.RemoveAll(static s => s is null);
        _lastPublicEndpoints.RemoveAll(static s => s is null);
        _networks.RemoveAll(static n => n is null);
        foreach (NetworkConfig network in _networks)
        {
            network.Normalize();
        }
    }
}

public sealed class NetworkConfig
{
    private string _id = "";
    private string _name = "";
    private string _psk = "";
    private string _subnet = "";
    private string _myIp = "";
    private List<MemberConfig> _members = [];

    public string Id
    {
        get => _id;
        set => _id = value ?? "";
    }

    public string Name
    {
        get => _name;
        set => _name = value ?? "";
    }

    /// <summary>The network key (base64). Protected on disk.</summary>
    public string Psk
    {
        get => _psk;
        set => _psk = value ?? "";
    }

    public string Subnet
    {
        get => _subnet;
        set => _subnet = value ?? "";
    }

    public string MyIp
    {
        get => _myIp;
        set => _myIp = value ?? "";
    }

    public ulong SelfVersion { get; set; }

    /// <summary>Switched off by the user: kept, but not connected.</summary>
    public bool Off { get; set; }

    private List<string> _policies = [];
    private List<ShareConfig> _shares = [];

    /// <summary>Devices this computer shares with the network.</summary>
    public List<ShareConfig> Shares
    {
        get => _shares;
        set => _shares = value ?? [];
    }
    private List<string> _oldKeys = [];
    private List<string> _oldKeyMembers = [];

    /// <summary>Earlier network keys (base64, newest first), for members who missed a key change. Protected on disk.</summary>
    public List<string> OldKeys
    {
        get => _oldKeys;
        set => _oldKeys = value ?? [];
    }

    /// <summary>Ids of members who may still connect with an earlier key.</summary>
    public List<string> OldKeyMembers
    {
        get => _oldKeyMembers;
        set => _oldKeyMembers = value ?? [];
    }

    /// <summary>The network's policies (base64, signed), oldest first. Absent for networks from before 0.4.</summary>
    public List<string> Policies
    {
        get => _policies;
        set => _policies = value ?? [];
    }

    public List<MemberConfig> Members
    {
        get => _members;
        set => _members = value ?? [];
    }

    internal void Normalize()
    {
        // A hand-edited or damaged file may hold nulls (JSON "null") in any list.
        _members.RemoveAll(static m => m is null);
        _policies.RemoveAll(static p => p is null);
        _oldKeys.RemoveAll(static k => k is null);
        _oldKeyMembers.RemoveAll(static m => m is null);
        _shares.RemoveAll(static s => s is null);
        foreach (MemberConfig member in _members)
        {
            member.Normalize();
        }
    }
}

/// <summary>A shared device: members reach Device:DevicePort through this computer's address at Port.</summary>
public sealed class ShareConfig
{
    private string _name = "";
    private string _device = "";

    public uint Id { get; set; }

    public string Name
    {
        get => _name;
        set => _name = value ?? "";
    }

    public string Device
    {
        get => _device;
        set => _device = value ?? "";
    }

    public int DevicePort { get; set; }

    public int Port { get; set; }

    public bool Tcp { get; set; }

    public bool Udp { get; set; }
}

public sealed class MemberConfig
{
    private string _id = "";
    private string _staticKey = "";
    private string _name = "";
    private string _ip = "";
    private List<string> _endpoints = [];
    private List<string> _recent = [];

    public string Id
    {
        get => _id;
        set => _id = value ?? "";
    }

    public string StaticKey
    {
        get => _staticKey;
        set => _staticKey = value ?? "";
    }

    public string Name
    {
        get => _name;
        set => _name = value ?? "";
    }

    public string Ip
    {
        get => _ip;
        set => _ip = value ?? "";
    }

    public ulong Version { get; set; }
    public bool Left { get; set; }
    public string? Signature { get; set; }

    /// <summary>
    /// The addresses in the member's record. For a signed record they must stay exactly as signed, so that
    /// the stored signature still verifies.
    /// </summary>
    public List<string> Endpoints
    {
        get => _endpoints;
        set => _endpoints = value ?? [];
    }

    /// <summary>
    /// Addresses this computer last reached the member at that aren't in its record (such as the one a
    /// session actually ran over), tried as well when reconnecting after a restart.
    /// </summary>
    public List<string> Recent
    {
        get => _recent;
        set => _recent = value ?? [];
    }

    internal void Normalize()
    {
        _endpoints.RemoveAll(static e => e is null);
        _recent.RemoveAll(static e => e is null);
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AppConfig))]
internal sealed partial class ConfigJsonContext : JsonSerializerContext;
