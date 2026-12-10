using System.Net;
using ChainMail.Core.Config;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Net;
using ChainMail.Core.Tunnel;

namespace ChainMail.Core.Mesh;

/// <summary>All the timers of the mesh in one place (tests shorten some of them).</summary>
public sealed class MeshTimings
{
    public int TickMs { get; init; } = 250;
    public int PingIntervalMs { get; init; } = 10_000;

    /// <summary>
    /// A connected peer that sends no Hello this long is a ChainMail 0.1 node. Longer than two ping
    /// intervals, since lost Hellos are resent with each Ping.
    /// </summary>
    public int HelloTimeoutMs { get; init; } = 25_000;
    public int SessionTimeoutMs { get; init; } = 35_000;
    public int DirectPathTimeoutMs { get; init; } = 25_000;

    /// <summary>A member counts as being played with (data sent to it) for this long after the last packet.</summary>
    public int ActiveSendWindowMs { get; init; } = 2_000;

    /// <summary>While playing, nothing heard back for this long starts a ping every <see cref="ActivePingIntervalMs"/>.</summary>
    public int ActiveSilenceMs { get; init; } = 1_500;

    public int ActivePingIntervalMs { get; init; } = 1_000;

    /// <summary>While playing, a direct path silent this long counts as broken and a relay is used.</summary>
    public int ActiveDirectTimeoutMs { get; init; } = 6_000;
    public int HandshakeRetryFastMs { get; init; } = 2_000;
    public int HandshakeFastAttempts { get; init; } = 15;
    public int HandshakeRetrySlowMs { get; init; } = 15_000;
    public int PendingHandshakeLifetimeMs { get; init; } = 15_000;
    public int InitiateGraceMs { get; init; } = 8_000;
    public int RekeyAfterMs { get; init; } = 120_000;
    public int RejectAfterMs { get; init; } = 180_000;
    public int GossipIntervalMs { get; init; } = 15_000;
    public int NeighborsIntervalMs { get; init; } = 10_000;
    public int ProbeFastIntervalMs { get; init; } = 5_000;
    public int ProbeFastRounds { get; init; } = 12;
    public int ProbeSlowIntervalMs { get; init; } = 30_000;
    public TimeSpan InviteLifetime { get; init; } = TimeSpan.FromMinutes(30);
    public int JoinRetryMs { get; init; } = 1_000;
    public int InvitePunchIntervalMs { get; init; } = 500;
    public int InvitePunchDurationMs { get; init; } = 120_000;
    public int StunKeepaliveMs { get; init; } = 25_000;

    /// <summary>How long a member who used a reconnect code keeps punching toward its sender.</summary>
    public int ReconnectPunchDurationMs { get; init; } = 300_000;
    public int WelcomeRetryMs { get; init; } = 1_000;
    public int WelcomeMaxAttempts { get; init; } = 30;
    public int CandidateRefreshMs { get; init; } = 30_000;
    public int SaveDebounceMs { get; init; } = 2_000;
}

public sealed class MeshNodeOptions
{
    public required IConfigStore Store { get; init; }

    /// <summary>The virtual adapter, or null to run without one (control plane only).</summary>
    public ITunnelDevice? Tunnel { get; init; }

    public IPAddress BindAddress { get; init; } = IPAddress.Any;

    /// <summary>Overrides the configured UDP port (0 = random).</summary>
    public int? UdpPortOverride { get; init; }

    /// <summary>Test hook: replaces candidate discovery. Receives the bound local endpoint.</summary>
    public Func<IPv4Endpoint, IReadOnlyList<IPv4Endpoint>>? CandidateOverride { get; init; }

    public MeshTimings Timings { get; init; } = new();

    /// <summary>Where to answer .chainmail names (see <see cref="Names.NameServer.DefaultEndpoint"/>); null for none.</summary>
    public System.Net.IPEndPoint? NameServerEndpoint { get; init; }

    /// <summary>Whether to tell Windows to send .chainmail lookups to the name server (needs administrator rights).</summary>
    public bool InstallNameRule { get; init; }

    /// <summary>Tests: shared devices listen here instead of on the virtual adapter, and admit anyone.</summary>
    internal System.Net.IPAddress? ShareListenAddressForTests { get; init; }

    public NodeLog Log { get; init; } = NodeLog.Default;
}

/// <summary>User-editable settings.</summary>
public sealed record NodeSettings(
    string DisplayName,
    int UdpPort,
    IReadOnlyList<string> StunServers,
    bool PreferAdapterForBroadcast,
    bool MarkAdapterPrivate);
