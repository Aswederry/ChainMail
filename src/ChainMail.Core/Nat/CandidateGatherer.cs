using System.Runtime.InteropServices;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Net;
using ChainMail.Core.Transport;

namespace ChainMail.Core.Nat;

/// <summary>
/// Builds the list of addresses ("candidates") where this node can be reached: LAN addresses plus
/// the public address reported by peers or, when making/answering an invite, by STUN.
/// </summary>
internal sealed class CandidateGatherer : IDisposable
{
    private const int MaxLanCandidates = 4;
    private const int MaxStunServers = 6;
    private const long LanCacheMs = 30_000;
    private const long PublicFreshMs = 10 * 60_000;
    private const long StunReuseMs = 2 * 60_000;
    private const int StunRunTimeoutMs = 8_000;

    private readonly UdpTransport _transport;
    private readonly StunClient _stun;
    private readonly PublicAddressTracker _tracker;
    private readonly Func<IReadOnlyList<string>> _stunServers;
    private readonly Func<uint, bool> _excludeLan;
    private readonly Func<IPv4Endpoint, IReadOnlyList<IPv4Endpoint>>? _override;
    private readonly NodeLog _log;
    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _shutdownCts = new();
    private IPv4Endpoint[] _lan = [];
    private LocalNetwork[] _localNetworks = [];
    private LocalNetwork[] _homeNetworks = [];
    private bool _lanLoaded;
    private long _lanAt;
    private Task<int>? _activeStunTask;
    private int _disposed;

    public CandidateGatherer(
        UdpTransport transport,
        StunClient stun,
        PublicAddressTracker tracker,
        Func<IReadOnlyList<string>> stunServers,
        Func<uint, bool> excludeLan,
        Func<IPv4Endpoint, IReadOnlyList<IPv4Endpoint>>? candidateOverride,
        NodeLog log)
    {
        _transport = transport;
        _stun = stun;
        _tracker = tracker;
        _stunServers = stunServers;
        _excludeLan = excludeLan;
        _override = candidateOverride;
        _log = log;
    }

    /// <summary>Refreshes the cached LAN addresses if stale. Call outside the node lock: it queries the OS.</summary>
    public void RefreshLanIfStale()
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_lanLoaded && now - _lanAt < LanCacheMs)
            {
                return;
            }
        }

        ushort port = _transport.LocalEndpoint.Port;
        (List<uint> addresses, List<LocalNetwork> networks) = LocalAddresses.GetLanAddressesAndNetworks(_excludeLan, Tunnel.WintunNames.AdapterName);
        int count = Math.Min(addresses.Count, MaxLanCandidates);
        Span<IPv4Endpoint> next = stackalloc IPv4Endpoint[count];
        for (int i = 0; i < count; i++)
        {
            next[i] = new IPv4Endpoint(addresses[i], port);
        }

        lock (_gate)
        {
            if (!_lan.AsSpan().SequenceEqual(next))
            {
                _lan = count == 0 ? [] : next.ToArray();
            }

            if (!_localNetworks.AsSpan().SequenceEqual(CollectionsMarshal.AsSpan(networks)))
            {
                _localNetworks = networks.ToArray();
            }

            // The real home networks: those of the addresses kept above (no virtual or VPN adapters).
            LocalNetwork[] homes = networks.Where(n => addresses.Contains(n.Address)).ToArray();
            if (!_homeNetworks.AsSpan().SequenceEqual(homes))
            {
                _homeNetworks = homes;
            }

            _lanAt = now;
            _lanLoaded = true;
        }
    }

    /// <summary>Every local network, as of the last refresh (at most 30 seconds old). Never blocks.</summary>
    public IReadOnlyList<LocalNetwork> LocalNetworks => Volatile.Read(ref _localNetworks);

    /// <summary>The home networks this PC is on (not virtual adapters or VPNs), as of the last refresh. Never blocks.</summary>
    public IReadOnlyList<LocalNetwork> HomeNetworks => Volatile.Read(ref _homeNetworks);

    /// <summary>Current candidates from cached data only (never blocks on the network).</summary>
    public IPv4Endpoint[] GetCurrent()
    {
        if (_override is not null)
        {
            IReadOnlyList<IPv4Endpoint> overridden = _override(_transport.LocalEndpoint);
            return overridden as IPv4Endpoint[] ?? overridden.ToArray();
        }

        IPv4Endpoint[] lan;
        lock (_gate)
        {
            lan = _lan;
        }

        IPv4Endpoint[] fresh = _tracker.GetFresh(PublicFreshMs);
        if (fresh.Length == 0 && lan.Length <= Protocol.MemberRecord.MaxCandidates)
        {
            return lan;
        }

        if (lan.Length == 0 && fresh.Length <= Protocol.MemberRecord.MaxCandidates)
        {
            return fresh;
        }

        Span<IPv4Endpoint> combined = stackalloc IPv4Endpoint[Protocol.MemberRecord.MaxCandidates];
        int count = 0;
        AppendUnique(combined, ref count, fresh);
        AppendUnique(combined, ref count, lan);
        return count == 0 ? [] : combined[..count].ToArray();
    }

    private static void AppendUnique(Span<IPv4Endpoint> destination, ref int count, ReadOnlySpan<IPv4Endpoint> source)
    {
        for (int i = 0; i < source.Length && count < destination.Length; i++)
        {
            IPv4Endpoint ep = source[i];
            bool exists = false;
            for (int j = 0; j < count; j++)
            {
                if (destination[j] == ep)
                {
                    exists = true;
                    break;
                }
            }

            if (!exists)
            {
                destination[count++] = ep;
            }
        }
    }

    /// <summary>Candidates for an invite or reply code. Queries STUN unless a fresh STUN result is already cached.</summary>
    public async Task<IPv4Endpoint[]> GatherForInviteAsync(CancellationToken cancellationToken)
    {
        if (_override is not null)
        {
            return GetCurrent();
        }

        RefreshLanIfStale();
        if (!_tracker.HasFreshStun(StunReuseMs))
        {
            await QueryStunAsync(cancellationToken).ConfigureAwait(false);
        }

        return GetCurrent();
    }

    /// <summary>Fire-and-forget STUN refresh, used to keep the router's mapping alive while an invite is pending.</summary>
    public void RefreshStunInBackground()
    {
        if (_override is not null || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationToken token;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            token = _shutdownCts.Token;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await QueryStunAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                _log.Debug($"Background STUN refresh failed: {ex.Message}");
            }
        });
    }

    /// <summary>Runs a STUN query across configured servers, sharing any already in-flight query.</summary>
    public Task<int> QueryStunAsync(CancellationToken cancellationToken)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return Task.FromResult(0);
        }

        Task<int> task;
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return Task.FromResult(0);
            }

            if (_activeStunTask is { IsCompleted: false } existing)
            {
                task = existing;
            }
            else
            {
                task = RunStunQueryAsync(_shutdownCts.Token);
                _activeStunTask = task;
            }
        }

        return cancellationToken.CanBeCanceled ? task.WaitAsync(cancellationToken) : task;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        lock (_gate)
        {
            _shutdownCts.Cancel();
            _shutdownCts.Dispose();
        }
    }

    private async Task<int> RunStunQueryAsync(CancellationToken shutdownToken)
    {
        using var runCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        runCts.CancelAfter(StunRunTimeoutMs);
        CancellationToken ct = runCts.Token;

        List<string> servers = CollectUniqueStunServers(_stunServers());
        if (servers.Count == 0)
        {
            _log.Warn("No STUN servers configured: invites will only contain LAN addresses.");
            return 0;
        }

        var queries = new Task<IPv4Endpoint?>[servers.Count];
        for (int i = 0; i < servers.Count; i++)
        {
            queries[i] = QuerySingleStunServerAsync(servers[i], ct);
        }

        IPv4Endpoint?[] results = await Task.WhenAll(queries).ConfigureAwait(false);
        return LogAndCountStunResults(results, shutdownToken.IsCancellationRequested);
    }

    private async Task<IPv4Endpoint?> QuerySingleStunServerAsync(string server, CancellationToken ct)
    {
        try
        {
            IPv4Endpoint? endpoint = await StunClient.ResolveAsync(server, ct).ConfigureAwait(false);
            if (endpoint is null)
            {
                return null;
            }

            IPv4Endpoint? mapped = await _stun.QueryAsync(endpoint.Value, ct).ConfigureAwait(false);
            if (mapped is { } m)
            {
                _tracker.Report(m, "stun:" + server, PublicAddressSource.Stun);
            }

            return mapped;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
    }

    private static List<string> CollectUniqueStunServers(IReadOnlyList<string> raw)
    {
        var servers = new List<string>(Math.Min(raw.Count, MaxStunServers));
        for (int i = 0; i < raw.Count && servers.Count < MaxStunServers; i++)
        {
            string trimmed = raw[i]?.Trim() ?? "";
            if (trimmed.Length == 0)
            {
                continue;
            }

            bool duplicate = false;
            for (int j = 0; j < servers.Count; j++)
            {
                if (string.Equals(servers[j], trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    duplicate = true;
                    break;
                }
            }

            if (!duplicate)
            {
                servers.Add(trimmed);
            }
        }

        return servers;
    }

    private int LogAndCountStunResults(IPv4Endpoint?[] results, bool shuttingDown)
    {
        Span<IPv4Endpoint> found = stackalloc IPv4Endpoint[Math.Min(results.Length, MaxStunServers)];
        int count = 0;
        for (int i = 0; i < results.Length && count < found.Length; i++)
        {
            if (results[i] is not { } ep)
            {
                continue;
            }

            bool exists = false;
            for (int j = 0; j < count; j++)
            {
                if (found[j] == ep)
                {
                    exists = true;
                    break;
                }
            }

            if (!exists)
            {
                found[count++] = ep;
            }
        }

        if (count == 0)
        {
            if (!shuttingDown)
            {
                _log.Warn("STUN: no server answered, so this PC's public address is unknown.");
            }
        }
        else if (count > 1 && AllSameAddress(found[..count]))
        {
            _log.Warn($"STUN: your router gives each destination a different port ({string.Join(", ", found[..count].ToArray())}). Direct connections may fail and traffic may need a relay through another member.");
        }
        else
        {
            _log.Debug($"STUN: public address {found[0]}");
        }

        return count;
    }

    private static bool AllSameAddress(ReadOnlySpan<IPv4Endpoint> endpoints)
    {
        uint first = endpoints[0].Address;
        for (int i = 1; i < endpoints.Length; i++)
        {
            if (endpoints[i].Address != first)
            {
                return false;
            }
        }

        return true;
    }
}
