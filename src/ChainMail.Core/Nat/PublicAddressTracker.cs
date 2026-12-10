using ChainMail.Core.Net;

namespace ChainMail.Core.Nat;

/// <summary>Origin of an observed public endpoint report.</summary>
public enum PublicAddressSource
{
    Peer = 0,
    Stun = 1,
}

/// <summary>
/// Collects reports of where the internet sees our UDP socket: from STUN servers and from mesh peers
/// (in their pongs). STUN reports are strictly weighted above peer reports so a single untrusted peer
/// cannot poison our advertised address or suppress STUN during invites.
/// </summary>
public sealed class PublicAddressTracker
{
    private const int MaxReports = 64;
    private const long MaxRetentionMs = 15 * 60_000;

    private readonly Lock _gate = new();
    private readonly Dictionary<string, ReportEntry> _reports = new(StringComparer.OrdinalIgnoreCase);
    private IPv4Endpoint[] _cachedFresh = [];
    private long _cachedFreshMaxAgeMs;
    private long _cachedFreshValidUntil;
    private bool _hasFreshCache;

    private readonly record struct ReportEntry(IPv4Endpoint Endpoint, PublicAddressSource Source, long At);

    public void Report(IPv4Endpoint endpoint, string sourceId, PublicAddressSource source)
    {
        if (!endpoint.IsPublicUnicast || string.IsNullOrWhiteSpace(sourceId))
        {
            return;
        }

        long now = Environment.TickCount64;
        lock (_gate)
        {
            EvictStaleLocked(now);

            if (!_reports.ContainsKey(sourceId) && _reports.Count >= MaxReports)
            {
                if (!TryEvictLowestPriorityLocked(source))
                {
                    return;
                }
            }

            _reports[sourceId] = new ReportEntry(endpoint, source, now);
            _hasFreshCache = false;
        }
    }

    /// <summary>True if at least one STUN server reported a public endpoint within <paramref name="maxAgeMs"/>.</summary>
    public bool HasFreshStun(long maxAgeMs)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_reports.Count == 0)
            {
                return false;
            }

            foreach (ReportEntry report in _reports.Values)
            {
                if (report.Source == PublicAddressSource.Stun && now - report.At <= maxAgeMs)
                {
                    return true;
                }
            }

            return false;
        }
    }

    /// <summary>
    /// Gets the top fresh public endpoint without allocating (fast path for periodic UI/snapshot polling).
    /// </summary>
    public bool TryGetPrimaryFresh(long maxAgeMs, out IPv4Endpoint endpoint)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_reports.Count == 0)
            {
                endpoint = default;
                return false;
            }

            if (_hasFreshCache && _cachedFreshMaxAgeMs == maxAgeMs && now <= _cachedFreshValidUntil)
            {
                if (_cachedFresh.Length > 0)
                {
                    endpoint = _cachedFresh[0];
                    return true;
                }

                endpoint = default;
                return false;
            }

            ComputeTopTwoLocked(now, maxAgeMs, out IPv4Endpoint first, out _, out int count, out _);
            endpoint = count > 0 ? first : default;
            return count > 0;
        }
    }

    /// <summary>
    /// Distinct endpoints reported within <paramref name="maxAgeMs"/>, most-reported first (at most two).
    /// When fresh STUN reports exist, only STUN-verified endpoints are returned so peers cannot poison or displace them.
    /// </summary>
    public IPv4Endpoint[] GetFresh(long maxAgeMs)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_reports.Count == 0)
            {
                return [];
            }

            if (_hasFreshCache && _cachedFreshMaxAgeMs == maxAgeMs && now <= _cachedFreshValidUntil)
            {
                return _cachedFresh;
            }

            ComputeTopTwoLocked(now, maxAgeMs, out IPv4Endpoint first, out IPv4Endpoint second, out int count, out long oldestFreshAt);
            IPv4Endpoint[] result = count switch
            {
                0 => [],
                1 => [first],
                _ => [first, second],
            };

            _cachedFresh = result;
            _cachedFreshMaxAgeMs = maxAgeMs;
            _cachedFreshValidUntil = count > 0 ? oldestFreshAt + maxAgeMs : now;
            _hasFreshCache = true;
            return result;
        }
    }

    /// <summary>
    /// What the recent observations say about the router: <see cref="NatBehavior.Symmetric"/> when different
    /// observers see different ports, <see cref="NatBehavior.Normal"/> when at least two agree on the same
    /// address and port (STUN preferred when fresh), and <see cref="NatBehavior.Unknown"/> otherwise.
    /// </summary>
    /// <param name="stunOnly">Use STUN answers only, which a member can't fake: for what is told to other members.</param>
    public NatBehavior Classify(long maxAgeMs, bool stunOnly = false)
    {
        if (stunOnly)
        {
            return ClassifyFromStun(maxAgeMs);
        }

        if (LooksSymmetric(maxAgeMs))
        {
            return NatBehavior.Symmetric;
        }

        long now = Environment.TickCount64;
        lock (_gate)
        {
            bool hasFreshStun = false;
            foreach (ReportEntry report in _reports.Values)
            {
                hasFreshStun |= report.Source == PublicAddressSource.Stun && now - report.At <= maxAgeMs;
            }

            IPv4Endpoint first = default;
            int agreeing = 0;
            foreach (ReportEntry report in _reports.Values)
            {
                if (now - report.At > maxAgeMs || (hasFreshStun && report.Source != PublicAddressSource.Stun))
                {
                    continue;
                }

                if (agreeing == 0)
                {
                    first = report.Endpoint;
                    agreeing = 1;
                }
                else if (report.Endpoint == first)
                {
                    agreeing++;
                }
            }

            return agreeing >= 2 ? NatBehavior.Normal : NatBehavior.Unknown;
        }
    }

    private NatBehavior ClassifyFromStun(long maxAgeMs)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            IPv4Endpoint first = default;
            int count = 0;
            bool samePort = true;
            foreach (ReportEntry report in _reports.Values)
            {
                if (report.Source != PublicAddressSource.Stun || now - report.At > maxAgeMs)
                {
                    continue;
                }

                if (count++ == 0)
                {
                    first = report.Endpoint;
                }
                else if (report.Endpoint.Address == first.Address && report.Endpoint.Port != first.Port)
                {
                    return NatBehavior.Symmetric;
                }
                else
                {
                    samePort &= report.Endpoint == first;
                }
            }

            return count >= 2 && samePort ? NatBehavior.Normal : NatBehavior.Unknown;
        }
    }

    /// <summary>
    /// True when different observers see us on the same public IP but different ports: the router
    /// picks a new port per destination ("symmetric NAT"), which makes direct connections unlikely.
    /// Prefers STUN observations when fresh so a single peer cannot spoof symmetric NAT detection.
    /// </summary>
    public bool LooksSymmetric(long maxAgeMs)
    {
        long now = Environment.TickCount64;
        lock (_gate)
        {
            if (_reports.Count < 2)
            {
                return false;
            }

            bool hasFreshStun = false;
            foreach (ReportEntry report in _reports.Values)
            {
                if (report.Source == PublicAddressSource.Stun && now - report.At <= maxAgeMs)
                {
                    hasFreshStun = true;
                    break;
                }
            }

            Span<uint> seenAddresses = stackalloc uint[MaxReports];
            Span<ushort> seenPorts = stackalloc ushort[MaxReports];
            int seenCount = 0;

            foreach (ReportEntry report in _reports.Values)
            {
                if (now - report.At > maxAgeMs)
                {
                    continue;
                }

                if (hasFreshStun && report.Source != PublicAddressSource.Stun)
                {
                    continue;
                }

                uint addr = report.Endpoint.Address;
                ushort port = report.Endpoint.Port;
                bool matched = false;
                for (int i = 0; i < seenCount; i++)
                {
                    if (seenAddresses[i] == addr)
                    {
                        if (seenPorts[i] != port)
                        {
                            return true;
                        }

                        matched = true;
                        break;
                    }
                }

                if (!matched && seenCount < MaxReports)
                {
                    seenAddresses[seenCount] = addr;
                    seenPorts[seenCount] = port;
                    seenCount++;
                }
            }

            return false;
        }
    }

    private void ComputeTopTwoLocked(
        long now,
        long maxAgeMs,
        out IPv4Endpoint first,
        out IPv4Endpoint second,
        out int count,
        out long oldestFreshAt)
    {
        bool hasFreshStun = false;
        foreach (ReportEntry report in _reports.Values)
        {
            if (report.Source == PublicAddressSource.Stun && now - report.At <= maxAgeMs)
            {
                hasFreshStun = true;
                break;
            }
        }

        Span<IPv4Endpoint> endpoints = stackalloc IPv4Endpoint[MaxReports];
        Span<int> votes = stackalloc int[MaxReports];
        Span<long> latestAt = stackalloc long[MaxReports];
        int distinct = 0;
        oldestFreshAt = long.MaxValue;

        foreach (ReportEntry report in _reports.Values)
        {
            if (now - report.At > maxAgeMs)
            {
                continue;
            }

            if (hasFreshStun && report.Source != PublicAddressSource.Stun)
            {
                continue;
            }

            if (report.At < oldestFreshAt)
            {
                oldestFreshAt = report.At;
            }

            int idx = -1;
            for (int i = 0; i < distinct; i++)
            {
                if (endpoints[i] == report.Endpoint)
                {
                    idx = i;
                    break;
                }
            }

            if (idx >= 0)
            {
                votes[idx]++;
                if (report.At > latestAt[idx])
                {
                    latestAt[idx] = report.At;
                }
            }
            else if (distinct < MaxReports)
            {
                endpoints[distinct] = report.Endpoint;
                votes[distinct] = 1;
                latestAt[distinct] = report.At;
                distinct++;
            }
        }

        if (distinct == 0)
        {
            first = default;
            second = default;
            count = 0;
            oldestFreshAt = now;
            return;
        }

        int bestIdx = -1;
        int secondIdx = -1;
        for (int i = 0; i < distinct; i++)
        {
            if (bestIdx < 0 || IsBetter(votes[i], latestAt[i], votes[bestIdx], latestAt[bestIdx]))
            {
                secondIdx = bestIdx;
                bestIdx = i;
            }
            else if (secondIdx < 0 || IsBetter(votes[i], latestAt[i], votes[secondIdx], latestAt[secondIdx]))
            {
                secondIdx = i;
            }
        }

        first = endpoints[bestIdx];
        if (secondIdx >= 0)
        {
            second = endpoints[secondIdx];
            count = 2;
        }
        else
        {
            second = default;
            count = 1;
        }
    }

    private static bool IsBetter(int votesA, long atA, int votesB, long atB) =>
        votesA > votesB || (votesA == votesB && atA > atB);

    private void EvictStaleLocked(long now)
    {
        List<string>? expired = null;
        foreach (KeyValuePair<string, ReportEntry> kv in _reports)
        {
            if (now - kv.Value.At > MaxRetentionMs)
            {
                expired ??= [];
                expired.Add(kv.Key);
            }
        }

        if (expired is not null)
        {
            foreach (string key in expired)
            {
                _reports.Remove(key);
            }
        }
    }

    private bool TryEvictLowestPriorityLocked(PublicAddressSource incoming)
    {
        string? candidateKey = null;
        ReportEntry candidateValue = default;
        foreach (KeyValuePair<string, ReportEntry> kv in _reports)
        {
            // Never let a peer report evict a STUN report.
            if (incoming == PublicAddressSource.Peer && kv.Value.Source == PublicAddressSource.Stun)
            {
                continue;
            }

            if (candidateKey is null ||
                kv.Value.Source < candidateValue.Source ||
                (kv.Value.Source == candidateValue.Source && kv.Value.At < candidateValue.At))
            {
                candidateKey = kv.Key;
                candidateValue = kv.Value;
            }
        }

        if (candidateKey is null)
        {
            return false;
        }

        _reports.Remove(candidateKey);
        return true;
    }
}
