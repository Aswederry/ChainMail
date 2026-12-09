using ChainMail.Core.Net;

namespace ChainMail.Core.Mesh;

/// <summary>
/// How to reach a peer: the direct UDP endpoint that last delivered authenticated packets, a relay
/// member to fall back on, and candidate addresses to probe. The direct endpoint is written by the
/// receive thread and read by the data plane, so it's stored packed in a single 64-bit field.
/// </summary>
internal sealed class PeerPaths
{
    private const int MaxHints = 6;
    private const long SwitchAfterSilenceMs = 3000;

    private readonly Lock _hintsGate = new();
    private List<IPv4Endpoint>? _hints;
    private long _direct;
    private long _lastDirectReceive;
    private volatile Peer? _relay;
    private volatile IPv4Endpoint[] _recordCandidates = [];

    public IPv4Endpoint Direct => IPv4Endpoint.Unpack((ulong)Volatile.Read(ref _direct));

    public long LastDirectReceive => Volatile.Read(ref _lastDirectReceive);

    public Peer? Relay
    {
        get => _relay;
        set => _relay = value;
    }

    public bool IsDirectActive(long now, int timeoutMs) =>
        Volatile.Read(ref _direct) != 0 && now - Volatile.Read(ref _lastDirectReceive) < timeoutMs;

    /// <summary>
    /// Records an authenticated packet that arrived straight from <paramref name="from"/>. Moves to a
    /// new endpoint if the current one went quiet, or if the new one is a real RFC 1918 LAN address
    /// (never loopback, link-local, or a virtual subnet) and the old one isn't.
    /// </summary>
    public void OnDirectReceive(IPv4Endpoint from, long now, MeshContext? ctx = null)
    {
        if (!from.IsValid)
        {
            return;
        }

        long packed = (long)from.Pack();
        long current = Volatile.Read(ref _direct);
        if (current == packed)
        {
            Volatile.Write(ref _lastDirectReceive, now);
            return;
        }

        IPv4Endpoint currentEndpoint = IPv4Endpoint.Unpack((ulong)current);
        bool stale = current == 0 || now - Volatile.Read(ref _lastDirectReceive) > SwitchAfterSilenceMs;
        bool fromIsLan = from.IsUsableLan && (ctx is null || !ctx.IsVirtualAddress(from.Address));
        bool currentIsLan = currentEndpoint.IsUsableLan && (ctx is null || !ctx.IsVirtualAddress(currentEndpoint.Address));
        bool better = fromIsLan && !currentIsLan;
        if (stale || better)
        {
            Volatile.Write(ref _direct, packed);
            Volatile.Write(ref _lastDirectReceive, now);
        }
    }

    public void SetRecordCandidates(IPv4Endpoint[] candidates) => _recordCandidates = candidates;

    /// <summary>
    /// Adds an address learned outside the member record (punch source, stored endpoint, invite code).
    /// Returns true if it wasn't known before.
    /// </summary>
    public bool AddHint(IPv4Endpoint endpoint)
    {
        if (endpoint.IsEmpty)
        {
            return false;
        }

        lock (_hintsGate)
        {
            _hints ??= new List<IPv4Endpoint>(MaxHints);
            bool known = _hints.Remove(endpoint) || Array.IndexOf(_recordCandidates, endpoint) >= 0 || Direct == endpoint;
            _hints.Insert(0, endpoint);
            if (_hints.Count > MaxHints)
            {
                _hints.RemoveAt(_hints.Count - 1);
            }

            return !known;
        }
    }

    /// <summary>Adds multiple prioritized candidates (highest priority first) without evicting earlier entries.</summary>
    public void AddHints(IReadOnlyList<IPv4Endpoint> endpoints)
    {
        for (int i = endpoints.Count - 1; i >= 0; i--)
        {
            AddHint(endpoints[i]);
        }
    }

    /// <summary>Fills <paramref name="destination"/> with up to 10 deduplicated endpoints (zero allocations).</summary>
    public int FillCandidates(Span<IPv4Endpoint> destination)
    {
        int max = Math.Min(10, destination.Length);
        int count = 0;

        IPv4Endpoint direct = Direct;
        if (!direct.IsEmpty && count < max)
        {
            destination[count++] = direct;
        }

        IPv4Endpoint[] recordCandidates = _recordCandidates;
        for (int i = 0; i < recordCandidates.Length && count < max; i++)
        {
            IPv4Endpoint endpoint = recordCandidates[i];
            if (!endpoint.IsEmpty && !Contains(destination[..count], endpoint))
            {
                destination[count++] = endpoint;
            }
        }

        lock (_hintsGate)
        {
            if (_hints is { Count: > 0 } hints)
            {
                for (int i = 0; i < hints.Count && count < max; i++)
                {
                    IPv4Endpoint endpoint = hints[i];
                    if (!Contains(destination[..count], endpoint))
                    {
                        destination[count++] = endpoint;
                    }
                }
            }
        }

        return count;
    }

    /// <summary>Every address worth trying: the working direct endpoint first, then record candidates, then hints.</summary>
    public List<IPv4Endpoint> GetCandidates()
    {
        Span<IPv4Endpoint> buffer = stackalloc IPv4Endpoint[10];
        int count = FillCandidates(buffer);
        var result = new List<IPv4Endpoint>(count);
        for (int i = 0; i < count; i++)
        {
            result.Add(buffer[i]);
        }

        return result;
    }

    private static bool Contains(ReadOnlySpan<IPv4Endpoint> list, IPv4Endpoint endpoint)
    {
        for (int i = 0; i < list.Length; i++)
        {
            if (list[i] == endpoint)
            {
                return true;
            }
        }

        return false;
    }
}
