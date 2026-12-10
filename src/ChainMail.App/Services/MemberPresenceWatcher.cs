using ChainMail.App.Resources;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;

namespace ChainMail.App.Services;

/// <summary>
/// Notices members coming online and going offline, independently of the window (whose refresh
/// pauses while it's hidden). Raises <see cref="Changed"/> on a thread-pool thread with a short
/// title and text ready for a notification.
/// </summary>
internal sealed class MemberPresenceWatcher : IDisposable
{
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(3);

    /// <summary>Right after turning on, everyone connects at once; that isn't news.</summary>
    private static readonly TimeSpan StartupGrace = TimeSpan.FromSeconds(30);

    private readonly NodeHost _host;
    private readonly Timer _timer;
    private readonly Dictionary<(NetworkId, NodeId), bool> _online = [];
    private readonly Dictionary<NetworkId, DateTime> _networkOnSince = [];
    private readonly Lock _gate = new();
    private DateTime _onSince = DateTime.MaxValue;
    private int _disposed;

    public MemberPresenceWatcher(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Poll(), null, Interval, Interval);
    }

    /// <summary>(title, text, whether members arrived rather than left) of a notification to show.</summary>
    public event Action<string, string, bool>? Changed;

    /// <summary>One member came online (true) or went offline, for the network's chat.</summary>
    public event Action<NetworkId, string, bool>? MemberChanged;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _timer.Dispose();
    }

    private void Poll()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        var came = new List<string>();
        var went = new List<string>();
        var changes = new List<(NetworkId, string, bool)>();
        lock (_gate)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }
            if (!_host.IsOn)
            {
                _onSince = DateTime.MaxValue;
                _online.Clear();
                _networkOnSince.Clear();
                return;
            }

            if (_onSince == DateTime.MaxValue)
            {
                _onSince = DateTime.UtcNow;
            }

            bool announce = DateTime.UtcNow - _onSince >= StartupGrace;
            NodeSnapshot snapshot;
            try
            {
                snapshot = _host.GetSnapshot();
            }
            catch (Exception ex) when (ex is ObjectDisposedException or InvalidOperationException)
            {
                return;
            }

            var seen = new HashSet<(NetworkId, NodeId)>();
            var seenNetworks = new HashSet<NetworkId>();
            DateTime now = DateTime.UtcNow;
            foreach (NetworkSnapshot network in snapshot.Networks)
            {
                if (network.IsJoining || !network.IsOn)
                {
                    continue; // a switched-off network's members are forgotten quietly
                }

                // A network that was just switched on reconnects everyone at once: no burst of notifications.
                seenNetworks.Add(network.Id);
                if (!_networkOnSince.TryGetValue(network.Id, out DateTime networkOnSince))
                {
                    _networkOnSince[network.Id] = networkOnSince = now;
                }

                bool announceHere = announce && now - networkOnSince >= StartupGrace;

                foreach (MemberSnapshot member in network.Members)
                {
                    var key = (network.Id, member.Id);
                    seen.Add(key);
                    bool online = member.Status is PeerStatus.Direct or PeerStatus.Relayed;
                    bool known = _online.TryGetValue(key, out bool wasOnline);
                    _online[key] = online;
                    if (!announceHere || online == (known && wasOnline) || (!known && !online))
                    {
                        continue;
                    }

                    (online ? came : went).Add(Loc.F(Strings.Presence_Member, member.Name, network.Name));
                    changes.Add((network.Id, member.Name, online));
                }
            }

            foreach (var key in _online.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                _online.Remove(key);
            }

            foreach (NetworkId id in _networkOnSince.Keys.Where(k => !seenNetworks.Contains(k)).ToList())
            {
                _networkOnSince.Remove(id);
            }
        }

        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        foreach ((NetworkId network, string name, bool online) in changes)
        {
            MemberChanged?.Invoke(network, name, online);
        }

        foreach ((string network, string by) in _host.TakeRemovals())
        {
            Changed?.Invoke(Strings.Presence_RemovedTitle, Loc.F(Strings.Presence_Removed, by, network), false);
        }

        if (came.Count > 0)
        {
            Changed?.Invoke(came.Count == 1 ? Strings.Presence_OnlineTitle : Strings.Presence_OnlineTitleMany, Summarize(came, Strings.Presence_OnlineOne, Strings.Presence_OnlineFew, Strings.Presence_OnlineMany), true);
        }

        if (went.Count > 0)
        {
            Changed?.Invoke(went.Count == 1 ? Strings.Presence_OfflineTitle : Strings.Presence_OfflineTitleMany, Summarize(went, Strings.Presence_OfflineOne, Strings.Presence_OfflineFew, Strings.Presence_OfflineMany), false);
        }
    }

    private static string Summarize(List<string> names, string one, string few, string many) =>
        names.Count switch
        {
            1 => Loc.F(one, names[0]),
            <= 3 => Loc.F(few, string.Join(Strings.Presence_ListSeparator, names)),
            _ => Loc.F(many, string.Join(Strings.Presence_ListSeparator, names.Take(2)), names.Count - 2),
        };
}
