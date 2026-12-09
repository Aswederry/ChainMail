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
    private readonly Lock _gate = new();
    private DateTime _onSince = DateTime.MaxValue;

    public MemberPresenceWatcher(NodeHost host)
    {
        _host = host;
        _timer = new Timer(_ => Poll(), null, Interval, Interval);
    }

    /// <summary>(title, text) of a notification to show.</summary>
    public event Action<string, string>? Changed;

    public void Dispose() => _timer.Dispose();

    private void Poll()
    {
        var came = new List<string>();
        var went = new List<string>();
        lock (_gate)
        {
            if (!_host.IsOn)
            {
                _onSince = DateTime.MaxValue;
                _online.Clear();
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
            foreach (NetworkSnapshot network in snapshot.Networks)
            {
                if (network.IsJoining)
                {
                    continue;
                }

                foreach (MemberSnapshot member in network.Members)
                {
                    var key = (network.Id, member.Id);
                    seen.Add(key);
                    bool online = member.Status is PeerStatus.Direct or PeerStatus.Relayed;
                    bool known = _online.TryGetValue(key, out bool wasOnline);
                    _online[key] = online;
                    if (!announce || online == (known && wasOnline) || (!known && !online))
                    {
                        continue;
                    }

                    (online ? came : went).Add($"{member.Name} ({network.Name})");
                }
            }

            foreach (var key in _online.Keys.Where(k => !seen.Contains(k)).ToList())
            {
                _online.Remove(key);
            }
        }

        if (came.Count > 0)
        {
            Changed?.Invoke(came.Count == 1 ? "Member online" : "Members online", Summarize(came, "is online", "are online"));
        }

        if (went.Count > 0)
        {
            Changed?.Invoke(went.Count == 1 ? "Member offline" : "Members offline", Summarize(went, "went offline", "went offline"));
        }
    }

    private static string Summarize(List<string> names, string singular, string plural) =>
        names.Count switch
        {
            1 => $"{names[0]} {singular}.",
            <= 3 => $"{string.Join(", ", names)} {plural}.",
            _ => $"{string.Join(", ", names.Take(2))} and {names.Count - 2} others {plural}.",
        };
}
