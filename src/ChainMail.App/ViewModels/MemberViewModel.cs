using Avalonia.Media;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

public sealed partial class MemberViewModel(NodeId id, Func<string?, Task<bool>> copy) : ObservableObject
{
    private static readonly IBrush DirectBrush = new SolidColorBrush(Color.Parse("#3DD68C"));
    private static readonly IBrush RelayedBrush = new SolidColorBrush(Color.Parse("#F2C94C"));
    private static readonly IBrush ConnectingBrush = new SolidColorBrush(Color.Parse("#5AA9E6"));
    private static readonly IBrush OfflineBrush = new SolidColorBrush(Color.Parse("#5C6370"));

    [ObservableProperty]
    private string _name = "";

    [ObservableProperty]
    private string _virtualIp = "";

    [ObservableProperty]
    private string _statusText = "";

    [ObservableProperty]
    private IBrush _statusBrush = OfflineBrush;

    [ObservableProperty]
    private string _pathText = "";

    /// <summary>Their public address on a direct internet path; shown only when clicked.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPublicEndpoint))]
    private string? _publicEndpoint;

    [ObservableProperty]
    private string _latencyText = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasVersionNote))]
    private string? _versionNote;

    [ObservableProperty]
    private bool _versionNoteIsProblem;

    [ObservableProperty]
    private string _trafficText = "";

    private bool _hasLatency;
    private int _lastRttMs;
    private bool _hasTraffic;
    private long _lastBytesIn;
    private long _lastBytesOut;

    public NodeId Id { get; } = id;

    public bool HasPublicEndpoint => PublicEndpoint is not null;

    public bool HasVersionNote => VersionNote is not null;

    public void Update(MemberSnapshot member)
    {
        Name = member.Name;
        VirtualIp = member.VirtualIp;
        PublicEndpoint = member.PublicEndpoint;
        PathText = member.PublicEndpoint is not null ? "Direct" : member.PathDescription;
        (string status, StatusBrush) = member.Status switch
        {
            PeerStatus.Direct => ("Online", DirectBrush),
            PeerStatus.Relayed => ("Online (relayed)", RelayedBrush),
            PeerStatus.Connecting => ("Connecting", ConnectingBrush),
            _ => ("Offline", OfflineBrush),
        };
        StatusText = member.AppVersion is { } version && member.Status is PeerStatus.Direct or PeerStatus.Relayed
            ? $"{status} · v{version}"
            : status;
        string theirs = member.AppVersion is { } known ? $"v{known}" : "an unknown version";
        bool online = member.Status is PeerStatus.Direct or PeerStatus.Relayed;
        (VersionNote, VersionNoteIsProblem) = (online ? member.VersionMatch : VersionMatch.Unknown) switch
        {
            VersionMatch.PeerOlder => ($"Older ChainMail ({theirs}). Newer features won't work with them until they update.", false),
            VersionMatch.PeerNewer => ($"Has a newer ChainMail ({theirs}). Check for updates in Settings.", false),
            VersionMatch.PeerTooOld => ($"Their ChainMail ({theirs}) is too old to connect. They need to update.", true),
            VersionMatch.SelfTooOld => ($"Your ChainMail is too old to work with theirs ({theirs}). Update in Settings.", true),
            _ => ((string?)null, false),
        };

        if (!_hasLatency || _lastRttMs != member.RttMs)
        {
            _hasLatency = true;
            _lastRttMs = member.RttMs;
            LatencyText = member.RttMs >= 0 ? $"{member.RttMs} ms" : "";
        }

        if (!_hasTraffic || _lastBytesIn != member.BytesIn || _lastBytesOut != member.BytesOut)
        {
            _hasTraffic = true;
            _lastBytesIn = member.BytesIn;
            _lastBytesOut = member.BytesOut;
            TrafficText = member.BytesIn + member.BytesOut > 0 ? $"↓ {FormatBytes(member.BytesIn)}   ↑ {FormatBytes(member.BytesOut)}" : "";
        }
    }

    private static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / (1024.0 * 1024):0.#} MB",
        _ => $"{bytes / (1024.0 * 1024 * 1024):0.##} GB",
    };

    [RelayCommand]
    private Task CopyIp() => copy(VirtualIp);

    [RelayCommand]
    private void Ping() => MemberActions.Ping(VirtualIp);

    [RelayCommand]
    private void Browse() => MemberActions.Browse(VirtualIp);
}
