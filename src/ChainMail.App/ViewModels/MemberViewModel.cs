using ChainMail.App.Resources;
using Avalonia.Media;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

/// <summary>What can be done to another member from its menu: management by an owner or admin, and the connection check.</summary>
public enum MemberCommand
{
    MakeAdmin,
    DropAdmin,
    Remove,
    CheckConnection,
}

public sealed partial class MemberViewModel(NodeId id, Func<string?, Task<bool>> copy, Action<MemberViewModel, MemberCommand> manage) : ObservableObject
{
    /// <summary>"Owner" or "Admin"; null for an ordinary member.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRole))]
    private string? _roleText;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanManage))]
    private bool _canMakeAdmin;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanManage))]
    private bool _canDropAdmin;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanManage))]
    private bool _canRemove;

    public bool HasRole => RoleText is not null;

    /// <summary>The member's name under .chainmail, such as sam.chainmail.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDnsName), nameof(CopyNameText))]
    private string? _dnsName;

    public bool HasDnsName => DnsName is not null;

    public string CopyNameText => Loc.F(Strings.Member_CopyName, DnsName ?? "");

    [RelayCommand]
    private Task CopyName() => copy(DnsName);

    /// <summary>Whether the menu shows any management item (and the line above them).</summary>
    public bool CanManage => CanMakeAdmin || CanDropAdmin || CanRemove;

    /// <summary>
    /// Sets what this computer may do to the member, mirroring the policy rules: in an owned network
    /// the owner manages admins and removes anyone, admins remove ordinary members; in a network from
    /// before 0.4 admins are all equal.
    /// </summary>
    public void SetPermissions(MemberRole role, MemberRole myRole, bool hasOwner, bool networkOn)
    {
        RoleText = role switch
        {
            MemberRole.Owner => Strings.Role_Owner,
            MemberRole.Admin => Strings.Role_Admin,
            _ => null,
        };
        bool manageAdmins = networkOn && (hasOwner ? myRole == MemberRole.Owner : myRole != MemberRole.Member);
        CanMakeAdmin = manageAdmins && role == MemberRole.Member;
        CanDropAdmin = manageAdmins && role == MemberRole.Admin;
        CanRemove = networkOn && myRole != MemberRole.Member && role != MemberRole.Owner &&
                    (!hasOwner || myRole == MemberRole.Owner || role == MemberRole.Member);
    }

    [RelayCommand]
    private void MakeAdmin() => manage(this, MemberCommand.MakeAdmin);

    [RelayCommand]
    private void CheckConnection() => manage(this, MemberCommand.CheckConnection);

    [RelayCommand]
    private void DropAdmin() => manage(this, MemberCommand.DropAdmin);

    [RelayCommand]
    private void Remove() => manage(this, MemberCommand.Remove);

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

    /// <summary>How the member is reached (direct, through whom); empty while they're offline, as the status says so.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPathText))]
    private string _pathText = "";

    public bool HasPathText => PathText.Length > 0;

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
    [NotifyPropertyChangedFor(nameof(HasTrafficText))]
    private string _trafficText = "";

    public bool HasTrafficText => TrafficText.Length > 0;

    /// <summary>Whether the member can be reached now.</summary>
    [ObservableProperty]
    private bool _isReachable;

    private bool _hasLatency;
    private int _lastRttMs;
    private string _lastTraffic = "";
    private TransferRate _rateIn;
    private TransferRate _rateOut;

    /// <summary>Below this a member is only exchanging ChainMail's own upkeep (pings, lists); no speed is shown.</summary>
    private const double ShowRateFrom = 1024;

    public NodeId Id { get; } = id;

    public bool HasPublicEndpoint => PublicEndpoint is not null;

    public bool HasVersionNote => VersionNote is not null;

    private PeerStatus? _lastStatus;
    private string? _lastAppVersion;
    private VersionMatch _lastVersionMatch;

    public void Update(MemberSnapshot member)
    {
        Name = member.Name;
        VirtualIp = member.VirtualIp;
        DnsName = member.DnsName;
        PublicEndpoint = member.PublicEndpoint;
        IsReachable = member.Status is PeerStatus.Direct or PeerStatus.Relayed;
        PathText = !IsReachable ? "" : member.PublicEndpoint is not null ? Strings.Member_PathDirect : member.PathDescription;
        if (_lastStatus != member.Status || _lastAppVersion != member.AppVersion || _lastVersionMatch != member.VersionMatch)
        {
            _lastStatus = member.Status;
            _lastAppVersion = member.AppVersion;
            _lastVersionMatch = member.VersionMatch;

            (string status, StatusBrush) = member.Status switch
            {
                PeerStatus.Direct => (Strings.Member_Online, DirectBrush),
                PeerStatus.Relayed => (Strings.Member_OnlineRelayed, RelayedBrush),
                PeerStatus.Connecting => (Strings.Member_Connecting, ConnectingBrush),
                _ => (Strings.Member_Offline, OfflineBrush),
            };
            bool online = member.Status is PeerStatus.Direct or PeerStatus.Relayed;
            StatusText = member.AppVersion is { } version && online
                ? Loc.F(Strings.Member_StatusWithVersion, status, version)
                : status;

            VersionMatch effectiveMatch = online ? member.VersionMatch : VersionMatch.Unknown;
            if (effectiveMatch is VersionMatch.PeerOlder or VersionMatch.PeerNewer or VersionMatch.PeerTooOld or VersionMatch.SelfTooOld)
            {
                string theirs = member.AppVersion is { } known ? Loc.F(Strings.Member_Version, known) : Strings.Member_UnknownVersion;
                (VersionNote, VersionNoteIsProblem) = effectiveMatch switch
                {
                    VersionMatch.PeerOlder => (Loc.F(Strings.Version_PeerOlder, theirs), false),
                    VersionMatch.PeerNewer => (Loc.F(Strings.Version_PeerNewer, theirs), false),
                    VersionMatch.PeerTooOld => (Loc.F(Strings.Version_PeerTooOld, theirs), true),
                    VersionMatch.SelfTooOld => (Loc.F(Strings.Version_SelfTooOld, theirs), true),
                    _ => ((string?)null, false),
                };
            }
            else
            {
                VersionNote = null;
                VersionNoteIsProblem = false;
            }
        }

        if (!_hasLatency || _lastRttMs != member.RttMs)
        {
            _hasLatency = true;
            _lastRttMs = member.RttMs;
            LatencyText = member.RttMs >= 0 ? $"{member.RttMs} ms" : "";
        }

        _rateIn.Add(member.BytesIn);
        _rateOut.Add(member.BytesOut);
        string traffic = member.BytesIn + member.BytesOut > 0
            ? $"↓ {FormatBytes(member.BytesIn)}{FormatRate(_rateIn.BytesPerSecond)}   ↑ {FormatBytes(member.BytesOut)}{FormatRate(_rateOut.BytesPerSecond)}"
            : "";
        if (traffic != _lastTraffic)
        {
            _lastTraffic = traffic;
            TrafficText = traffic;
        }
    }

    /// <summary>" (1.2 MB/s)" while data is moving, otherwise nothing.</summary>
    private static string FormatRate(double bytesPerSecond) =>
        bytesPerSecond >= ShowRateFrom ? $" ({FormatBytes((long)bytesPerSecond)}/s)" : "";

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
}
