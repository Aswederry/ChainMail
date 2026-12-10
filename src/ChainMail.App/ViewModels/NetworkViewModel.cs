using ChainMail.App.Resources;
using System.Collections.ObjectModel;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;

namespace ChainMail.App.ViewModels;

public sealed partial class NetworkViewModel(
    NetworkId id,
    Func<string?, Task<bool>> copy,
    Action<NetworkId, bool> setOn,
    Action<NetworkViewModel, MemberViewModel, MemberCommand> manage,
    Action<NetworkId, bool> setInvitesAdminsOnly,
    Action<NetworkViewModel, string> sendChat,
    Action<NetworkViewModel, uint> stopSharing) : ObservableObject
{
    private ChatViewModel? _chat;
    private IReadOnlyList<DeviceSnapshot> _lastDevices = [];

    /// <summary>Devices shared with the network, this computer's first.</summary>
    public ObservableCollection<DeviceViewModel> Devices { get; } = [];

    public bool HasDevices => Devices.Count > 0;

    public string DevicesHeader => Devices.Count > 0 ? Loc.F(Strings.Devices_TabCount, Devices.Count) : Strings.Devices_Tab;

    /// <summary>Whether this computer can share a device with the network now.</summary>
    public bool CanShare => _canAct && IsOn && !IsJoining;

    /// <summary>Whether ChainMail is running (not off or switching), so actions on the network can work.</summary>
    private bool _canAct = true;

    /// <summary>
    /// Called by the main window when ChainMail is switched on or off: actions that need it running (sharing,
    /// stopping a share, managing members) are greyed out instead of doing nothing.
    /// </summary>
    public void SetCanAct(bool canAct)
    {
        if (_canAct == canAct)
        {
            return;
        }

        _canAct = canAct;
        if (canAct)
        {
            _lastReachable = Environment.TickCount64; // just switched on: give members time to connect
        }

        NotifyCanShare();
        foreach (DeviceViewModel device in Devices)
        {
            device.StopCommand.NotifyCanExecuteChanged();
        }
    }

    private void NotifyCanShare()
    {
        bool canShare = CanShare;
        if (_lastCanShare != canShare)
        {
            _lastCanShare = canShare;
            OnPropertyChanged(nameof(CanShare));
        }
    }

    private void UpdateDevices(IReadOnlyList<DeviceSnapshot> devices)
    {
        if (devices.SequenceEqual(_lastDevices))
        {
            return;
        }

        _lastDevices = devices;
        Devices.Clear();
        foreach (DeviceSnapshot device in devices)
        {
            uint id = device.Id;
            Devices.Add(new DeviceViewModel(device, copy, device.Mine ? () => stopSharing(this, id) : null, () => _canAct));
        }

        OnPropertyChanged(nameof(HasDevices));
        OnPropertyChanged(nameof(DevicesHeader));
    }

    public ChatViewModel Chat => _chat ??= new ChatViewModel(text => sendChat(this, text));

    private bool _invitesAdminsOnly;

    /// <summary>This computer's role, as text.</summary>
    [ObservableProperty]
    private string _myRoleText = "";

    [ObservableProperty]
    private bool _isAdmin;

    /// <summary>This computer's name under .chainmail, if names are available.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasMyDnsName))]
    private string? _myDnsName;

    public bool HasMyDnsName => MyDnsName is not null;

    [ObservableProperty]
    private bool _canInvite = true;

    /// <summary>Admins-only invites. Setting it changes the network's policy; snapshots only report.</summary>
    public bool InvitesAdminsOnly
    {
        get => _invitesAdminsOnly;
        set
        {
            if (_invitesAdminsOnly != value)
            {
                _invitesAdminsOnly = value;
                OnPropertyChanged();
                setInvitesAdminsOnly(Id, value);
            }
        }
    }

    private bool _isOn = true;

    [ObservableProperty]
    private string _name = "";

    [ObservableProperty]
    private string _myIp = "";

    [ObservableProperty]
    private string _subnet = "";

    [ObservableProperty]
    private string _summary = "";

    [ObservableProperty]
    private bool _isJoining;

    /// <summary>Set when a local network of this PC shares addresses with this network's range.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOverlap))]
    private string? _overlapWarning;

    private bool _hasSummary;
    private bool _lastIsJoining;
    private bool _lastIsOn;
    private string _lastMyIp = "";
    private int _lastOnline;
    private int _lastMemberCount;
    private bool _lastHasMembers;

    public NetworkId Id { get; } = id;

    public ObservableCollection<MemberViewModel> Members { get; } = [];

    public bool HasMembers => Members.Count > 0;

    /// <summary>How long nobody in a network with members can be reached before a reconnect code is suggested.</summary>
    private const long StuckAfterMs = 3 * 60_000;

    private long _lastReachable = Environment.TickCount64;
    private long _lastStuckUpdate = Environment.TickCount64;
    private bool _isStuck;

    /// <summary>A gap this long between updates means nobody was watching (hidden window, sleep): start counting again.</summary>
    private const long UpdateGapMs = 10_000;

    /// <summary>
    /// The network has members but none has been reachable for a few minutes while it was on: perhaps
    /// everyone's address changed, which a reconnect code fixes.
    /// </summary>
    public bool IsStuck => _isStuck;

    private void UpdateStuck(NetworkSnapshot snapshot, int online)
    {
        long now = Environment.TickCount64;
        if (online > 0 || !snapshot.IsOn || !_canAct || snapshot.IsJoining || snapshot.Members.Count == 0 ||
            now - _lastStuckUpdate > UpdateGapMs)
        {
            _lastReachable = now;
        }

        _lastStuckUpdate = now;

        bool stuck = now - _lastReachable >= StuckAfterMs;
        if (stuck != _isStuck)
        {
            _isStuck = stuck;
            OnPropertyChanged(nameof(IsStuck));
        }
    }

    public bool HasOverlap => OverlapWarning is not null;

    /// <summary>The network's own on/off switch. Setting it switches the network; snapshots only report.</summary>
    public bool IsOn
    {
        get => _isOn;
        set
        {
            if (_isOn != value)
            {
                _isOn = value;
                OnPropertyChanged();
                setOn(Id, value);
            }
        }
    }

    private static uint SubnetBaseOf(string subnet) =>
        IPv4.TryParse(subnet.AsSpan(0, Math.Max(0, subnet.IndexOf('/'))), out uint address) ? address : 0;

    private bool _lastCanShare;
    private LocalNetwork? _lastOverlap;
    private string? _lastOverlapSubnet;

    /// <param name="canAct">Whether ChainMail is running; see <see cref="SetCanAct"/>.</param>
    public void Update(NetworkSnapshot snapshot, bool canAct)
    {
        Name = snapshot.Name;
        MyIp = snapshot.MyIp;
        Subnet = snapshot.Subnet;
        IsJoining = snapshot.IsJoining;
        UpdateDevices(snapshot.Devices);
        SetCanAct(canAct);
        NotifyCanShare();

        IsAdmin = snapshot.IsAdmin;
        MyDnsName = snapshot.MyDnsName;
        CanInvite = snapshot.CanInvite;
        MyRoleText = snapshot.MyRole switch
        {
            MemberRole.Owner => Strings.Role_Owner,
            MemberRole.Admin => Strings.Role_Admin,
            _ => Strings.Role_Member,
        };
        if (_invitesAdminsOnly != snapshot.InvitesAdminsOnly)
        {
            _invitesAdminsOnly = snapshot.InvitesAdminsOnly;
            OnPropertyChanged(nameof(InvitesAdminsOnly));
        }

        if (_lastOverlap != snapshot.Overlap || _lastOverlapSubnet != snapshot.Subnet)
        {
            _lastOverlap = snapshot.Overlap;
            _lastOverlapSubnet = snapshot.Subnet;
            OverlapWarning = snapshot.Overlap is not { } local
                ? null
                : local.IsInside(SubnetBaseOf(snapshot.Subnet), 16)
                    ? Loc.F(Strings.Network_LocalInside, local, local.Adapter)
                    : Loc.F(Strings.Network_InsideLocal, local, local.Adapter, snapshot.Subnet);
        }
        if (_isOn != snapshot.IsOn)
        {
            _isOn = snapshot.IsOn;
            OnPropertyChanged(nameof(IsOn));
        }

        int online = 0;
        for (int i = 0; i < snapshot.Members.Count; i++)
        {
            if (snapshot.Members[i].Status is PeerStatus.Direct or PeerStatus.Relayed)
            {
                online++;
            }
        }

        UpdateStuck(snapshot, online);

        if (!_hasSummary || _lastIsJoining != snapshot.IsJoining || _lastIsOn != snapshot.IsOn || _lastMyIp != snapshot.MyIp || _lastOnline != online || _lastMemberCount != snapshot.Members.Count)
        {
            _hasSummary = true;
            _lastIsJoining = snapshot.IsJoining;
            _lastIsOn = snapshot.IsOn;
            _lastMyIp = snapshot.MyIp;
            _lastOnline = online;
            _lastMemberCount = snapshot.Members.Count;
            Summary = snapshot.IsJoining
                ? Strings.Network_Joining
                : !snapshot.IsOn
                    ? Loc.F(Strings.Network_SummaryOff, MyIp)
                : snapshot.Members.Count == 0
                    ? Loc.F(Strings.Network_SummaryAlone, MyIp)
                    : Loc.F(Strings.Network_Summary, MyIp, online, snapshot.Members.Count);
        }

        for (int i = Members.Count - 1; i >= 0; i--)
        {
            NodeId memberId = Members[i].Id;
            bool stillPresent = false;
            for (int j = 0; j < snapshot.Members.Count; j++)
            {
                if (snapshot.Members[j].Id == memberId)
                {
                    stillPresent = true;
                    break;
                }
            }

            if (!stillPresent)
            {
                Members.RemoveAt(i);
            }
        }

        for (int i = 0; i < snapshot.Members.Count; i++)
        {
            MemberSnapshot member = snapshot.Members[i];
            int existing = IndexOf(member.Id);
            MemberViewModel item;
            if (existing < 0)
            {
                item = new MemberViewModel(member.Id, copy, (m, command) => manage(this, m, command));
                Members.Insert(i, item);
            }
            else
            {
                item = Members[existing];
                if (existing != i)
                {
                    Members.Move(existing, i);
                }
            }

            item.Update(member);
            item.SetPermissions(member.Role, snapshot.MyRole, snapshot.HasOwner, snapshot.IsOn && _canAct);
        }

        bool hasMembers = Members.Count > 0;
        if (hasMembers != _lastHasMembers)
        {
            _lastHasMembers = hasMembers;
            OnPropertyChanged(nameof(HasMembers));
        }
    }

    private int IndexOf(NodeId id)
    {
        for (int i = 0; i < Members.Count; i++)
        {
            if (Members[i].Id == id)
            {
                return i;
            }
        }

        return -1;
    }
}
