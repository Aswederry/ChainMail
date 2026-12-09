using ChainMail.App.Resources;
using System.Collections.ObjectModel;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;

namespace ChainMail.App.ViewModels;

public sealed partial class NetworkViewModel(NetworkId id, Func<string?, Task<bool>> copy, Action<NetworkId, bool> setOn) : ObservableObject
{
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

    public void Update(NetworkSnapshot snapshot)
    {
        Name = snapshot.Name;
        MyIp = snapshot.MyIp;
        Subnet = snapshot.Subnet;
        IsJoining = snapshot.IsJoining;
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
                item = new MemberViewModel(member.Id, copy);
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
