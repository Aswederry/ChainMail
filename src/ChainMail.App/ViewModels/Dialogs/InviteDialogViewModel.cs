using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>Inviter side: show the invite code, take the reply code, watch the new member arrive.</summary>
public sealed partial class InviteDialogViewModel : DialogViewModel, IDisposable
{
    private readonly NetworkViewModel _network;
    private readonly CancellationTokenSource _cts = new();
    private HashSet<NodeId>? _membersBeforeReply;
    private NodeId? _expectedJoinerId;
    private string? _joinerName;
    private bool _disposed;
    private bool _createFinished;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInvite), nameof(CanConnect))]
    private string _inviteCode = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInvite), nameof(CanConnect))]
    private bool _isCreating = true;

    [ObservableProperty]
    private string _replyCode = "";

    [ObservableProperty]
    private string _status = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConnect))]
    private bool _isConnecting;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanConnect))]
    private bool _isDone;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string? _error;

    [ObservableProperty]
    private string _copyLabel = Strings.Common_Copy;

    public InviteDialogViewModel(MainWindowViewModel owner, NetworkViewModel network)
        : base(owner)
    {
        _network = network;
        _ = CreateAsync();
    }

    public string Title => Loc.F(Strings.Invite_Title, _network.Name);

    public bool HasInvite => !IsCreating && !string.IsNullOrEmpty(InviteCode);

    public bool CanConnect => HasInvite && !IsConnecting && !IsDone;

    public bool HasError => Error is not null;

    public override void OnRefresh(NodeSnapshot snapshot)
    {
        // Joined directly with the invite code alone, or with the reply code: the node knows which.
        if (HasInvite && !IsDone && Owner.IsOn && Node.GetInviteResult(InviteCode) is { HasName: true } result)
        {
            IsConnecting = false;
            IsDone = true;
            string how = result.UsedReplyCode ? Strings.Invite_JoinedViaReply : Strings.Invite_JoinedDirect;
            Status = Loc.F(Strings.Invite_Joined, result.Name, result.Address) + " " + how;
            Owner.Notify(Loc.F(Strings.Invite_NotificationTitle, result.Name, _network.Name), how);
            return;
        }

        if (!IsConnecting || _joinerName is null)
        {
            return;
        }

        IReadOnlyList<MemberSnapshot>? members = snapshot.Networks
            .FirstOrDefault(n => n.Id == _network.Id)?.Members;
        if (members is null)
        {
            return;
        }

        MemberSnapshot? member = _expectedJoinerId is { } expectedId
            ? members.FirstOrDefault(m => m.Id == expectedId && m.Status is PeerStatus.Direct or PeerStatus.Relayed)
            : members.FirstOrDefault(m =>
                m.Status is PeerStatus.Direct or PeerStatus.Relayed
                && (_membersBeforeReply is null || !_membersBeforeReply.Contains(m.Id))
                && (string.IsNullOrEmpty(_joinerName) || string.Equals(m.Name, _joinerName, StringComparison.OrdinalIgnoreCase)));

        if (member is not null)
        {
            IsConnecting = false;
            IsDone = true;
            string displayName = string.IsNullOrEmpty(member.Name) ? _joinerName : member.Name;
            Status = Loc.F(Strings.Invite_Joined, displayName, member.VirtualIp);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        if (_createFinished)
        {
            _cts.Dispose();
        }
    }

    private async Task CreateAsync()
    {
        CancellationToken token = _cts.Token;
        try
        {
            string code = await Node.CreateInviteAsync(_network.Id, token);
            if (!_disposed)
            {
                InviteCode = code;
            }
        }
        catch (OperationCanceledException) when (_disposed)
        {
        }
        catch (Exception ex) when (ex is InvalidOperationException or OperationCanceledException)
        {
            if (!_disposed)
            {
                Error = ex.Message;
            }
        }
        catch (Exception ex)
        {
            Log.Error(Loc.F(Strings.Invite_CreateFailed, ex));
            if (!_disposed)
            {
                Error = ex.Message;
            }
        }
        finally
        {
            IsCreating = false;
            _createFinished = true;
            if (_disposed)
            {
                _cts.Dispose();
            }
        }
    }

    [RelayCommand]
    private async Task Copy()
    {
        if (await Owner.CopyAsync(InviteCode))
        {
            CopyLabel = Strings.Common_Copied;
        }
    }

    [RelayCommand]
    private void Connect()
    {
        if (!CanConnect)
        {
            return;
        }

        Error = null;
        try
        {
            NetworkSnapshot? current = Node.GetSnapshot().Networks.FirstOrDefault(n => n.Id == _network.Id);
            _membersBeforeReply = current is not null
                ? new HashSet<NodeId>(current.Members.Select(m => m.Id))
                : [];
            _joinerName = Node.AcceptReplyCode(ReplyCode ?? "", out NodeId joinerId);
            _expectedJoinerId = joinerId;
            IsConnecting = true;
            Status = Loc.F(Strings.Invite_Connecting, _joinerName);
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException)
        {
            Error = ex.Message;
        }
    }
}
