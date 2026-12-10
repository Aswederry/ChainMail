using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>
/// Why a member is connected the way it is, or not at all, in plain words; and, on request, a check of
/// this computer's own connection through the STUN servers.
/// </summary>
public sealed partial class ConnectionCheckDialogViewModel : DialogViewModel, IDisposable
{
    private readonly NetworkViewModel _network;
    private readonly NodeId _memberId;
    private readonly CancellationTokenSource _cts = new();
    private bool _disposed;
    private bool _checkInFlight;

    [ObservableProperty]
    private string _title = "";

    [ObservableProperty]
    private string _status = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasReason))]
    private string? _reason;

    [ObservableProperty]
    private string _ownRouter = "";

    [ObservableProperty]
    private string _theirRouter = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCheckResult))]
    private string? _checkResult;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckCommand))]
    private bool _isChecking;

    public ConnectionCheckDialogViewModel(MainWindowViewModel owner, NetworkViewModel network, NodeId memberId)
        : base(owner)
    {
        _network = network;
        _memberId = memberId;
        OnRefresh(owner.GetSnapshot()); // works while ChainMail is off, unlike Node
    }

    public bool HasReason => Reason is not null;

    public bool HasCheckResult => CheckResult is not null;

    private bool _lastOn;

    public override void OnRefresh(NodeSnapshot snapshot)
    {
        if (_lastOn != Owner.IsOn)
        {
            _lastOn = Owner.IsOn;
            CheckCommand.NotifyCanExecuteChanged();
        }

        NetworkSnapshot? network = snapshot.Networks.FirstOrDefault(n => n.Id == _network.Id);
        MemberSnapshot? member = network?.Members.FirstOrDefault(m => m.Id == _memberId);
        if (network is null || member is null)
        {
            return;
        }

        Title = Loc.F(Strings.Check_Title, member.Name);
        (Status, Reason) = ConnectionAdvice.Describe(member, network, snapshot.Nat, Owner.IsOn);
        OwnRouter = ConnectionAdvice.Router(snapshot.Nat, null);
        TheirRouter = ConnectionAdvice.Router(member.Nat, member.Name);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        if (!_checkInFlight)
        {
            _cts.Dispose();
        }
    }

    private bool CanCheck() => !IsChecking && Owner.IsOn;

    /// <summary>Asks the STUN servers where they see this computer; the only time ChainMail contacts them outside invites.</summary>
    [RelayCommand(CanExecute = nameof(CanCheck))]
    private async Task Check()
    {
        if (_disposed)
        {
            return;
        }

        IsChecking = true;
        _checkInFlight = true;
        CheckResult = null;
        try
        {
            ConnectionCheck check = await Node.CheckConnectionAsync(_cts.Token);
            if (_disposed)
            {
                return;
            }

            CheckResult = check.StunAnswers == 0
                ? Loc.F(Strings.Check_NoServers, check.UdpPort)
                : Loc.F(Strings.Check_ServersAnswered, check.PublicEndpoint ?? "?", check.UdpPort) +
                  (check.Nat == NatBehavior.Unknown ? " " + Strings.Check_OneServerOnly : "");
            OnRefresh(Owner.GetSnapshot());
        }
        catch (OperationCanceledException) when (_disposed)
        {
        }
        catch (ObjectDisposedException)
        {
            if (!_disposed)
            {
                CheckResult = Strings.Check_ChainMailOff;
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or OperationCanceledException)
        {
            if (!_disposed)
            {
                CheckResult = ex.Message;
            }
        }
        catch (Exception ex)
        {
            Log.Error(Loc.F(Strings.Check_Failed, ex));
            if (!_disposed)
            {
                CheckResult = ex.Message;
            }
        }
        finally
        {
            _checkInFlight = false;
            if (_disposed)
            {
                _cts.Dispose();
            }
            else
            {
                IsChecking = false;
            }
        }
    }
}
