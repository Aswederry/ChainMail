using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using ChainMail.Core.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>
/// Joiner side: paste the invite, send back the reply code, wait to be let in. Also takes reconnect codes
/// from members of networks this computer is already in, so that people have one place to paste codes.
/// </summary>
public sealed partial class JoinDialogViewModel(MainWindowViewModel owner) : DialogViewModel(owner), IDisposable
{
    private readonly CancellationTokenSource _cts = new();
    private JoinHandle? _handle;
    private ReconnectHandle? _reconnect;
    private bool _closed;
    private bool _joinInFlight;

    [ObservableProperty]
    private string _inviteCode = "";

    [ObservableProperty]
    private string _replyCode = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEnterStep), nameof(IsWaitStep), nameof(IsDoneStep))]
    private int _step;

    [ObservableProperty]
    private string _waitText = "";

    [ObservableProperty]
    private string _doneText = "";

    [ObservableProperty]
    private string _doneHint = Strings.Join_DoneHint;

    /// <summary>False once a reconnect attempt gave up: no spinner, though the member may still use our code.</summary>
    [ObservableProperty]
    private bool _isWaiting = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string? _error;

    [ObservableProperty]
    private bool _isBusy;

    [ObservableProperty]
    private string _copyLabel = Strings.Common_Copy;

    public bool IsEnterStep => Step == 0;

    public bool IsWaitStep => Step == 1;

    public bool IsDoneStep => Step == 2;

    public bool HasError => Error is not null;

    public void Dispose()
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        _cts.Cancel();
        if (Step != 2)
        {
            _handle?.Cancel();
        }

        _reconnect?.Cancel();

        if (!_joinInFlight)
        {
            _cts.Dispose();
        }
    }

    [RelayCommand]
    private async Task Join()
    {
        if (_closed)
        {
            return;
        }

        Error = null;
        IsBusy = true;
        _joinInFlight = true;
        CancellationToken token = _cts.Token;
        try
        {
            if (ReconnectCode.LooksLike(InviteCode))
            {
                await ReconnectAsync(token);
                return;
            }

            JoinHandle handle = await Node.BeginJoinAsync(InviteCode ?? "", token);
            if (_closed)
            {
                handle.Cancel();
                return;
            }

            _handle = handle;
            ReplyCode = handle.ReplyCode;
            WaitText = Loc.F(Strings.Join_DirectOrReply, handle.InviterName, handle.NetworkName);
            Step = 1;
            _ = WaitForWelcomeAsync(handle);
        }
        catch (OperationCanceledException) when (_closed)
        {
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException or OperationCanceledException)
        {
            if (!_closed)
            {
                Error = ex.Message;
            }
        }
        finally
        {
            IsBusy = false;
            _joinInFlight = false;
            if (_closed)
            {
                _cts.Dispose();
            }
        }
    }

    /// <summary>A member's reconnect code: reach them, and show our own code to send back in case we can't.</summary>
    private async Task ReconnectAsync(CancellationToken token)
    {
        ReconnectHandle handle = await Node.UseReconnectCodeAsync(InviteCode ?? "", token);
        if (_closed)
        {
            handle.Cancel();
            return;
        }

        _reconnect = handle;
        ReplyCode = handle.ReplyCode;
        WaitText = Loc.F(Strings.Join_Reconnecting, handle.MemberName, handle.NetworkName);
        Step = 1;
        _ = WaitForReconnectAsync(handle);
    }

    private async Task WaitForReconnectAsync(ReconnectHandle handle)
    {
        bool connected;
        try
        {
            connected = await handle.Completion;
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_closed)
        {
            return;
        }

        if (connected)
        {
            Owner.ShowNetwork(handle.NetworkId);
            DoneText = Loc.F(Strings.Join_Reconnected, handle.MemberName, handle.NetworkName);
            DoneHint = Strings.Join_ReconnectedHint;
            Step = 2;
        }
        else
        {
            // Our code stays on screen: the other member can still paste it, which OnRefresh notices.
            IsWaiting = false;
            Error = Loc.F(Strings.Reconnect_NotReached, handle.MemberName);
        }
    }

    public override void OnRefresh(NodeSnapshot snapshot)
    {
        if (_closed || Step != 1 || _reconnect is not { } handle || !handle.Completion.IsCompleted)
        {
            return;
        }

        bool back = snapshot.Networks.FirstOrDefault(n => n.Id == handle.NetworkId)?.Members
            .Any(m => m.Id == handle.MemberId && m.Status is PeerStatus.Direct or PeerStatus.Relayed) == true;
        if (back)
        {
            Error = null;
            Owner.ShowNetwork(handle.NetworkId);
            DoneText = Loc.F(Strings.Join_Reconnected, handle.MemberName, handle.NetworkName);
            DoneHint = Strings.Join_ReconnectedHint;
            Step = 2;
        }
    }

    [RelayCommand]
    private async Task Copy()
    {
        if (await Owner.CopyAsync(ReplyCode))
        {
            CopyLabel = Strings.Common_Copied;
        }
    }

    private async Task WaitForWelcomeAsync(JoinHandle handle)
    {
        try
        {
            NetworkId id = await handle.Completion;
            if (_closed)
            {
                return;
            }

            Owner.ShowNetwork(id);
            string address = Owner.SelectedNetwork?.MyIp ?? "";
            DoneText = Loc.F(Strings.Join_Done, handle.NetworkName, address);
            await Task.Delay(300); // the inviter says how it went with the welcome; give a straggling packet a moment
            if (_closed)
            {
                return;
            }

            string? method = handle.UsedReplyCode switch
            {
                true => Strings.Join_ViaReply,
                false => Strings.Join_Direct,
                null => null,
            };
            if (method is not null)
            {
                DoneText += " " + method;
                Owner.Notify(Loc.F(Strings.Join_NotificationTitle, handle.NetworkName), method);
            }
            Step = 2;
        }
        catch (Exception ex) when (ex is InvalidOperationException or OperationCanceledException)
        {
            if (!_closed)
            {
                Error = ex.Message;
                Step = 0;
            }
        }
        catch (Exception ex)
        {
            Log.Error(Loc.F(Strings.Join_UnexpectedError, ex));
            if (!_closed)
            {
                Error = ex.Message;
                Step = 0;
            }
        }
    }
}
