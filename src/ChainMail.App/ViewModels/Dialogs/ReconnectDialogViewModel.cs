using ChainMail.App.Resources;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>
/// Shows this computer's reconnect code for a network whose members can't find each other any more, and
/// takes the code a member sends back if they couldn't get through. Done as soon as any member is reachable.
/// </summary>
public sealed partial class ReconnectDialogViewModel : DialogViewModel, IDisposable
{
    private readonly NetworkViewModel _network;
    private readonly HashSet<NodeId> _reachableAtStart;
    private readonly CancellationTokenSource _cts = new();
    private ReconnectHandle? _handle;
    private bool _disposed;
    private int _inFlight;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCode), nameof(CanConnect))]
    private string _code = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasCode), nameof(CanConnect))]
    private bool _isCreating = true;

    [ObservableProperty]
    private string _theirCode = "";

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

    public ReconnectDialogViewModel(MainWindowViewModel owner, NetworkViewModel network)
        : base(owner)
    {
        _network = network;

        // Members already connected don't count as "back": the code is for the ones who aren't.
        _reachableAtStart = owner.GetSnapshot().Networks.FirstOrDefault(n => n.Id == network.Id)?.Members
            .Where(m => m.Status is PeerStatus.Direct or PeerStatus.Relayed)
            .Select(m => m.Id)
            .ToHashSet() ?? [];
        _ = CreateAsync();
    }

    public string Title => Loc.F(Strings.Reconnect_Title, _network.Name);

    public bool HasCode => !IsCreating && !string.IsNullOrEmpty(Code);

    /// <summary>Stays available after one member is back, for the code of another.</summary>
    public bool CanConnect => HasCode && !IsConnecting;

    public bool HasError => Error is not null;

    public override void OnRefresh(NodeSnapshot snapshot)
    {
        // Someone used our code (or we used theirs): a member who wasn't reachable when the window opened is back.
        if (IsDone || !Owner.IsOn)
        {
            return;
        }

        MemberSnapshot? member = snapshot.Networks.FirstOrDefault(n => n.Id == _network.Id)?.Members
            .FirstOrDefault(m => m.Status is PeerStatus.Direct or PeerStatus.Relayed && !_reachableAtStart.Contains(m.Id));
        if (member is not null)
        {
            IsConnecting = false;
            IsDone = true;
            Status = Loc.F(Strings.Reconnect_Done, member.Name);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _handle?.Cancel();
        _cts.Cancel();
        if (Volatile.Read(ref _inFlight) == 0)
        {
            _cts.Dispose();
        }
    }

    private async Task CreateAsync()
    {
        Interlocked.Increment(ref _inFlight);
        try
        {
            string code = await Node.CreateReconnectCodeAsync(_network.Id, _cts.Token);
            if (!_disposed)
            {
                Code = code;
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
            Log.Error(Loc.F(Strings.Reconnect_CreateFailed, ex));
            if (!_disposed)
            {
                Error = ex.Message;
            }
        }
        finally
        {
            IsCreating = false;
            Release();
        }
    }

    [RelayCommand]
    private async Task Copy()
    {
        if (await Owner.CopyAsync(Code))
        {
            CopyLabel = Strings.Common_Copied;
        }
    }

    [RelayCommand]
    private async Task Connect()
    {
        if (!CanConnect || _disposed)
        {
            return;
        }

        Error = null;
        IsConnecting = true;
        Interlocked.Increment(ref _inFlight);
        try
        {
            ReconnectHandle handle = await Node.UseReconnectCodeAsync(TheirCode ?? "", _cts.Token);
            if (_disposed)
            {
                handle.Cancel();
                return;
            }

            if (handle.NetworkId != _network.Id)
            {
                handle.Cancel();
                IsConnecting = false;
                Error = Loc.F(Strings.Reconnect_OtherNetwork, handle.NetworkName);
                return;
            }

            _handle?.Cancel();
            _handle = handle;
            Status = Loc.F(Strings.Reconnect_Connecting, handle.MemberName);
            bool connected = await handle.Completion;
            if (_disposed)
            {
                return;
            }

            IsConnecting = false;
            if (connected)
            {
                IsDone = true;
                Status = Loc.F(Strings.Reconnect_Done, handle.MemberName);
            }
            else
            {
                Error = Loc.F(Strings.Reconnect_NotReached, handle.MemberName);
            }
        }
        catch (OperationCanceledException) when (_disposed)
        {
        }
        catch (Exception ex) when (ex is FormatException or InvalidOperationException or OperationCanceledException)
        {
            if (!_disposed)
            {
                IsConnecting = false;
                Error = ex.Message;
            }
        }
        finally
        {
            Release();
        }
    }

    private void Release()
    {
        if (Interlocked.Decrement(ref _inFlight) == 0 && _disposed)
        {
            _cts.Dispose();
        }
    }
}
