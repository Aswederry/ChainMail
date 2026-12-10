using ChainMail.App.Resources;
using System.Collections.ObjectModel;
using Avalonia.Threading;
using ChainMail.App.Services;
using ChainMail.App.ViewModels.Dialogs;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

public sealed partial class MainWindowViewModel : ObservableObject, IDisposable
{
    private const int MaxLogLines = 256;

    private readonly NodeHost _host;
    private readonly List<string> _rawLogLines = [];
    private readonly DispatcherTimer _timer;
    private readonly Lock _pendingLogsGate = new();
    private readonly Queue<string> _pendingLogs = new();
    private readonly List<string> _flushScratch = new();
    private int _logFlushScheduled;
    private bool _disposed;
    private bool _lastHasNetworks;
    private bool _powerSwitch;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelection))]
    [NotifyCanExecuteChangedFor(nameof(InviteCommand), nameof(LeaveCommand), nameof(ShareDeviceCommand), nameof(ReconnectCommand))]
    private NetworkViewModel? _selectedNetwork;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDialog))]
    private DialogViewModel? _dialog;

    [ObservableProperty]
    private string _displayName = "";

    [ObservableProperty]
    private string _adapterStatus = "";

    [ObservableProperty]
    private bool _adapterReady;

    /// <summary>On, but running without the virtual adapter.</summary>
    [ObservableProperty]
    private bool _adapterMissing;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPublicEndpoint))]
    private string? _publicEndpoint;

    [ObservableProperty]
    private string _udpPortText = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAdapterProblem))]
    private string? _adapterProblem;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOff), nameof(PowerStatusText), nameof(CanUseNetwork))]
    [NotifyCanExecuteChangedFor(nameof(CreateNetworkCommand), nameof(JoinNetworkCommand), nameof(InviteCommand), nameof(LeaveCommand), nameof(ShareDeviceCommand), nameof(ReconnectCommand))]
    private bool _isOn;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsOff), nameof(PowerStatusText), nameof(CanUseNetwork), nameof(CanTogglePower))]
    [NotifyCanExecuteChangedFor(nameof(CreateNetworkCommand), nameof(JoinNetworkCommand), nameof(InviteCommand), nameof(LeaveCommand), nameof(OpenSettingsCommand), nameof(ShareDeviceCommand), nameof(ReconnectCommand))]
    private bool _isBusy;

    partial void OnIsOnChanged(bool value) => PushCanAct();

    partial void OnIsBusyChanged(bool value) => PushCanAct();

    /// <summary>Tells every network whether ChainMail is running, so its buttons grey out at once while it is off or switching.</summary>
    private void PushCanAct()
    {
        foreach (NetworkViewModel network in Networks)
        {
            network.SetCanAct(CanUseNetwork);
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasPowerError))]
    private string? _powerError;

    [ObservableProperty]
    private bool _showAddressesInLog;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasNatWarning))]
    private string? _natWarning;

    internal MainWindowViewModel(NodeHost host, AppPreferences preferences, UpdatesViewModel updates)
    {
        _host = host;
        Preferences = preferences;
        Updates = updates;

        // Subscribe before reading recent entries so nothing logged during startup is missed.
        Log.EntryAdded += OnLogEntry;
        LogEntry[] recent = Log.GetRecent();
        int start = Math.Max(0, recent.Length - MaxLogLines);
        for (int i = start; i < recent.Length; i++)
        {
            AddLogLine(recent[i].ToString());
        }

        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Refresh());
        _timer.Start();
        Refresh();
    }

    internal NodeHost Host => _host;

    internal AppPreferences Preferences { get; }

    internal UpdatesViewModel Updates { get; }

    /// <summary>The running node. Commands that need it are disabled while ChainMail is off.</summary>
    internal MeshNode Node => _host.Node ?? throw new InvalidOperationException(Strings.Main_IsOffError);

    public ObservableCollection<NetworkViewModel> Networks { get; } = [];

    public ObservableCollection<string> LogLines { get; } = [];

    public bool HasAdapterProblem => AdapterProblem is not null;

    public bool HasPublicEndpoint => PublicEndpoint is not null;

    public bool HasPowerError => PowerError is not null;

    /// <summary>Off and not on its way back on: the "ChainMail is off" banner.</summary>
    public bool IsOff => !IsOn && !IsBusy;

    public bool CanUseNetwork => IsOn && !IsBusy;

    public bool CanTogglePower => !IsBusy;

    public string PowerStatusText => IsBusy ? (IsOn ? Strings.Power_TurningOff : Strings.Power_TurningOn) : IsOn ? Strings.Common_On : Strings.Common_Off;

    /// <summary>Bound to the header switch. Flipping it turns ChainMail on or off in the background.</summary>
    public bool PowerSwitch
    {
        get => _powerSwitch;
        set
        {
            if (value != _powerSwitch)
            {
                _ = SetPowerAsync(value);
            }
        }
    }

    /// <summary>Raised when the window (or tray) should reflect a power change.</summary>
    public event EventHandler? PowerChanged;

    public bool HasSelection => SelectedNetwork is not null;

    public bool HasNetworks => Networks.Count > 0;

    public bool HasDialog => Dialog is not null;

    public bool HasNatWarning => NatWarning is not null;

    /// <summary>Set by the window; the view model has no access to the clipboard itself.</summary>
    public Func<string, Task<bool>>? CopyToClipboard { get; set; }

    /// <summary>Asks where to save a text file (suggested name, contents); returns the chosen file's name, or null if cancelled. Set by the window.</summary>
    public Func<string, string, Task<string?>>? SaveTextFile { get; set; }

    public async Task<bool> CopyAsync(string? text)
    {
        if (CopyToClipboard is null || string.IsNullOrEmpty(text))
        {
            return false;
        }

        try
        {
            return await CopyToClipboard(text);
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Log_ClipboardFailed, ex.Message));
            return false;
        }
    }

    public void CloseDialog()
    {
        (Dialog as IDisposable)?.Dispose();
        Dialog = null;
    }

    internal void OpenDialog(DialogViewModel dialog)
    {
        (Dialog as IDisposable)?.Dispose();
        Dialog = dialog;
    }

    public void SetPollingPaused(bool paused)
    {
        if (_disposed)
        {
            return;
        }

        if (paused)
        {
            _timer.Stop();
        }
        else if (!_timer.IsEnabled)
        {
            _timer.Start();
            Refresh();
        }
    }

    public void ShowNetwork(NetworkId id)
    {
        Refresh();
        for (int i = 0; i < Networks.Count; i++)
        {
            if (Networks[i].Id == id)
            {
                SelectedNetwork = Networks[i];
                return;
            }
        }
    }

    private bool? _lastUdpPortOn;
    private int _lastUdpPortValue;

    /// <summary>The node's state, or the saved one while ChainMail is off.</summary>
    internal NodeSnapshot GetSnapshot() => _host.GetSnapshot();

    public void Refresh()
    {
        NodeSnapshot snapshot = GetSnapshot();
        bool on = _host.IsOn;
        DisplayName = snapshot.DisplayName;
        AdapterReady = snapshot.TunnelAvailable;
        AdapterMissing = on && !snapshot.TunnelAvailable;
        AdapterStatus = snapshot.TunnelAvailable ? Strings.Adapter_Ready : on ? Strings.Adapter_Missing : Strings.Adapter_Off;
        AdapterProblem = on ? _host.AdapterProblem : null;
        PublicEndpoint = snapshot.PublicEndpoint;
        if (!_lastUdpPortOn.HasValue || _lastUdpPortOn.Value != on || _lastUdpPortValue != snapshot.UdpPort)
        {
            _lastUdpPortOn = on;
            _lastUdpPortValue = snapshot.UdpPort;
            UdpPortText = on ? Loc.F(Strings.Main_UdpPort, snapshot.UdpPort) : Strings.Main_NotListening;
        }

        NatWarning = snapshot.LooksSymmetricNat
            ? Strings.Main_SymmetricNatWarning
            : null;

        for (int i = Networks.Count - 1; i >= 0; i--)
        {
            NetworkId id = Networks[i].Id;
            bool stillPresent = false;
            for (int j = 0; j < snapshot.Networks.Count; j++)
            {
                if (snapshot.Networks[j].Id == id)
                {
                    stillPresent = true;
                    break;
                }
            }

            if (!stillPresent)
            {
                if (SelectedNetwork == Networks[i])
                {
                    SelectedNetwork = null;
                }

                Networks.RemoveAt(i);
            }
        }

        for (int i = 0; i < snapshot.Networks.Count; i++)
        {
            NetworkSnapshot network = snapshot.Networks[i];
            NetworkViewModel? item = null;
            for (int j = 0; j < Networks.Count; j++)
            {
                if (Networks[j].Id == network.Id)
                {
                    item = Networks[j];
                    break;
                }
            }

            if (item is null)
            {
                item = new NetworkViewModel(network.Id, CopyAsync, SetNetworkOn, ManageMember, SetInvitesAdminsOnly, SendChat, StopSharing);
                Networks.Insert(Math.Min(i, Networks.Count), item);
            }

            item.Update(network, CanUseNetwork);
        }

        if (SelectedNetwork is null && Networks.Count > 0)
        {
            SelectedNetwork = Networks[0];
        }

        NotifyNetworkCommandsIfChanged();

        bool hasNetworks = Networks.Count > 0;
        if (hasNetworks != _lastHasNetworks)
        {
            _lastHasNetworks = hasNetworks;
            OnPropertyChanged(nameof(HasNetworks));
        }

        Dialog?.OnRefresh(snapshot);
    }

    private (NetworkViewModel? Network, bool Joining, bool On, bool CanInvite, bool CanShare) _lastCommandState;

    /// <summary>
    /// Invite, Reconnect and Share a device depend on the selected network's state, which changes in its
    /// Update without telling the commands (after joining, for instance): re-evaluate them when it does.
    /// </summary>
    private void NotifyNetworkCommandsIfChanged()
    {
        NetworkViewModel? network = SelectedNetwork;
        var state = (network, network?.IsJoining ?? false, network?.IsOn ?? false, network?.CanInvite ?? false, network?.CanShare ?? false);
        if (state != _lastCommandState)
        {
            _lastCommandState = state;
            InviteCommand.NotifyCanExecuteChanged();
            ReconnectCommand.NotifyCanExecuteChanged();
            ShareDeviceCommand.NotifyCanExecuteChanged();
        }
    }

    /// <summary>Turns ChainMail on or off and remembers the choice for next time.</summary>
    public async Task SetPowerAsync(bool on)
    {
        if (IsBusy || on == _host.IsOn)
        {
            SyncPowerSwitch();
            return;
        }

        IsBusy = true;
        PowerError = null;
        _powerSwitch = on;
        OnPropertyChanged(nameof(PowerSwitch));
        if (!on)
        {
            CloseDialog();
        }

        try
        {
            await Task.Run(on ? _host.TurnOn : _host.TurnOff);
            if (Preferences.Enabled != on)
            {
                Preferences.Enabled = on;
                Preferences.Save();
            }
        }
        catch (Exception ex)
        {
            Log.Error(Loc.F(on ? Strings.Power_TurnOnFailed : Strings.Power_TurnOffFailed, ex));
            PowerError = Loc.F(on ? Strings.Power_TurnOnFailed : Strings.Power_TurnOffFailed, ex.Message);
        }
        finally
        {
            IsBusy = false;
            IsOn = _host.IsOn;
            SyncPowerSwitch();
            Refresh();
            PowerChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    [RelayCommand]
    private Task TurnOn() => SetPowerAsync(true);

    private void SyncPowerSwitch()
    {
        if (_powerSwitch != _host.IsOn)
        {
            _powerSwitch = _host.IsOn;
            OnPropertyChanged(nameof(PowerSwitch));
        }
    }

    [RelayCommand(CanExecute = nameof(CanUseNetwork))]
    private void CreateNetwork() => OpenDialog(new CreateNetworkDialogViewModel(this));

    [RelayCommand(CanExecute = nameof(CanUseNetwork))]
    private void JoinNetwork() => OpenDialog(new JoinDialogViewModel(this));

    private bool CanUseSelectedNetwork() => CanUseNetwork && SelectedNetwork is not null;

    private bool CanInvite() => CanUseSelectedNetwork() && SelectedNetwork!.IsOn && SelectedNetwork.CanInvite;

    private bool CanReconnect() => CanUseSelectedNetwork() && SelectedNetwork is { IsOn: true, IsJoining: false };

    /// <summary>A code that lets the other members reach this computer again after everyone's address changed.</summary>
    [RelayCommand(CanExecute = nameof(CanReconnect))]
    private void Reconnect()
    {
        if (CanReconnect())
        {
            OpenDialog(new ReconnectDialogViewModel(this, SelectedNetwork!));
        }
    }

    private bool CanShareDevice() => CanUseNetwork && SelectedNetwork is { CanShare: true };

    [RelayCommand(CanExecute = nameof(CanShareDevice))]
    private void ShareDevice()
    {
        if (CanUseNetwork && SelectedNetwork is { CanShare: true } network)
        {
            OpenDialog(new ShareDeviceDialogViewModel(this, network));
        }
    }

    private void StopSharing(NetworkViewModel network, uint id) => RunNodeAction(() => Node.StopSharing(network.Id, id));

    [RelayCommand(CanExecute = nameof(CanInvite))]
    private void Invite()
    {
        if (SelectedNetwork is { IsJoining: false } network)
        {
            OpenDialog(new InviteDialogViewModel(this, network));
        }
    }

    [RelayCommand(CanExecute = nameof(CanUseSelectedNetwork))]
    private void Leave()
    {
        if (SelectedNetwork is not { } network)
        {
            return;
        }

        OpenDialog(new ConfirmDialogViewModel(
            this,
            Loc.F(Strings.Leave_Title, network.Name),
            Strings.Leave_Text,
            Strings.Main_Leave,
            () =>
            {
                Node.LeaveNetwork(network.Id);
                Refresh();
            }));
    }

    /// <summary>A Windows notification to show: (title, text, what clicking it opens besides the window).</summary>
    public event Action<string, string, Action?>? NotificationRequested;

    internal void Notify(string title, string text, Action? open = null) => NotificationRequested?.Invoke(title, text, open);

    public const int MembersTab = 0;
    public const int ChatTab = 1;

    /// <summary>The tab shown for the selected network: members, chat or devices.</summary>
    [ObservableProperty]
    private int _selectedTab;

    /// <summary>Whether the window has the focus; set by the window.</summary>
    public bool IsWindowActive
    {
        get => _isWindowActive;
        set
        {
            _isWindowActive = value;
            MarkChatRead();
        }
    }

    private bool _isWindowActive;

    partial void OnSelectedTabChanged(int value) => MarkChatRead();

    partial void OnSelectedNetworkChanged(NetworkViewModel? value) => MarkChatRead();

    /// <summary>Whether this network's chat is on screen.</summary>
    private bool IsChatInView(NetworkViewModel network) => IsWindowActive && SelectedNetwork == network && SelectedTab == ChatTab;

    private void MarkChatRead()
    {
        if (SelectedNetwork is { } network && IsChatInView(network))
        {
            network.Chat.Unread = 0;
        }
    }

    /// <summary>A message arrived (on the UI thread).</summary>
    internal void OnChatMessage(ChatMessage message)
    {
        if (Networks.FirstOrDefault(n => n.Id == message.Network) is not { } network)
        {
            return;
        }

        network.Chat.AddMessage(message.Name, message.Text, message.At, mine: false);
        if (IsChatInView(network))
        {
            return;
        }

        network.Chat.Unread++;
        if (Preferences.NotifyChat)
        {
            string text = message.Text.Length > 200 ? message.Text[..(char.IsHighSurrogate(message.Text[199]) ? 199 : 200)] + "…" : message.Text;
            Notify(Loc.F(Strings.Chat_NotificationTitle, message.Name, network.Name), text, () => OpenChat(network));
        }
    }

    /// <summary>A member came online or went offline: a note in that network's chat.</summary>
    internal void OnMemberChanged(NetworkId id, string name, bool online)
    {
        if (Networks.FirstOrDefault(n => n.Id == id) is { } network)
        {
            network.Chat.AddNote(Loc.F(online ? Strings.Chat_CameOnline : Strings.Chat_WentOffline, name));
        }
    }

    private void OpenChat(NetworkViewModel network)
    {
        SelectedNetwork = network;
        SelectedTab = ChatTab;
    }

    private void SendChat(NetworkViewModel network, string text)
    {
        ChatSendResult result;
        try
        {
            result = Node.SendChat(network.Id, text);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            network.Chat.AddNote(ex.Message);
            return;
        }

        network.Chat.AddMessage(DisplayName, text, DateTimeOffset.Now, mine: true);
        foreach ((NodeId id, string name) in result.TooOld)
        {
            network.Chat.NoteTooOld(id.ToString(), name);
        }

        if (result.Sent == 0 && result.TooOld.Count == 0)
        {
            network.Chat.AddNote(Strings.Chat_NobodyOnline);
        }
    }

    private void ManageMember(NetworkViewModel network, MemberViewModel member, MemberCommand command)
    {
        if (command == MemberCommand.CheckConnection)
        {
            OpenDialog(new ConnectionCheckDialogViewModel(this, network, member.Id));
            return;
        }

        if (command == MemberCommand.Remove)
        {
            OpenDialog(new ConfirmDialogViewModel(
                this,
                Loc.F(Strings.Remove_Title, member.Name, network.Name),
                Loc.F(Strings.Remove_Text, member.Name),
                Strings.Remove_Button,
                () => RunNodeAction(() => Node.RemoveMember(network.Id, member.Id))));
            return;
        }

        RunNodeAction(() => Node.SetAdmin(network.Id, member.Id, command == MemberCommand.MakeAdmin));
    }

    private void SetInvitesAdminsOnly(NetworkId id, bool adminsOnly) => RunNodeAction(() => Node.SetInvitesAdminsOnly(id, adminsOnly));

    /// <summary>Runs a change on the node; a refusal (no longer allowed, network switched off) goes to the log.</summary>
    private void RunNodeAction(Action action)
    {
        try
        {
            action();
        }
        catch (InvalidOperationException ex)
        {
            Log.Warn(ex.Message);
        }

        Refresh();
        InviteCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    private void SetNetworkOn(NetworkId id, bool on)
    {
        try
        {
            Node.SetNetworkOn(id, on);
        }
        catch (InvalidOperationException ex)
        {
            Log.Warn(ex.Message);
        }

        Refresh();
        InviteCommand.NotifyCanExecuteChanged();
        ReconnectCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand(CanExecute = nameof(CanTogglePower))]
    private void OpenSettings() => OpenDialog(new SettingsDialogViewModel(this));

    [RelayCommand]
    private Task CopyLog() => CopyAsync(string.Join(Environment.NewLine, LogLines));

    partial void OnShowAddressesInLogChanged(bool value)
    {
        LogLines.Clear();
        foreach (string line in _rawLogLines)
        {
            LogLines.Add(value ? line : AddressMask.Mask(line));
        }
    }

    private void AddLogLine(string line)
    {
        _rawLogLines.Add(line);
        LogLines.Add(ShowAddressesInLog ? line : AddressMask.Mask(line));
        while (_rawLogLines.Count > MaxLogLines)
        {
            _rawLogLines.RemoveAt(0);
            LogLines.RemoveAt(0);
        }
    }

    private void OnLogEntry(LogEntry entry)
    {
        lock (_pendingLogsGate)
        {
            if (_disposed)
            {
                return;
            }

            if (_pendingLogs.Count >= MaxLogLines)
            {
                _pendingLogs.Dequeue();
            }

            _pendingLogs.Enqueue(entry.ToString());
        }

        if (Interlocked.Exchange(ref _logFlushScheduled, 1) == 0)
        {
            Dispatcher.UIThread.Post(FlushPendingLogs, DispatcherPriority.Background);
        }
    }

    private void FlushPendingLogs()
    {
        Interlocked.Exchange(ref _logFlushScheduled, 0);
        _flushScratch.Clear();
        lock (_pendingLogsGate)
        {
            if (_disposed || _pendingLogs.Count == 0)
            {
                return;
            }

            while (_pendingLogs.Count > 0)
            {
                _flushScratch.Add(_pendingLogs.Dequeue());
            }
        }

        for (int i = 0; i < _flushScratch.Count; i++)
        {
            AddLogLine(_flushScratch[i]);
        }

        _flushScratch.Clear();
    }

    public void Dispose()
    {
        lock (_pendingLogsGate)
        {
            _disposed = true;
            _pendingLogs.Clear();
        }

        _timer.Stop();
        Log.EntryAdded -= OnLogEntry;
        (Dialog as IDisposable)?.Dispose();
        Dialog = null;
    }
}
