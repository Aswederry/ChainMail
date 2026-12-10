using ChainMail.App.Services.Shell;
using ChainMail.App.Resources;
using System.Diagnostics;
using ChainMail.App.Services;
using ChainMail.App.Services.Integration;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

public sealed partial class SettingsDialogViewModel : DialogViewModel
{
    private const int MaxStunServers = 8;

    private readonly NodeSettings _original;

    [ObservableProperty]
    private string _displayName;

    [ObservableProperty]
    private string _udpPort;

    [ObservableProperty]
    private string _stunServers;

    [ObservableProperty]
    private bool _preferForBroadcast;

    [ObservableProperty]
    private bool _markPrivate;

    [ObservableProperty]
    private bool _allowFileSharing;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string? _error;

    [ObservableProperty]
    private bool _minimizeToTray;

    [ObservableProperty]
    private bool _startWithWindows;

    [ObservableProperty]
    private bool _checkForUpdates;

    [ObservableProperty]
    private bool _notifyMemberChanges;

    [ObservableProperty]
    private bool _notifyChat;

    [ObservableProperty]
    private bool _notificationSound;

    /// <summary>0-100; a double because that's what the slider gives.</summary>
    [ObservableProperty]
    private double _notificationVolume;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StartMenuButtonText))]
    private bool _inStartMenu;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ToggleStartMenuCommand))]
    private bool _isWorking;

    [ObservableProperty]
    private string? _integrationStatus;

    private bool _originalStartWithWindows;
    private bool _startupStateKnown;
    private bool _userChangedStartWithWindows;
    private bool _closed;
    private readonly Task _startupLoadTask;

    partial void OnStartWithWindowsChanged(bool value)
    {
        if (!_loadingStartupState)
        {
            _userChangedStartWithWindows = true;
        }
    }

    private bool _loadingStartupState;

    /// <summary>Plays the chime at the chosen volume, so it can be tried before saving.</summary>
    [RelayCommand]
    private void PlaySound() => NotificationChime.Play(arrived: true, (int)Math.Round(NotificationVolume), evenIfBusy: true);

    public SettingsDialogViewModel(MainWindowViewModel owner)
        : base(owner)
    {
        _original = owner.Host.GetSettings();
        _displayName = _original.DisplayName;
        _udpPort = _original.UdpPort.ToString();
        _stunServers = string.Join(Environment.NewLine, _original.StunServers);
        _preferForBroadcast = _original.PreferAdapterForBroadcast;
        _markPrivate = _original.MarkAdapterPrivate;
        NodeIdText = owner.Host.Id == default ? Strings.Settings_NodeIdPending : owner.Host.Id.ToString();
        _minimizeToTray = owner.Preferences.MinimizeToTray;
        _allowFileSharing = owner.Preferences.AllowWindowsFileSharing;
        _checkForUpdates = owner.Preferences.CheckForUpdates;
        _selectedLanguage = Languages.FirstOrDefault(l => l.Code == owner.Preferences.Language) ?? Languages[0];
        _notifyMemberChanges = owner.Preferences.NotifyMemberChanges;
        _notifyChat = owner.Preferences.NotifyChat;
        _notificationSound = owner.Preferences.NotificationSound;
        _notificationVolume = Math.Clamp(owner.Preferences.NotificationVolume, 0, 100);
        _inStartMenu = StartMenuShortcut.Exists;
        _startupLoadTask = LoadStartupStateAsync();
    }

    protected override void Close()
    {
        _closed = true;
        base.Close();
    }

    public string NodeIdText { get; }

    internal UpdatesViewModel Updates => Owner.Updates;

    public string VersionText => Loc.F(Strings.Settings_VersionText, UpdatesViewModel.CurrentVersion);

    public IReadOnlyList<LanguageOption> Languages { get; } = Localization.Available();

    [ObservableProperty]
    private LanguageOption? _selectedLanguage;

    public string DataFolder => AppPaths.Root;

    public bool HasError => Error is not null;

    /// <summary>Start menu and sign-in both install a protected copy in Program Files, which needs administrator rights.</summary>
    public bool CanChangeIntegration => AppInstall.CanInstall;

    public bool CannotChangeIntegration => !CanChangeIntegration;

    public string StartMenuButtonText => InStartMenu ? Strings.Settings_RemoveFromStartMenu : Strings.Settings_AddToStartMenu;

    public string InstallNote => Loc.F(Strings.Settings_InstallNote, AppInstall.Directory);

    private bool CanRun() => !IsWorking;

    private async Task LoadStartupStateAsync()
    {
        try
        {
            bool registered = await Task.Run(StartupTask.IsRegistered);
            _originalStartWithWindows = registered;
            if (!_userChangedStartWithWindows)
            {
                _loadingStartupState = true;
                try
                {
                    StartWithWindows = registered;
                }
                finally
                {
                    _loadingStartupState = false;
                }
            }

            _startupStateKnown = true;
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Settings_StartupCheckFailed, ex.Message));
        }
    }

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task ToggleStartMenu()
    {
        Error = null;
        IntegrationStatus = null;
        IsWorking = true;
        try
        {
            if (InStartMenu)
            {
                await Task.Run(StartMenuShortcut.Remove);
                IntegrationStatus = Strings.Settings_RemovedFromStartMenu;
            }
            else
            {
                await Task.Run(StartMenuShortcut.Create);
                IntegrationStatus = Strings.Settings_AddedToStartMenu;
            }
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Settings_StartMenuFailed, ex));
            Error = Loc.F(Strings.Settings_StartMenuFailed, ex.Message);
        }
        finally
        {
            InStartMenu = StartMenuShortcut.Exists;
            IsWorking = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanRun))]
    private async Task Save()
    {
        Error = null;
        string portText = (UdpPort ?? "").Trim();
        if (!int.TryParse(portText, out int port) || port is < 1 or > 65535)
        {
            Error = Strings.Settings_BadPort;
            return;
        }

        string[] rawServers = (StunServers ?? "")
            .Split(['\r', '\n', ',', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var servers = new List<string>(Math.Min(rawServers.Length, MaxStunServers));
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string entry in rawServers)
        {
            if (!TryValidateStunServer(entry, out string normalized))
            {
                Error = Loc.F(Strings.Settings_BadStun, entry);
                return;
            }

            if (seen.Add(normalized))
            {
                servers.Add(normalized);
                if (servers.Count > MaxStunServers)
                {
                    Error = Loc.F(Strings.Settings_TooManyStun, MaxStunServers);
                    return;
                }
            }
        }

        NodeSettings updated = _original with
        {
            DisplayName = DisplayName ?? "",
            UdpPort = port,
            StunServers = servers.ToArray(),
            PreferAdapterForBroadcast = PreferForBroadcast,
            MarkAdapterPrivate = MarkPrivate,
        };
        IsWorking = true;
        try
        {
            if (!_startupStateKnown && _userChangedStartWithWindows)
            {
                await _startupLoadTask;
            }

            if ((_startupStateKnown || _userChangedStartWithWindows) && StartWithWindows != _originalStartWithWindows)
            {
                await Task.Run(StartWithWindows ? StartupTask.Register : StartupTask.Unregister);
                _originalStartWithWindows = StartWithWindows;
                Log.Info(StartWithWindows ? Strings.Settings_StartupOn : Strings.Settings_StartupOff);
            }

            Owner.Host.UpdateSettings(updated);
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Settings_SaveFailed, ex));
            Error = ex.Message;
            return;
        }
        finally
        {
            IsWorking = false;
        }

        int volume = (int)Math.Round(NotificationVolume);
        if (Owner.Preferences.MinimizeToTray != MinimizeToTray || Owner.Preferences.CheckForUpdates != CheckForUpdates ||
            Owner.Preferences.NotifyMemberChanges != NotifyMemberChanges || Owner.Preferences.NotifyChat != NotifyChat || Owner.Preferences.NotificationSound != NotificationSound ||
            Owner.Preferences.NotificationVolume != volume || Owner.Preferences.AllowWindowsFileSharing != AllowFileSharing)
        {
            Owner.Preferences.NotifyMemberChanges = NotifyMemberChanges;
            Owner.Preferences.NotifyChat = NotifyChat;
            Owner.Preferences.NotificationSound = NotificationSound;
            Owner.Preferences.NotificationVolume = volume;
            Owner.Preferences.MinimizeToTray = MinimizeToTray;
            Owner.Preferences.CheckForUpdates = CheckForUpdates;
            if (Owner.Preferences.AllowWindowsFileSharing != AllowFileSharing)
            {
                Owner.Preferences.AllowWindowsFileSharing = AllowFileSharing;
                Log.Info(AllowFileSharing ? Strings.Settings_FileSharingAllowed : Strings.Settings_FileSharingBlocked);
            }

            Owner.Preferences.Save();
        }

        if (port != _original.UdpPort || PreferForBroadcast != _original.PreferAdapterForBroadcast || MarkPrivate != _original.MarkAdapterPrivate)
        {
            Log.Info(Owner.IsOn
                ? Strings.Settings_SavedRestartNeeded
                : Strings.Settings_SavedWhenOn);
        }

        string? language = SelectedLanguage?.Code;
        bool languageChanged = language != Owner.Preferences.Language;
        if (languageChanged)
        {
            Owner.Preferences.Language = language;
            Owner.Preferences.Save();
        }

        if (!_closed && ReferenceEquals(Owner.Dialog, this))
        {
            Owner.CloseDialog();
        }

        Owner.Refresh();
        if (languageChanged && !_closed)
        {
            Owner.OpenDialog(new ConfirmDialogViewModel(Owner, Strings.Language_RestartTitle, Strings.Language_RestartText, Strings.Language_RestartButton, Owner.Updates.Restart));
        }
    }

    /// <summary>After saving a diagnostics file: where it went.</summary>
    [ObservableProperty]
    private string? _diagnosticsStatus;

    /// <summary>Writes the redacted diagnostics report where the user chooses; nothing is sent anywhere.</summary>
    [RelayCommand]
    private async Task SaveDiagnostics()
    {
        if (Owner.SaveTextFile is not { } save)
        {
            return;
        }

        try
        {
            string report = Services.DiagnosticsReport.Build(Owner);
            string? saved = await save($"ChainMail-diagnostics-{DateTime.Now:yyyy-MM-dd}.txt", report);
            if (saved is not null)
            {
                DiagnosticsStatus = Loc.F(Strings.Settings_DiagnosticsSaved, saved);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Error = ex.Message;
        }
    }

    /// <summary>Where problems are reported: a new GitHub issue, with the form that asks for the diagnostics file.</summary>
    internal static readonly string ReportProblemUrl = $"https://github.com/{Services.Updates.UpdateService.Repository}/issues/new?template=problem.yml";

    /// <summary>
    /// Opens the GitHub issue form in the user's browser, started without ChainMail's administrator rights.
    /// If that isn't possible, copies the link instead.
    /// </summary>
    [RelayCommand]
    private async Task ReportProblem()
    {
        if (Services.Shell.UnelevatedLauncher.OpenUrl(ReportProblemUrl))
        {
            return;
        }

        DiagnosticsStatus = await Owner.CopyAsync(ReportProblemUrl)
            ? Loc.F(Strings.Settings_ReportLinkCopied, ReportProblemUrl)
            : Loc.F(Strings.Settings_ReportLinkShown, ReportProblemUrl);
    }

    /// <summary>
    /// Only where File Explorer can open it. With administrator rights the folder is readable by administrators
    /// alone, because it holds keys that any program running as the user could otherwise decrypt, and
    /// File Explorer never runs as administrator, so it can't open it. The diagnostics file covers what
    /// a user needs from it.
    /// </summary>
    public bool CanOpenDataFolder { get; } = !Environment.IsPrivilegedProcess;

    [RelayCommand]
    private void OpenDataFolder()
    {
        try
        {
            string explorer = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe");
            var psi = new ProcessStartInfo(explorer) { UseShellExecute = false };
            psi.ArgumentList.Add(AppPaths.Root);
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            Error = ex.Message;
        }
    }

    private static bool TryValidateStunServer(string entry, out string normalized)
    {
        normalized = "";
        int colon = entry.LastIndexOf(':');
        string host;
        int port = 3478;
        if (colon >= 0)
        {
            host = entry[..colon];
            if (!int.TryParse(entry[(colon + 1)..], out port) || port is < 1 or > 65535)
            {
                return false;
            }
        }
        else
        {
            host = entry;
        }

        if (host.Length is 0 or > 253 || Uri.CheckHostName(host) is not (UriHostNameType.Dns or UriHostNameType.IPv4))
        {
            return false;
        }

        normalized = $"{host}:{port}";
        return true;
    }
}
