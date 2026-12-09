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
    [NotifyPropertyChangedFor(nameof(StartMenuButtonText))]
    private bool _inStartMenu;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SaveCommand), nameof(ToggleStartMenuCommand))]
    private bool _isWorking;

    [ObservableProperty]
    private string? _integrationStatus;

    private bool _originalStartWithWindows;
    private bool _startupStateKnown;

    public SettingsDialogViewModel(MainWindowViewModel owner)
        : base(owner)
    {
        _original = owner.Host.GetSettings();
        _displayName = _original.DisplayName;
        _udpPort = _original.UdpPort.ToString();
        _stunServers = string.Join(Environment.NewLine, _original.StunServers);
        _preferForBroadcast = _original.PreferAdapterForBroadcast;
        _markPrivate = _original.MarkAdapterPrivate;
        NodeIdText = owner.Host.Id == default ? "Created the first time ChainMail is turned on" : owner.Host.Id.ToString();
        _minimizeToTray = owner.Preferences.MinimizeToTray;
        _checkForUpdates = owner.Preferences.CheckForUpdates;
        _notifyMemberChanges = owner.Preferences.NotifyMemberChanges;
        _inStartMenu = StartMenuShortcut.Exists;
        _ = LoadStartupStateAsync();
    }

    public string NodeIdText { get; }

    internal UpdatesViewModel Updates => Owner.Updates;

    public string CurrentVersion => UpdatesViewModel.CurrentVersion;

    public string DataFolder => AppPaths.Root;

    public bool HasError => Error is not null;

    /// <summary>Start menu and sign-in both install a protected copy in Program Files, which needs administrator rights.</summary>
    public bool CanChangeIntegration => AppInstall.CanInstall;

    public bool CannotChangeIntegration => !CanChangeIntegration;

    public string StartMenuButtonText => InStartMenu ? "Remove from Start menu" : "Add to Start menu";

    public string InstallFolder => AppInstall.Directory;

    private bool CanRun() => !IsWorking;

    private async Task LoadStartupStateAsync()
    {
        try
        {
            bool registered = await Task.Run(StartupTask.IsRegistered);
            _originalStartWithWindows = registered;
            StartWithWindows = registered;
            _startupStateKnown = true;
        }
        catch (Exception ex)
        {
            Log.Warn($"Couldn't check whether ChainMail starts with Windows: {ex.Message}");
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
                IntegrationStatus = "Removed from the Start menu.";
            }
            else
            {
                await Task.Run(StartMenuShortcut.Create);
                IntegrationStatus = "Added to the Start menu.";
            }
        }
        catch (Exception ex)
        {
            Log.Warn($"Couldn't change the Start menu shortcut: {ex}");
            Error = $"Couldn't change the Start menu shortcut: {ex.Message}";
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
            Error = "The UDP port must be a number from 1 to 65535.";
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
                Error = $"Invalid STUN server \"{entry}\". Use host:port (for example stun.cloudflare.com:3478).";
                return;
            }

            if (seen.Add(normalized))
            {
                servers.Add(normalized);
                if (servers.Count > MaxStunServers)
                {
                    Error = $"You can configure at most {MaxStunServers} STUN servers.";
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
            if (_startupStateKnown && StartWithWindows != _originalStartWithWindows)
            {
                await Task.Run(StartWithWindows ? StartupTask.Register : StartupTask.Unregister);
                _originalStartWithWindows = StartWithWindows;
                Log.Info(StartWithWindows ? "ChainMail will start when you sign in to Windows." : "ChainMail won't start with Windows anymore.");
            }

            Owner.Host.UpdateSettings(updated);
        }
        catch (Exception ex)
        {
            Log.Warn($"Couldn't save settings: {ex}");
            Error = ex.Message;
            return;
        }
        finally
        {
            IsWorking = false;
        }

        if (Owner.Preferences.MinimizeToTray != MinimizeToTray || Owner.Preferences.CheckForUpdates != CheckForUpdates ||
            Owner.Preferences.NotifyMemberChanges != NotifyMemberChanges)
        {
            Owner.Preferences.NotifyMemberChanges = NotifyMemberChanges;
            Owner.Preferences.MinimizeToTray = MinimizeToTray;
            Owner.Preferences.CheckForUpdates = CheckForUpdates;
            Owner.Preferences.Save();
        }

        if (port != _original.UdpPort || PreferForBroadcast != _original.PreferAdapterForBroadcast || MarkPrivate != _original.MarkAdapterPrivate)
        {
            Log.Info(Owner.IsOn
                ? "Saved. The port and adapter options take effect after you turn ChainMail off and on again."
                : "Saved. The port and adapter options take effect when you turn ChainMail on.");
        }

        Owner.CloseDialog();
        Owner.Refresh();
    }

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
