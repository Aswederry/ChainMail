using ChainMail.App.Services.Shell;
using ChainMail.App.Resources;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Threading;
using ChainMail.App.Services;
using ChainMail.App.Services.Integration;
using ChainMail.App.ViewModels;
using ChainMail.App.Views;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App;

public partial class App : Application
{
    private const string T = "ChainMail";

    private NodeHost? _host;
    private MainWindowViewModel? _viewModel;
    private MainWindow? _window;
    private TrayIconController? _tray;
    private UpdatesViewModel? _updates;
    private PingFirewallRule? _pingRule;
    private SharingFirewallRule? _sharingRule;
    private FileSharingBlockRule? _fileSharingBlock;
    private MemberPresenceWatcher? _presence;

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            try
            {
                _host = NodeHost.Load();
            }
            catch (Exception ex)
            {
                Log.Error(Loc.F(Strings.Startup_Failed, ex));
                if (Services.Updates.UpdateService.TryRollBack(desktop.Args ?? []))
                {
                    desktop.Shutdown(3);
                    return;
                }

                NativeDialogs.ShowError(T, Loc.F(Strings.Startup_Failed, ex.Message));
                desktop.Shutdown(3);
                return;
            }

            AppPreferences preferences = AppPreferences.LoadCached();
            _updates = new UpdatesViewModel(
                preferences,
                exitForRestart: () => desktop.Shutdown(),
                isWindowHidden: () => _window?.IsVisible != true);
            _viewModel = new MainWindowViewModel(_host, preferences, _updates);
            _window = new MainWindow { DataContext = _viewModel };
            _window.Closed += (_, _) => desktop.Shutdown();
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;

            // Chat and presence work without a tray icon; only their notifications need one.
            _host.ChatReceived += message => Dispatcher.UIThread.Post(() => _viewModel.OnChatMessage(message));
            _presence = new MemberPresenceWatcher(_host);
            _presence.MemberChanged += (network, name, online) => Dispatcher.UIThread.Post(() => _viewModel.OnMemberChanged(network, name, online));

            try
            {
                TrayIconController tray = new(_viewModel, ShowWindow, () => desktop.Shutdown());
                _tray = tray;
                _window.CanHideToTray = () => tray.IsAvailable;
                tray.Unavailable += () =>
                {
                    // Started hidden, but there's no tray icon to come back from: show it on the taskbar.
                    if (!_window.IsVisible)
                    {
                        _window.WindowState = WindowState.Minimized;
                        desktop.MainWindow ??= _window;
                        _window.Show();
                    }
                };
                void Notify(string title, string text, bool arrived, Action? open = null)
                {
                    tray.ShowNotification(title, text, () =>
                    {
                        ShowWindow();
                        open?.Invoke();
                    });
                    if (preferences.NotificationSound)
                    {
                        NotificationChime.Play(arrived, preferences.NotificationVolume);
                    }
                }

                _viewModel.NotificationRequested += (title, text, open) => Notify(title, text, arrived: true, open);
                _updates.UpdateFound += version => Notify(Strings.Update_NotificationTitle, Loc.F(Strings.Update_NotificationText, version), arrived: true);
                _presence!.Changed += (title, text, arrived) => Dispatcher.UIThread.Post(() =>
                {
                    if (preferences.NotifyMemberChanges)
                    {
                        Notify(title, text, arrived);
                    }
                });
            }
            catch (Exception ex)
            {
                Log.Warn(Loc.F(Strings.Tray_AddFailed, ex.Message));
            }

            // Started at sign-in: stay in the tray (or minimized on the taskbar when there's no tray icon).
            bool startHidden = desktop.Args?.Contains(StartupTask.TrayArgument) == true;
            if (!startHidden)
            {
                desktop.MainWindow = _window;
            }
            else if (!(preferences.MinimizeToTray && _tray is not null))
            {
                _window.WindowState = WindowState.Minimized;
                desktop.MainWindow = _window;
            }

            InstanceActivation.Listen(() => Dispatcher.UIThread.Post(ShowWindow));
            UpdatesViewModel.OnStartedSuccessfully();
            _pingRule = new PingFirewallRule(_host);
            _sharingRule = new SharingFirewallRule(_host);
            _fileSharingBlock = new FileSharingBlockRule(_host);
            AppInstall.RefreshInBackground();
            if (preferences.Enabled)
            {
                _ = _viewModel.SetPowerAsync(true);
            }

            desktop.Exit += (_, _) =>
            {
                InstanceActivation.Stop();
                NotificationChime.Stop();
                _pingRule?.Dispose();
                _sharingRule?.Dispose();
                _fileSharingBlock?.Dispose();
                _presence?.Dispose();
                _tray?.Dispose();
                _updates.Dispose();
                _viewModel.Dispose();
                _host.Dispose();
            };
        }

        base.OnFrameworkInitializationCompleted();
    }

    private void ShowWindow()
    {
        if (_window is null)
        {
            return;
        }

        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop && desktop.MainWindow is null)
        {
            desktop.MainWindow = _window;
        }

        _window.ShowFromTray();
    }
}
