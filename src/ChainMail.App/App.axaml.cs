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
    private NodeHost? _host;
    private MainWindowViewModel? _viewModel;
    private MainWindow? _window;
    private TrayIconController? _tray;
    private UpdatesViewModel? _updates;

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
                Log.Error($"ChainMail couldn't start: {ex}");
                NativeDialogs.ShowError("ChainMail", $"ChainMail couldn't start.\n\n{ex.Message}");
                desktop.Shutdown(3);
                return;
            }

            AppPreferences preferences = AppPreferences.Load();
            _updates = new UpdatesViewModel(
                preferences,
                exitForRestart: () => desktop.Shutdown(),
                isWindowHidden: () => _window?.IsVisible != true);
            _viewModel = new MainWindowViewModel(_host, preferences, _updates);
            _window = new MainWindow { DataContext = _viewModel };
            _window.Closed += (_, _) => desktop.Shutdown();
            desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;

            try
            {
                _tray = new TrayIconController(_viewModel, ShowWindow, () => desktop.Shutdown());
                _window.CanHideToTray = true;
                _updates.UpdateFound += version => _tray.ShowNotification(
                    "ChainMail update available",
                    $"Version {version} is ready to install. Click to open ChainMail and update.",
                    ShowWindow);
            }
            catch (Exception ex)
            {
                Log.Warn($"Couldn't add the notification-area icon: {ex.Message}");
            }

            // Started at sign-in: stay in the tray (or minimized on the taskbar when there's no tray icon).
            bool startHidden = desktop.Args?.Contains(StartupTask.TrayArgument) == true;
            if (!startHidden)
            {
                desktop.MainWindow = _window;
            }
            else if (!(preferences.MinimizeToTray && _window.CanHideToTray))
            {
                _window.WindowState = WindowState.Minimized;
                desktop.MainWindow = _window;
            }

            InstanceActivation.Listen(() => Dispatcher.UIThread.Post(ShowWindow));
            AppInstall.RefreshInBackground();
            if (preferences.Enabled)
            {
                _ = _viewModel.SetPowerAsync(true);
            }

            desktop.Exit += (_, _) =>
            {
                InstanceActivation.Stop();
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
