using System.Security.Cryptography;
using Avalonia.Threading;
using ChainMail.App.Services;
using ChainMail.App.Services.Integration;
using ChainMail.App.Services.Updates;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Protocol;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

/// <summary>
/// Update checks (at start and twice a day, unless turned off), the "update available" banner, and
/// the one-click install. Also offers to install ChainMail when it runs from a download.
/// </summary>
internal sealed partial class UpdatesViewModel : ObservableObject, IDisposable
{
    private static readonly TimeSpan FirstCheckDelay = TimeSpan.FromSeconds(20);
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(12);

    private readonly AppPreferences _preferences;
    private readonly UpdateService _service = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly DispatcherTimer _timer;
    private string? _notifiedVersion;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate), nameof(UpdateText))]
    [NotifyCanExecuteChangedFor(nameof(InstallUpdateCommand))]
    private AvailableUpdate? _available;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckNowCommand), nameof(InstallUpdateCommand), nameof(InstallAppCommand))]
    private bool _isBusy;

    [ObservableProperty]
    private string? _status;

    [ObservableProperty]
    private double _progress;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowInstallOffer))]
    private bool _installOfferDismissed;

    internal UpdatesViewModel(AppPreferences preferences, Action exitForRestart, Func<bool> isWindowHidden)
    {
        _preferences = preferences;
        ExitForRestart = exitForRestart;
        IsWindowHidden = isWindowHidden;
        _installOfferDismissed = preferences.InstallOfferDismissed;
        UpdateService.CleanUpLeftovers();
        _timer = new DispatcherTimer { Interval = FirstCheckDelay };
        _timer.Tick += (_, _) =>
        {
            _timer.Interval = CheckInterval;
            if (_preferences.CheckForUpdates)
            {
                _ = CheckAsync(manual: false);
            }
        };
        _timer.Start();
    }

    /// <summary>A newer release was found by an automatic check (once per version).</summary>
    public event Action<string>? UpdateFound;

    public static string CurrentVersion => ProtocolInfo.AppVersion;

    public bool HasUpdate => Available is not null;

    public string UpdateText => Available is { } update ? $"ChainMail {update.Manifest.Version} is available (you have {CurrentVersion})." : "";

    /// <summary>Running from a download (not Program Files) and not installed yet.</summary>
    public bool ShowInstallOffer => !InstallOfferDismissed && AppInstall.CanInstall && !AppInstall.IsRunningInstalledCopy && !AppInstall.IsRegistered;

    private Action ExitForRestart { get; }

    private Func<bool> IsWindowHidden { get; }

    private bool CanAct() => !IsBusy;

    private bool CanInstallUpdate() => !IsBusy && Available is not null;

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task CheckNow() => CheckAsync(manual: true);

    public async Task CheckAsync(bool manual)
    {
        if (IsBusy)
        {
            return;
        }

        IsBusy = true;
        if (manual)
        {
            Status = "Checking for updates…";
        }

        try
        {
            AvailableUpdate? update = await Task.Run(() => _service.CheckAsync(_stop.Token));
            Available = update;
            if (update is null)
            {
                Status = manual ? $"ChainMail {CurrentVersion} is the latest version." : null;
            }
            else
            {
                Status = null;
                Log.Info($"ChainMail {update.Manifest.Version} is available.");
                if (!manual && _notifiedVersion != update.Manifest.Version)
                {
                    _notifiedVersion = update.Manifest.Version;
                    UpdateFound?.Invoke(update.Manifest.Version);
                }
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UpdateException or CryptographicException or IOException or System.Text.Json.JsonException or KeyNotFoundException or InvalidOperationException)
        {
            if (ex is CryptographicException)
            {
                Log.Warn($"Ignored an update that failed its signature check: {ex.Message}");
            }
            else
            {
                Log.Info($"Update check failed: {ex.Message}");
            }

            if (manual && !_stop.IsCancellationRequested)
            {
                Status = ex is HttpRequestException or TaskCanceledException
                    ? "Couldn't reach GitHub to check for updates."
                    : $"Couldn't check for updates: {ex.Message}";
            }
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanInstallUpdate))]
    private async Task InstallUpdate()
    {
        if (Available is not { } update)
        {
            return;
        }

        IsBusy = true;
        Progress = 0;
        Status = $"Downloading ChainMail {update.Manifest.Version}…";
        var progress = new Progress<double>(value => Progress = value * 100);
        bool hidden = IsWindowHidden();
        try
        {
            await Task.Run(() => _service.InstallAsync(update, progress, hidden, _stop.Token));
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or UpdateException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            Log.Warn($"Update failed: {ex.Message}");
            Status = $"The update didn't install: {ex.Message}";
            IsBusy = false;
            return;
        }

        Status = "Restarting…";
        ExitForRestart();
    }

    [RelayCommand(CanExecute = nameof(CanAct))]
    private async Task InstallApp()
    {
        IsBusy = true;
        Status = null;
        try
        {
            await Task.Run(AppInstall.Install);
            Log.Info($"Installed ChainMail to {AppInstall.Directory}.");
            AppInstall.StartInstalledCopy(IsWindowHidden());
        }
        catch (Exception ex)
        {
            Log.Warn($"Install failed: {ex}");
            Status = $"Couldn't install ChainMail: {ex.Message}";
            IsBusy = false;
            OnPropertyChanged(nameof(ShowInstallOffer));
            return;
        }

        ExitForRestart();
    }

    [RelayCommand]
    private void DismissInstallOffer()
    {
        InstallOfferDismissed = true;
        _preferences.InstallOfferDismissed = true;
        _preferences.Save();
    }

    public void Dispose()
    {
        _timer.Stop();
        _stop.Cancel();
        _service.Dispose();
        _stop.Dispose();
    }
}
