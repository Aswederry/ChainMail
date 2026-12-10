using ChainMail.App.Resources;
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
    private static readonly TimeSpan TimerInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(12);
    private static readonly TimeSpan ShutdownWait = TimeSpan.FromSeconds(15);

    private readonly AppPreferences _preferences;
    private readonly UpdateService _service = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly DispatcherTimer _timer;
    private DateTime _lastCheck = DateTime.MinValue;
    private string? _notifiedVersion;
    private Task? _swap;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasUpdate), nameof(UpdateText))]
    [NotifyCanExecuteChangedFor(nameof(InstallUpdateCommand))]
    private AvailableUpdate? _available;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(CheckNowCommand), nameof(InstallUpdateCommand), nameof(InstallAppCommand))]
    private bool _isBusy;

    [ObservableProperty]
    private bool _isDownloading;

    /// <summary>Result of the last check or update attempt (Settings and the update bar).</summary>
    [ObservableProperty]
    private string? _status;

    /// <summary>Result of the last install attempt (install bar).</summary>
    [ObservableProperty]
    private string? _installStatus;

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
        _timer = new DispatcherTimer { Interval = FirstCheckDelay };
        _timer.Tick += (_, _) =>
        {
            _timer.Interval = TimerInterval;
            if (_preferences.CheckForUpdates && DateTime.UtcNow - _lastCheck >= CheckInterval)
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

    public string UpdateText => Available is { } update ? Loc.F(Strings.Update_Available, update.Manifest.Version, CurrentVersion) : "";

    /// <summary>Running from a download (not Program Files) and not installed yet.</summary>
    public bool ShowInstallOffer => !InstallOfferDismissed && AppInstall.CanInstall && !AppInstall.IsRunningInstalledCopy && !AppInstall.IsRegistered;

    private Action ExitForRestart { get; }

    private Func<bool> IsWindowHidden { get; }

    private bool CanAct() => !IsBusy;

    private bool CanInstallUpdate() => !IsBusy && Available is not null;

    /// <summary>This copy started properly, so what a previous update kept for rolling back can go.</summary>
    public static void OnStartedSuccessfully() => _ = Task.Run(UpdateService.CleanUpLeftovers);

    [RelayCommand(CanExecute = nameof(CanAct))]
    private Task CheckNow() => CheckAsync(manual: true);

    public async Task CheckAsync(bool manual)
    {
        if (IsBusy || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        IsBusy = true;
        _lastCheck = DateTime.UtcNow;
        if (manual)
        {
            Status = Strings.Update_Checking;
        }

        CancellationToken token;
        try
        {
            token = _stop.Token;
        }
        catch (ObjectDisposedException)
        {
            IsBusy = false;
            return;
        }

        try
        {
            AvailableUpdate? update = await Task.Run(() => _service.CheckAsync(token), token);
            if (token.IsCancellationRequested || Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            Available = update;
            if (update is null)
            {
                if (manual)
                {
                    Status = Loc.F(Strings.Update_UpToDate, CurrentVersion);
                }
            }
            else
            {
                if (manual)
                {
                    Status = null;
                }

                Log.Info(Loc.F(Strings.Update_AvailableLog, update.Manifest.Version));
                if (!manual && _notifiedVersion != update.Manifest.Version)
                {
                    _notifiedVersion = update.Manifest.Version;
                    UpdateFound?.Invoke(update.Manifest.Version);
                }
            }
        }
        catch (Exception ex) when (!token.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
        {
            // Anything a server sends must not take the app down.
            if (ex is CryptographicException)
            {
                Log.Warn(Loc.F(Strings.Update_BadSignature, ex.Message));
            }
            else
            {
                Log.Info(Loc.F(Strings.Update_CheckFailedLog, ex.Message));
            }

            if (manual)
            {
                Status = ex is HttpRequestException or OperationCanceledException
                    ? Strings.Update_Unreachable
                    : Loc.F(Strings.Update_CheckFailed, ex.Message);
            }
        }
        catch (Exception)
        {
            // Shutting down.
        }
        finally
        {
            IsBusy = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanInstallUpdate))]
    private async Task InstallUpdate()
    {
        if (Available is not { } update || Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        CancellationToken token;
        try
        {
            token = _stop.Token;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        IsBusy = true;
        IsDownloading = true;
        Progress = 0;
        Status = Loc.F(Strings.Update_Downloading, update.Manifest.Version);
        var progress = new Progress<double>(value => Progress = value * 100);
        try
        {
            string download = await Task.Run(() => _service.DownloadAsync(update, progress, token), token);
            token.ThrowIfCancellationRequested();

            // Decided now, not before the download: the window may have been hidden meanwhile.
            bool hidden = IsWindowHidden();
            Status = Strings.Common_Installing;
            _swap = Task.Run(() => UpdateService.SwapAndStart(update, download, hidden));
            await _swap;
        }
        catch (Exception ex) when (!token.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
        {
            Log.Warn(Loc.F(Strings.Update_Failed, ex.Message));
            Status = ex is OperationCanceledException
                ? Strings.Update_TimedOut
                : Loc.F(Strings.Update_NotInstalled, ex.Message);
            IsDownloading = false;
            IsBusy = false;
            return;
        }
        catch (Exception)
        {
            return; // Shutting down.
        }

        Status = Strings.Common_Restarting;
        ExitForRestart();
    }

    [RelayCommand(CanExecute = nameof(CanAct))]
    private async Task InstallApp()
    {
        IsBusy = true;
        InstallStatus = Strings.Common_Installing;
        try
        {
            await Task.Run(AppInstall.Install);
            Log.Info(Loc.F(Strings.Install_Done, AppInstall.Directory));
            AppInstall.StartInstalledCopy(IsWindowHidden());
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Install_Failed, ex));
            InstallStatus = Loc.F(Strings.Install_Failed, ex.Message);
            IsBusy = false;
            OnPropertyChanged(nameof(ShowInstallOffer));
            return;
        }

        ExitForRestart();
    }

    /// <summary>Starts a fresh copy of ChainMail and exits this one (for example after a language change).</summary>
    public void Restart()
    {
        string? exePath;
        if (AppInstall.CanInstall && (AppInstall.IsRunningInstalledCopy || File.Exists(AppInstall.ExePath)))
        {
            // When elevated and installed, always prefer the protected Program Files copy rather than
            // relaunching from a user-writable folder like Downloads.
            exePath = AppInstall.ExePath;
        }
        else
        {
            exePath = Environment.ProcessPath;
        }

        if (exePath is null)
        {
            return;
        }

        try
        {
            Win32Security.EnsureNoReparsePoints(Path.GetDirectoryName(exePath)!, rejectUnc: true);
            UpdateService.Start(exePath, IsWindowHidden());
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or UpdateException or InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Log.Warn(ex.Message);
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

    private int _disposed;

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _timer.Stop();
        try
        {
            _stop.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        // A swap that has begun must finish, or ChainMail.exe could be left missing.
        try
        {
            _swap?.Wait(ShutdownWait);
        }
        catch (AggregateException)
        {
            // Already reported.
        }

        _service.Dispose();
        _stop.Dispose();
    }
}
