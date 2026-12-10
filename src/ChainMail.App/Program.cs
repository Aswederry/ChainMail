using ChainMail.App.Resources;
using System.Runtime.InteropServices;
using Avalonia;
using ChainMail.App.Services;
using ChainMail.Core.Diagnostics;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace ChainMail.App;

internal static class Program
{
    private const string T = "ChainMail";

    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            Win32Security.HardenDllSearchOrder();
        }
        catch (Exception ex)
        {
            NativeDialogs.ShowError(T, Loc.F(Strings.Startup_HardeningFailed, ex.Message));
            return 2;
        }

        // Before anything else: an elevated copy outside Program Files keeps its exe from being swapped.
        Services.Integration.AppInstall.LockRunningExe();

        // One instance per user + data folder: two would fight over the adapter and the UDP port.
        Mutex? instance = null;
        try
        {
            instance = new Mutex(initiallyOwned: true, AppPaths.InstanceMutexName, out bool isFirst);
            int handoffIndex = Array.IndexOf(args, Services.Updates.UpdateService.UpdatedArgument);
            if (!isFirst && handoffIndex >= 0)
            {
                // Started by an update or install: the previous copy is on its way out.
                isFirst = WaitForPreviousCopy(instance, handoffIndex + 1 < args.Length ? args[handoffIndex + 1] : null);
                if (!isFirst)
                {
                    instance.Dispose();
                    return 1; // it never exited; it's still the running copy
                }
            }

            if (!isFirst && args.Contains(Services.Integration.AppInstall.UninstallArgument))
            {
                instance.Dispose();
                NativeDialogs.ShowInfo(T, Strings.Uninstall_QuitFirst);
                return 1;
            }

            if (!isFirst)
            {
                instance.Dispose();
                if (args.Contains(Services.Integration.StartupTask.TrayArgument))
                {
                    return 1; // started at sign-in: the copy already running is enough
                }

                // A newer copy opened while an older one runs (often in the tray, started at sign-in) would
                // otherwise just bring the older window forward, which looks as if the new version didn't work.
                if (RunningCopy.FindOlderThan(Services.Updates.UpdateService.CurrentVersion) is { } older)
                {
                    NativeDialogs.ShowInfo(T, Loc.F(Strings.Startup_OlderRunning, Core.Protocol.ProtocolInfo.Format(older), Core.Protocol.ProtocolInfo.AppVersion));
                }
                else if (!InstanceActivation.SignalRunningInstance())
                {
                    NativeDialogs.ShowInfo(T, Strings.Startup_AlreadyRunning);
                }

                return 1;
            }
        }
        catch (Exception ex)
        {
            instance?.Dispose();
            NativeDialogs.ShowError(T, Loc.F(Strings.Startup_InstanceCheckFailed, ex.Message));
            return 1;
        }

        using (instance)
        {
            try
            {
                AppPaths.EnsureCreated();
            }
            catch (Exception ex)
            {
                NativeDialogs.ShowError(T, Loc.F(Strings.Startup_DataFolderFailed, AppPaths.Root, ex.Message));
                return 2;
            }

            Log.FilePath = AppPaths.LogFile;
            Localization.Apply(AppPreferences.LoadCached().Language);
            if (args.Contains(Services.Integration.AppInstall.UninstallArgument))
            {
                return Services.Integration.Uninstaller.Run();
            }

            Log.Info(Loc.F(Strings.Startup_Starting, Core.Protocol.ProtocolInfo.AppVersion));

            try
            {
                NativeAssets.ExtractAndPreload();
            }
            catch (Exception ex)
            {
                Log.Error(Loc.F(Strings.Startup_UnpackFailed, AppPaths.NativeDirectory, ex));
                if (Services.Updates.UpdateService.TryRollBack(args))
                {
                    return 2;
                }

                NativeDialogs.ShowError(T, Loc.F(Strings.Startup_UnpackFailed, AppPaths.NativeDirectory, ex.Message));
                return 2;
            }

            AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error(Loc.F(Strings.Startup_UnhandledError, e.ExceptionObject));
            TaskScheduler.UnobservedTaskException += (_, e) =>
            {
                Log.Error(Loc.F(Strings.Startup_UnhandledError, e.Exception));
                e.SetObserved();
            };

            try
            {
                return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
            }
            catch (Exception ex)
            {
                Log.Error(Loc.F(Strings.Startup_StoppedLog, ex));
                if (Services.Updates.UpdateService.TryRollBack(args))
                {
                    return 4;
                }

                NativeDialogs.ShowError(T, Loc.F(Strings.Startup_Stopped, ex.Message, AppPaths.LogFile));
                return 4;
            }
        }
    }

    private static bool WaitForPreviousCopy(Mutex instance, string? processIdText)
    {
        if (int.TryParse(processIdText, out int processId))
        {
            try
            {
                using var previous = System.Diagnostics.Process.GetProcessById(processId);
                previous.WaitForExit(TimeSpan.FromMinutes(2)); // turning off the adapter can take a while
            }
            catch (ArgumentException)
            {
                // Already gone.
            }
        }

        try
        {
            return instance.WaitOne(TimeSpan.FromSeconds(processIdText is null ? 60 : 10));
        }
        catch (AbandonedMutexException)
        {
            return true; // It exited without releasing; we own it now.
        }
    }

    // Also used by the XAML previewer.
    public static AppBuilder BuildAvaloniaApp()
    {
        // Software rendering, chosen deliberately: measured against ANGLE it costs some smoothness
        // (~43 fps vs 60+ while animating, 21 fps while drag-resizing) but saves ~100 MB of RAM and
        // the 5 MB ANGLE DLL, and starts faster. WGL was no faster than software. Text uses Windows'
        // own Segoe UI instead of a bundled font.
        AppBuilder builder = AppBuilder.Configure<App>()
            .UsePlatformDetect()
            .With(new Win32PlatformOptions
            {
                RenderingMode = [Win32RenderingMode.Software],
                CompositionMode = [Win32CompositionMode.RedirectionSurface],
            });
#if DEBUG
        builder = builder.LogToTrace();
#endif
        return builder;
    }
}
