using System.Runtime.InteropServices;
using Avalonia;
using ChainMail.App.Services;
using ChainMail.Core.Diagnostics;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace ChainMail.App;

internal static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        try
        {
            Win32Security.HardenDllSearchOrder();
        }
        catch (Exception ex)
        {
            NativeDialogs.ShowError("ChainMail", $"ChainMail couldn't secure its runtime environment.\n\n{ex.Message}");
            return 2;
        }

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
                NativeDialogs.ShowInfo("ChainMail", "Quit ChainMail first (right-click its icon in the notification area, then Quit), then uninstall again.");
                return 1;
            }

            if (!isFirst)
            {
                instance.Dispose();
                bool fromSignIn = args.Contains(Services.Integration.StartupTask.TrayArgument);
                if (!fromSignIn && !InstanceActivation.SignalRunningInstance())
                {
                    NativeDialogs.ShowInfo("ChainMail", "ChainMail is already running. Look for its icon in the taskbar's notification area.");
                }

                return 1;
            }
        }
        catch (Exception ex)
        {
            instance?.Dispose();
            NativeDialogs.ShowError("ChainMail", $"ChainMail couldn't check whether another copy is running.\n\n{ex.Message}");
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
                NativeDialogs.ShowError("ChainMail", $"ChainMail couldn't prepare its data folder ({AppPaths.Root}).\n\n{ex.Message}");
                return 2;
            }

            Log.FilePath = AppPaths.LogFile;
            Localization.Apply(AppPreferences.Load().Language);
            if (args.Contains(Services.Integration.AppInstall.UninstallArgument))
            {
                return Services.Integration.Uninstaller.Run();
            }

            Log.Info($"ChainMail {typeof(Program).Assembly.GetName().Version} starting.");

            try
            {
                NativeAssets.ExtractAndPreload();
            }
            catch (Exception ex)
            {
                Log.Error($"Couldn't unpack native libraries: {ex}");
                if (Services.Updates.UpdateService.TryRollBack(args))
                {
                    return 2;
                }

                NativeDialogs.ShowError("ChainMail", $"ChainMail couldn't unpack its components to {AppPaths.NativeDirectory}.\n\n{ex.Message}");
                return 2;
            }

            AppDomain.CurrentDomain.UnhandledException += (_, e) => Log.Error($"Unhandled error: {e.ExceptionObject}");
            TaskScheduler.UnobservedTaskException += (_, e) =>
            {
                Log.Error($"Unobserved task error: {e.Exception}");
                e.SetObserved();
            };

            try
            {
                return BuildAvaloniaApp().StartWithClassicDesktopLifetime(args);
            }
            catch (Exception ex)
            {
                Log.Error($"ChainMail stopped because of an error: {ex}");
                if (Services.Updates.UpdateService.TryRollBack(args))
                {
                    return 4;
                }

                NativeDialogs.ShowError("ChainMail", $"ChainMail stopped because of an error:\n\n{ex.Message}\n\nDetails are in {AppPaths.LogFile}");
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
