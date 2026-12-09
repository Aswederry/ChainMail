using ChainMail.App.Resources;
using System.Diagnostics;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services.Integration;

/// <summary>Removes ChainMail when chosen in Windows' Apps list (it runs "ChainMail.exe --uninstall").</summary>
internal static partial class Uninstaller
{
    public static int Run()
    {
        if (!AppInstall.CanInstall)
        {
            NativeDialogs.ShowError(Strings.Uninstall_Title, Strings.Uninstall_NeedsAdmin);
            return 1;
        }

        if (!NativeDialogs.AskYesNo(Strings.Uninstall_Title, Strings.Uninstall_Confirm))
        {
            return 1;
        }

        bool deleteData = NativeDialogs.AskYesNo(
            Strings.Uninstall_Title,
            Loc.F(Strings.Uninstall_DeleteData, AppPaths.Root),
            defaultNo: true);

        var problems = new List<string>();
        Try(problems, Strings.Uninstall_PartTask, StartupTask.Unregister);
        Try(problems, Strings.Uninstall_PartShortcut, () =>
        {
            if (File.Exists(StartMenuShortcut.ShortcutPath))
            {
                File.Delete(StartMenuShortcut.ShortcutPath);
            }
        });
        Try(problems, Strings.Uninstall_PartFirewall, PingFirewallRule.Remove);
        Try(problems, Strings.Uninstall_PartFirewall, SharingFirewallRule.Remove);
        Try(problems, Strings.Uninstall_PartFirewall, ChainMail.Core.Tunnel.Windows.NameRule.Remove);
        Try(problems, Strings.Uninstall_PartNative, () => DeleteDirectory(AppPaths.NativeBaseDirectory));
        if (deleteData)
        {
            Log.FilePath = null;
            Try(problems, Strings.Uninstall_PartData, () => DeleteDirectory(AppPaths.Root));
        }

        bool programFilesReady = Try(problems, Strings.Uninstall_PartProgram, DeleteProgramFilesExceptSelf);

        // Last, so a failed uninstall can be retried from the Apps list.
        if (programFilesReady)
        {
            Try(problems, Strings.Uninstall_PartAppsEntry, AppInstall.Unregister);
        }

        if (problems.Count > 0)
        {
            NativeDialogs.ShowError(Strings.Uninstall_Title, Loc.F(Strings.Uninstall_Partial, "\u2022 " + string.Join("\n\u2022 ", problems)));
        }
        else
        {
            NativeDialogs.ShowInfo(Strings.Uninstall_Title, Strings.Uninstall_Done);
        }

        // After the dialog, which can stay open for any length of time.
        if (programFilesReady)
        {
            Try(problems, "ChainMail.exe", DeleteSelfAfterExit);
        }

        return problems.Count > 0 ? 3 : 0;
    }

    private static void DeleteProgramFilesExceptSelf()
    {
        if (!Directory.Exists(AppInstall.Directory))
        {
            return;
        }

        Win32Security.EnsureNoReparsePoints(AppInstall.Directory, rejectUnc: true);
        foreach (string file in Directory.EnumerateFiles(AppInstall.Directory))
        {
            if (!string.Equals(file, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(file);
            }
        }
    }

    /// <summary>
    /// The running exe can't delete itself, so a hidden cmd.exe keeps trying for about 30 seconds
    /// after we exit, then removes the folder. In case that fails, Windows also deletes both at the
    /// next restart.
    /// </summary>
    private static void DeleteSelfAfterExit()
    {
        string exe = AppInstall.ExePath;
        string folder = AppInstall.Directory;
        if (!File.Exists(exe))
        {
            return;
        }

        MoveFileExW(exe, null, MoveFileDelayUntilReboot);
        MoveFileExW(folder, null, MoveFileDelayUntilReboot);

        string ping = Path.Combine(Environment.SystemDirectory, "PING.EXE");
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.SystemDirectory,

            // Not ArgumentList: its \" escaping means nothing to cmd. /s strips just the outer quotes.
            // /d skips AutoRun. Ping is a 1 s wait that, unlike timeout.exe, needs no console.
            Arguments = $"/d /s /c \"for /l %i in (1,1,30) do @(if exist \"{exe}\" (del /f /q \"{exe}\" >nul 2>&1 & \"{ping}\" -n 2 127.0.0.1 >nul) else (rmdir \"{folder}\" >nul 2>&1 & exit /b 0))\"",
        };
        using Process? process = Process.Start(start);
    }

    private static void DeleteDirectory(string path)
    {
        if (!Directory.Exists(path))
        {
            return;
        }

        Win32Security.EnsureNoReparsePoints(path, rejectUnc: true);
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                Directory.Delete(path, recursive: true);
                return;
            }
            catch (IOException) when (attempt < 5)
            {
                Thread.Sleep(300); // the log writer may still be finishing a line
            }
        }
    }

    private const uint MoveFileDelayUntilReboot = 0x4;

    [System.Runtime.InteropServices.LibraryImport("kernel32.dll", StringMarshalling = System.Runtime.InteropServices.StringMarshalling.Utf16)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static partial bool MoveFileExW(string existing, string? replacement, uint flags);

    private static bool Try(List<string> problems, string what, Action action)
    {
        try
        {
            action();
            return true;
        }
        catch (Exception ex)
        {
            Log.Warn(Loc.F(Strings.Uninstall_PartFailed, what, ex.Message));
            problems.Add($"{what} ({ex.Message})");
            return false;
        }
    }
}
