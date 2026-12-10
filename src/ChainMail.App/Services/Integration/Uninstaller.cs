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
        Try(problems, Strings.Uninstall_PartShortcut, StartMenuShortcut.Remove);
        Try(problems, Strings.Uninstall_PartFirewall, PingFirewallRule.Remove);
        Try(problems, Strings.Uninstall_PartFirewall, SharingFirewallRule.Remove);
        Try(problems, Strings.Uninstall_PartFirewall, FileSharingBlockRule.Remove);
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
            Try(problems, "ChainMail.exe", ScheduleSelfDeleteOnReboot);
        }

        if (problems.Count > 0)
        {
            NativeDialogs.ShowError(Strings.Uninstall_Title, Loc.F(Strings.Uninstall_Partial, "\u2022 " + string.Join("\n\u2022 ", problems)));
        }
        else
        {
            NativeDialogs.ShowInfo(Strings.Uninstall_Title, Strings.Uninstall_Done);
        }

        // Launch the background cleanup right before exit so the exe is unlocked quickly.
        if (programFilesReady && File.Exists(AppInstall.ExePath))
        {
            Try(problems, "ChainMail.exe", SpawnSelfDeleteHelper);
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

        // If uninstalled from another folder (e.g. Downloads), Program Files\ChainMail is now empty: remove it immediately.
        if (!Directory.EnumerateFileSystemEntries(AppInstall.Directory).Any())
        {
            Directory.Delete(AppInstall.Directory);
        }
    }

    private static void ScheduleSelfDeleteOnReboot()
    {
        string exe = AppInstall.ExePath;
        string folder = AppInstall.Directory;
        if (!File.Exists(exe) && !Directory.Exists(folder))
        {
            return;
        }

        if (File.Exists(exe))
        {
            MoveFileExW(exe, null, MoveFileDelayUntilReboot);
        }

        if (Directory.Exists(folder))
        {
            MoveFileExW(folder, null, MoveFileDelayUntilReboot);
        }
    }

    /// <summary>
    /// The running exe can't delete itself, so a hidden cmd.exe keeps trying for about 30 seconds
    /// after we exit, then removes the folder. Paths are passed via environment variables so
    /// metacharacters in paths can never be interpreted by cmd.exe.
    /// </summary>
    private static void SpawnSelfDeleteHelper()
    {
        string exe = AppInstall.ExePath;
        string folder = AppInstall.Directory;
        string ping = Path.Combine(Environment.SystemDirectory, "PING.EXE");
        var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.SystemDirectory,
            Arguments = "/d /s /c \"for /l %i in (1,1,30) do @(if exist \"%CM_DEL_EXE%\" (del /f /q \"%CM_DEL_EXE%\" >nul 2>&1 & \"%CM_DEL_PING%\" -n 2 127.0.0.1 >nul) else (rmdir \"%CM_DEL_DIR%\" >nul 2>&1 & exit /b 0))\"",
        };
        start.Environment["CM_DEL_EXE"] = exe;
        start.Environment["CM_DEL_DIR"] = folder;
        start.Environment["CM_DEL_PING"] = ping;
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
