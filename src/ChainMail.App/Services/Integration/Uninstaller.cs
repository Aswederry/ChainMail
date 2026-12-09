using System.Diagnostics;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services.Integration;

/// <summary>Removes ChainMail when chosen in Windows' Apps list (it runs "ChainMail.exe --uninstall").</summary>
internal static class Uninstaller
{
    public static int Run()
    {
        if (!AppInstall.CanInstall)
        {
            NativeDialogs.ShowError("Uninstall ChainMail", "Uninstalling needs administrator rights.");
            return 1;
        }

        if (!NativeDialogs.AskYesNo("Uninstall ChainMail", "Remove ChainMail from this PC?\n\nThis removes the program, its Start menu shortcut and the start-with-Windows task."))
        {
            return 1;
        }

        bool deleteData = NativeDialogs.AskYesNo(
            "Uninstall ChainMail",
            $"Also delete your networks, identity and settings?\n\nThis can't be undone: you would need new invites to rejoin your networks. Choose No to keep them for a later reinstall.\n\n{AppPaths.Root}",
            defaultNo: true);

        var problems = new List<string>();
        Try(problems, "the start-with-Windows task", StartupTask.Unregister);
        Try(problems, "the Start menu shortcut", () =>
        {
            if (File.Exists(StartMenuShortcut.ShortcutPath))
            {
                File.Delete(StartMenuShortcut.ShortcutPath);
            }
        });
        Try(problems, "the Apps list entry", AppInstall.Unregister);
        Try(problems, "extracted helper files", () => DeleteDirectory(AppPaths.NativeBaseDirectory));
        if (deleteData)
        {
            Log.FilePath = null;
            Try(problems, "your data", () => DeleteDirectory(AppPaths.Root));
        }

        Try(problems, "the program files", RemoveProgramFolderAfterExit);

        if (problems.Count > 0)
        {
            NativeDialogs.ShowError("Uninstall ChainMail", $"ChainMail was removed, but these couldn't be:\n\n• {string.Join("\n• ", problems)}");
            return 3;
        }

        NativeDialogs.ShowInfo("Uninstall ChainMail", "ChainMail was removed.");
        return 0;
    }

    /// <summary>The running exe can't delete itself, so a short-lived cmd.exe does it once we exit.</summary>
    private static void RemoveProgramFolderAfterExit()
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

        string cmd = Path.Combine(Environment.SystemDirectory, "cmd.exe");
        string ping = Path.Combine(Environment.SystemDirectory, "PING.EXE");
        var start = new ProcessStartInfo(cmd)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Environment.SystemDirectory,
        };

        // /d skips AutoRun; the ping is a ~3 s wait that needs no console (timeout.exe does).
        start.ArgumentList.Add("/d");
        start.ArgumentList.Add("/c");
        start.ArgumentList.Add($"\"\"{ping}\" -n 4 127.0.0.1 >nul & del /f /q \"{AppInstall.ExePath}\" & rmdir \"{AppInstall.Directory}\"\"");
        using Process? process = Process.Start(start);
    }

    private static void DeleteDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            Win32Security.EnsureNoReparsePoints(path, rejectUnc: true);
            Directory.Delete(path, recursive: true);
        }
    }

    private static void Try(List<string> problems, string what, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex)
        {
            Log.Warn($"Uninstall: couldn't remove {what}: {ex.Message}");
            problems.Add($"{what} ({ex.Message})");
        }
    }
}
