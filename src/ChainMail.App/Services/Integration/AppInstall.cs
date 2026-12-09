using System.Diagnostics;
using System.Security.Cryptography;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Protocol;
using Microsoft.Win32;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// The copy of ChainMail.exe that the Start menu shortcut and the sign-in task run. It lives in
/// Program Files, where only administrators can write: the sign-in task runs it with administrator
/// rights, and pointing that at a file any program could replace (like one in Downloads) would hand
/// those rights to whatever replaced it.
/// </summary>
internal static class AppInstall
{
    /// <summary>What Windows' Apps list runs to remove ChainMail.</summary>
    public const string UninstallArgument = "--uninstall";

    private const string UninstallKeyPath = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\ChainMail";

    public static string Directory { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ChainMail");

    public static string ExePath { get; } = Path.Combine(Directory, "ChainMail.exe");

    /// <summary>Writing to Program Files and registering an elevated task both need administrator rights.</summary>
    public static bool CanInstall => Environment.IsPrivilegedProcess;

    public static bool IsRunningInstalledCopy =>
        Environment.ProcessPath is { } path && string.Equals(Path.GetFullPath(path), ExePath, StringComparison.OrdinalIgnoreCase);

    private static readonly Lock CopyGate = new();

    /// <summary>
    /// Copies the running exe into Program Files unless an identical copy is already there. Never
    /// replaces a newer (or unreadable) installed copy; with <paramref name="onlyIfNewer"/>, only a
    /// strictly older one, so a dev build of the same version doesn't replace a release.
    /// </summary>
    public static void EnsureCurrent(bool onlyIfNewer = false)
    {
        if (!CanInstall)
        {
            throw new InvalidOperationException("Run ChainMail as administrator to change this.");
        }

        if (IsRunningInstalledCopy)
        {
            return;
        }

        lock (CopyGate)
        {
            CopyRunningExe(onlyIfNewer);
        }
    }

    private static void CopyRunningExe(bool onlyIfNewer)
    {
        string source = Environment.ProcessPath ?? throw new InvalidOperationException("Couldn't find ChainMail.exe.");
        if (File.Exists(ExePath))
        {
            Version? installed = InstalledVersion;
            if (installed is null || installed > RunningVersion || (onlyIfNewer && installed >= RunningVersion))
            {
                if (installed is null || installed > RunningVersion)
                {
                    Log.Info($"Kept the installed ChainMail {(installed is null ? "" : ProtocolInfo.Format(installed) + " ")}instead of replacing it with this {ProtocolInfo.Format(RunningVersion)}.");
                }

                return;
            }
        }

        Win32Security.EnsureNoReparsePoints(Directory, rejectUnc: true);
        System.IO.Directory.CreateDirectory(Directory);
        Win32Security.EnsureNoReparsePoints(Directory, rejectUnc: true);

        if (IsSameFile(source, ExePath))
        {
            return;
        }

        string temp = ExePath + ".new";
        File.Copy(source, temp, overwrite: true);
        try
        {
            File.Move(temp, ExePath, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }

        Log.Info($"Installed ChainMail to {ExePath}.");
    }

    /// <summary>The installed copy's version, or null if there's none or it can't be read.</summary>
    public static Version? InstalledVersion => File.Exists(ExePath) ? ReadVersion(ExePath) : null;

    /// <summary>Compared the same way as <see cref="InstalledVersion"/>: from the exe's version resource.</summary>
    private static Version RunningVersion { get; } =
        (Environment.ProcessPath is { } path ? ReadVersion(path) : null) ?? new Version(0, 0, 0);

    private static Version? ReadVersion(string exePath)
    {
        try
        {
            FileVersionInfo info = FileVersionInfo.GetVersionInfo(exePath);
            return info.FileMajorPart == 0 && info.FileMinorPart == 0 && info.FileBuildPart == 0
                ? null
                : new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart);
        }
        catch (FileNotFoundException)
        {
            return null;
        }
    }

    /// <summary>Whether ChainMail is listed in Windows' Apps list (Settings > Apps > Installed apps).</summary>
    public static bool IsRegistered
    {
        get
        {
            using RegistryKey? key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).OpenSubKey(UninstallKeyPath);
            return key is not null;
        }
    }

    /// <summary>
    /// Full install: Program Files copy, Start menu shortcut and an entry in Windows' Apps list.
    /// Afterwards <see cref="StartInstalledCopy"/> switches over to it.
    /// </summary>
    public static void Install()
    {
        EnsureCurrent();
        StartMenuShortcut.Create();
        Register();
    }

    /// <summary>Starts the Program Files copy; the caller then exits so it can take over.</summary>
    public static void StartInstalledCopy(bool hidden)
    {
        var start = new ProcessStartInfo(ExePath) { UseShellExecute = false, WorkingDirectory = Directory };
        start.ArgumentList.Add(Updates.UpdateService.UpdatedArgument); // waits for this copy to exit
        start.ArgumentList.Add(Environment.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture));
        if (hidden)
        {
            start.ArgumentList.Add(StartupTask.TrayArgument);
        }

        using Process? process = Process.Start(start) ?? throw new InvalidOperationException("Couldn't start the installed ChainMail.");
    }

    /// <summary>Writes (or refreshes) the Apps list entry.</summary>
    public static void Register()
    {
        using RegistryKey key = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).CreateSubKey(UninstallKeyPath, writable: true);
        string version = InstalledVersion is { } installed ? ProtocolInfo.Format(installed) : ProtocolInfo.AppVersion;
        string command = $"\"{ExePath}\" {UninstallArgument}";
        key.SetValue("DisplayName", "ChainMail");
        key.SetValue("DisplayVersion", version);
        key.SetValue("Publisher", "Aswederry");
        key.SetValue("DisplayIcon", $"\"{ExePath}\",0");
        key.SetValue("InstallLocation", Directory);
        key.SetValue("UninstallString", command);
        key.SetValue("URLInfoAbout", "https://github.com/Aswederry/ChainMail");
        key.SetValue("NoModify", 1, RegistryValueKind.DWord);
        key.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        if (File.Exists(ExePath))
        {
            key.SetValue("EstimatedSize", (int)Math.Min(int.MaxValue, new FileInfo(ExePath).Length / 1024), RegistryValueKind.DWord);
        }
    }

    public static void Unregister() =>
        RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64).DeleteSubKeyTree(UninstallKeyPath, throwOnMissingSubKey: false);

    /// <summary>Keeps the installed copy and its Apps list entry up to date. Never throws.</summary>
    public static void RefreshInBackground()
    {
        if (!CanInstall || !File.Exists(ExePath))
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                if (!IsRunningInstalledCopy)
                {
                    EnsureCurrent(onlyIfNewer: true);
                }

                if (IsRegistered)
                {
                    Register(); // keeps the version shown in the Apps list current
                }
            }
            catch (Exception ex)
            {
                Log.Warn($"Couldn't update the installed copy in {Directory}: {ex.Message}");
            }
        });
    }

    /// <summary>Deletes the installed copy once neither the shortcut nor the sign-in task uses it.</summary>
    public static void RemoveIfUnused()
    {
        if (!CanInstall || IsRunningInstalledCopy || IsRegistered || StartMenuShortcut.Exists || StartupTask.IsRegistered())
        {
            return;
        }

        try
        {
            if (File.Exists(ExePath))
            {
                File.Delete(ExePath);
            }

            if (System.IO.Directory.Exists(Directory) && !System.IO.Directory.EnumerateFileSystemEntries(Directory).Any())
            {
                System.IO.Directory.Delete(Directory);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn($"Couldn't remove {ExePath}: {ex.Message}");
        }
    }

    private static bool IsSameFile(string a, string b)
    {
        var infoA = new FileInfo(a);
        var infoB = new FileInfo(b);
        if (!infoB.Exists || infoA.Length != infoB.Length)
        {
            return false;
        }

        using FileStream streamA = infoA.OpenRead();
        using FileStream streamB = infoB.OpenRead();
        return SHA256.HashData(streamA).AsSpan().SequenceEqual(SHA256.HashData(streamB));
    }
}
