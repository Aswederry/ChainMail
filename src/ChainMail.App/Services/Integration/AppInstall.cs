using ChainMail.App.Resources;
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
            throw new InvalidOperationException(Strings.Settings_NeedsAdmin);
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

    /// <summary>The running exe, held open so it can't be renamed or replaced; see <see cref="LockRunningExe"/>.</summary>
    private static FileStream? s_runningExe;

    /// <summary>
    /// An elevated copy started from a folder like Downloads copies itself into Program Files later on.
    /// Any program of the user's could rename the running exe and put another in its place, which would
    /// then be installed and started as administrator; holding the file open without sharing delete
    /// prevents that, and the copy is made from this handle.
    /// </summary>
    public static void LockRunningExe()
    {
        if (!CanInstall || IsRunningInstalledCopy || Environment.ProcessPath is not { } path)
        {
            return;
        }

        try
        {
            s_runningExe = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Log.Warn(Loc.F(Strings.Install_LockFailed, ex.Message));
        }
    }

    private static void CopyRunningExe(bool onlyIfNewer)
    {
        string source = Environment.ProcessPath ?? throw new InvalidOperationException("Couldn't find ChainMail.exe.");
        if (s_runningExe is null && !IsRunningInstalledCopy)
        {
            throw new InvalidOperationException(Strings.Install_NotLocked);
        }
        if (File.Exists(ExePath))
        {
            Version? installed = InstalledVersion;
            if (installed is null || installed > RunningVersion || (onlyIfNewer && installed >= RunningVersion))
            {
                if (installed is null || installed > RunningVersion)
                {
                    Log.Info(Loc.F(Strings.Install_KeptNewer, installed is null ? "?" : ProtocolInfo.Format(installed), ProtocolInfo.Format(RunningVersion)));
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
        using (var target = new FileStream(temp, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            s_runningExe!.Position = 0;
            s_runningExe.CopyTo(target); // from the locked handle, not the path
        }

        try
        {
            File.Move(temp, ExePath, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }

        Log.Info(Loc.F(Strings.Install_Done, Directory));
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
                Log.Warn(Loc.F(Strings.Install_RefreshFailed, Directory, ex.Message));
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
            Log.Warn(Loc.F(Strings.Install_RemoveFailed, ExePath, ex.Message));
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
