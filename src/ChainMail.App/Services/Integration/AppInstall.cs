using System.Security.Cryptography;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// The copy of ChainMail.exe that the Start menu shortcut and the sign-in task run. It lives in
/// Program Files, where only administrators can write: the sign-in task runs it with administrator
/// rights, and pointing that at a file any program could replace (like one in Downloads) would hand
/// those rights to whatever replaced it.
/// </summary>
internal static class AppInstall
{
    public static string Directory { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "ChainMail");

    public static string ExePath { get; } = Path.Combine(Directory, "ChainMail.exe");

    /// <summary>Writing to Program Files and registering an elevated task both need administrator rights.</summary>
    public static bool CanInstall => Environment.IsPrivilegedProcess;

    public static bool IsRunningInstalledCopy =>
        Environment.ProcessPath is { } path && string.Equals(Path.GetFullPath(path), ExePath, StringComparison.OrdinalIgnoreCase);

    /// <summary>Copies the running exe into Program Files unless an identical copy is already there.</summary>
    public static void EnsureCurrent()
    {
        if (!CanInstall)
        {
            throw new InvalidOperationException("Run ChainMail as administrator to change this.");
        }

        if (IsRunningInstalledCopy)
        {
            return;
        }

        string source = Environment.ProcessPath ?? throw new InvalidOperationException("Couldn't find ChainMail.exe.");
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

    /// <summary>Keeps the installed copy up to date when this exe is newer or different. Never throws.</summary>
    public static void RefreshInBackground()
    {
        if (!CanInstall || IsRunningInstalledCopy || !File.Exists(ExePath))
        {
            return;
        }

        _ = Task.Run(() =>
        {
            try
            {
                EnsureCurrent();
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
        if (!CanInstall || IsRunningInstalledCopy || StartMenuShortcut.Exists || StartupTask.IsRegistered())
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
