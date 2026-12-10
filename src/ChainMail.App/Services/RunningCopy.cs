using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ChainMail.App.Services;

/// <summary>
/// Finds which version of ChainMail is already running, so that a newer copy opened beside it can say why
/// it didn't start instead of silently bringing the older window forward. Released versions publish
/// nothing about themselves, so this reads the version resource of the ChainMail processes in this session.
/// </summary>
internal static unsafe partial class RunningCopy
{
    private const uint ProcessQueryLimitedInformation = 0x1000;

    /// <summary>
    /// The version of the ChainMail already running in this session, when it is older than
    /// <paramref name="own"/>; null when it is the same or newer, or can't be told.
    /// </summary>
    public static Version? FindOlderThan(Version own)
    {
        Version? newest = null;
        foreach (Version running in FindRunningVersions())
        {
            if (newest is null || running > newest)
            {
                newest = running;
            }
        }

        return newest is not null && newest < own ? newest : null;
    }

    private static List<Version> FindRunningVersions()
    {
        var versions = new List<Version>();
        int ownId = Environment.ProcessId;
        int ownSession;
        using (Process self = Process.GetCurrentProcess())
        {
            ownSession = self.SessionId;
        }

        Process[] processes;
        try
        {
            processes = Process.GetProcesses();
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return versions;
        }

        foreach (Process process in processes)
        {
            using (process)
            {
                try
                {
                    // The exe may be renamed (ChainMail-0.4.0.exe), but every release keeps ChainMail in its name.
                    if (process.Id == ownId || process.SessionId != ownSession ||
                        !process.ProcessName.Contains("ChainMail", StringComparison.OrdinalIgnoreCase) ||
                        ImagePath(process.Id) is not { } path)
                    {
                        continue;
                    }

                    FileVersionInfo info = FileVersionInfo.GetVersionInfo(path);
                    if (info.ProductName == "ChainMail" &&
                        string.Equals(info.OriginalFilename, "ChainMail.dll", StringComparison.OrdinalIgnoreCase) &&
                        (info.FileMajorPart | info.FileMinorPart | info.FileBuildPart) != 0)
                    {
                        versions.Add(new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart));
                    }
                }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
                {
                    // The process exited meanwhile, or its file can't be read: not one we can tell about.
                }
            }
        }

        return versions;
    }

    private static string? ImagePath(int processId)
    {
        nint handle = OpenProcess(ProcessQueryLimitedInformation, false, (uint)processId);
        if (handle == 0)
        {
            return null;
        }

        try
        {
            const int capacity = 1024;
            char* buffer = stackalloc char[capacity];
            uint length = capacity;
            return QueryFullProcessImageNameW(handle, 0, buffer, ref length) && length < capacity
                ? new string(buffer, 0, (int)length)
                : null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool QueryFullProcessImageNameW(nint process, uint flags, char* exeName, ref uint size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);
}
