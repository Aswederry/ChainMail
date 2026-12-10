using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ChainMail.App.Services.Shell;

/// <summary>
/// Starts a program as the signed-in user without ChainMail's administrator rights, so that a web page
/// opens in the user's own browser session instead of in a browser running as administrator. It borrows
/// the access token of the desktop shell (Explorer), as Microsoft's sample for this does.
/// </summary>
internal static unsafe partial class UnelevatedLauncher
{
    private const uint ProcessQueryInformation = 0x0400;
    private const uint TokenDuplicate = 0x0002;
    private const uint TokenAssignPrimary = 0x0001;
    private const uint TokenQuery = 0x0008;
    private const uint TokenAdjustDefault = 0x0080;
    private const uint TokenAdjustSessionId = 0x0100;
    private const int SecurityImpersonation = 2;
    private const int TokenPrimary = 1;

    /// <summary>Opens <paramref name="url"/> (an https link) in the user's default browser. Returns false if it couldn't.</summary>
    public static bool OpenUrl(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
        {
            return false;
        }

        string rundll = Path.Combine(Environment.SystemDirectory, "rundll32.exe");
        string arguments = $"url.dll,FileProtocolHandler {uri.AbsoluteUri}";
        if (!Environment.IsPrivilegedProcess)
        {
            try
            {
                Process.Start(new ProcessStartInfo(rundll, arguments) { UseShellExecute = false })?.Dispose();
                return true;
            }
            catch (System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        return StartAsShellUser(rundll, $"\"{rundll}\" {arguments}");
    }

    private static bool StartAsShellUser(string application, string commandLine)
    {
        nint shell = GetShellWindow();
        if (shell == 0 || GetWindowThreadProcessId(shell, out uint shellProcessId) == 0)
        {
            return false; // no desktop shell to borrow the user's rights from
        }

        nint process = OpenProcess(ProcessQueryInformation, false, shellProcessId);
        if (process == 0)
        {
            return false;
        }

        nint shellToken = 0;
        nint token = 0;
        try
        {
            if (!OpenProcessToken(process, TokenDuplicate, out shellToken) ||
                !DuplicateTokenEx(shellToken, TokenQuery | TokenAssignPrimary | TokenDuplicate | TokenAdjustDefault | TokenAdjustSessionId,
                    0, SecurityImpersonation, TokenPrimary, out token))
            {
                return false;
            }

            var startup = new StartupInfo { Size = sizeof(StartupInfo) };
            char[] command = (commandLine + '\0').ToCharArray(); // CreateProcess may write to it
            fixed (char* app = application)
            fixed (char* cmd = command)
            {
                if (!CreateProcessWithTokenW(token, 0, app, cmd, 0, 0, null, &startup, out ProcessInformation info))
                {
                    return false;
                }

                CloseHandle(info.Thread);
                CloseHandle(info.Process);
                return true;
            }
        }
        finally
        {
            if (token != 0)
            {
                CloseHandle(token);
            }

            if (shellToken != 0)
            {
                CloseHandle(shellToken);
            }

            CloseHandle(process);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfo
    {
        public int Size;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public int X, Y, XSize, YSize, XCountChars, YCountChars, FillAttribute, Flags;
        public short ShowWindow, Reserved2;
        public nint Reserved2Pointer, StdInput, StdOutput, StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint Process;
        public nint Thread;
        public int ProcessId;
        public int ThreadId;
    }

    [LibraryImport("user32.dll")]
    private static partial nint GetShellWindow();

    [LibraryImport("user32.dll")]
    private static partial uint GetWindowThreadProcessId(nint window, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inheritHandle, uint processId);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(nint process, uint access, out nint token);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DuplicateTokenEx(nint existing, uint access, nint attributes, int impersonationLevel, int tokenType, out nint newToken);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CreateProcessWithTokenW(nint token, uint logonFlags, char* applicationName, char* commandLine,
        uint creationFlags, nint environment, char* currentDirectory, StartupInfo* startupInfo, out ProcessInformation processInformation);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);
}
