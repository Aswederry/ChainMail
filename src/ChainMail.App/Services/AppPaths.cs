using System.Security.Cryptography;
using System.Text;

namespace ChainMail.App.Services;

/// <summary>
/// Where ChainMail keeps its files:
/// - Elevated (Administrator): Admin-only %ProgramData%\ChainMail\Users\&lt;SID&gt; (CHAINMAIL_DATA_DIR is ignored).
/// - Non-elevated dev builds (-AsInvoker): %LocalAppData%\ChainMail or CHAINMAIL_DATA_DIR.
/// </summary>
internal static class AppPaths
{
    public static bool IsElevated => Environment.IsPrivilegedProcess;

    public static string ProgramDataRoot { get; } =
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

    public static string CurrentUserSid { get; } = Win32Security.GetCurrentUserSid();

    public static string Root { get; } = ResolveRoot();

    public static string ConfigFile { get; } = Path.Combine(Root, "config.json");

    public static string LogFile { get; } = Path.Combine(Root, "chainmail.log");

    public static string NativeBaseDirectory { get; } = IsElevated
        ? Path.Combine(ProgramDataRoot, "ChainMail", "native")
        : Path.Combine(Root, "native");

    public static string NativeDirectory { get; private set; } = NativeBaseDirectory;

    /// <summary>One running instance per user + data folder in the current session.</summary>
    public static string InstanceMutexName { get; } =
        $@"Local\ChainMail.{CurrentUserSid}.{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Root.ToUpperInvariant())))[..16]}";

    public static void EnsureCreated()
    {
        if (IsElevated)
        {
            Win32Security.EnsureAdminOnlyDirectory(ProgramDataRoot, "ChainMail", "Users", CurrentUserSid);
            Win32Security.EnsureAdminOnlyDirectory(ProgramDataRoot, "ChainMail", "native");
        }
        else
        {
            Win32Security.EnsureNoReparsePoints(Root);
            Directory.CreateDirectory(Root);
            Win32Security.EnsureNoReparsePoints(Root);
            Directory.CreateDirectory(NativeBaseDirectory);
            Win32Security.EnsureNoReparsePoints(NativeBaseDirectory);
        }
    }

    public static string EnsureNativeVersionDirectory(string contentHash)
    {
        string dir;
        if (IsElevated)
        {
            Win32Security.EnsureAdminOnlyDirectory(ProgramDataRoot, "ChainMail", "native", contentHash);
            dir = Path.Combine(NativeBaseDirectory, contentHash);
        }
        else
        {
            dir = Path.Combine(NativeBaseDirectory, contentHash);
            Win32Security.EnsureNoReparsePoints(dir);
            Directory.CreateDirectory(dir);
            Win32Security.EnsureNoReparsePoints(dir);
        }

        NativeDirectory = dir;
        return dir;
    }

    private static string ResolveRoot()
    {
        if (IsElevated)
        {
            return Path.Combine(ProgramDataRoot, "ChainMail", "Users", CurrentUserSid);
        }

        return Environment.GetEnvironmentVariable("CHAINMAIL_DATA_DIR") is { Length: > 0 } custom
            ? Path.GetFullPath(custom)
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ChainMail");
    }
}
