using ChainMail.App.Resources;
using System.Diagnostics;
using System.Security;
using System.Text;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Starts ChainMail when the user signs in. Windows won't start an app that needs administrator
/// rights from the Run key, so this is a Task Scheduler task that runs with the highest privileges
/// at logon. It runs the protected copy in Program Files (see <see cref="AppInstall"/>).
/// </summary>
internal static class StartupTask
{
    public const string TrayArgument = "--tray";
    private const string TaskName = "ChainMail";

    private static string SchtasksPath { get; } = Path.Combine(Environment.SystemDirectory, "schtasks.exe");

    public static bool IsRegistered() => RunSchtasks(["/Query", "/TN", TaskName], out _) == 0;

    public static void Register()
    {
        AppInstall.EnsureCurrent();

        // The XML goes in the data folder, which only administrators can write when elevated.
        string xmlPath = Path.Combine(AppPaths.Root, "startup-task.xml");
        File.WriteAllText(xmlPath, BuildXml(), Encoding.Unicode);
        try
        {
            if (RunSchtasks(["/Create", "/TN", TaskName, "/XML", xmlPath, "/F"], out string output) != 0)
            {
                throw new InvalidOperationException(Loc.F(Strings.Startup_TaskCreateFailed, output.Trim()));
            }
        }
        finally
        {
            File.Delete(xmlPath);
        }
    }

    public static void Unregister()
    {
        if (IsRegistered() && RunSchtasks(["/Delete", "/TN", TaskName, "/F"], out string output) != 0)
        {
            throw new InvalidOperationException(Loc.F(Strings.Startup_TaskRemoveFailed, output.Trim()));
        }

        AppInstall.RemoveIfUnused();
    }

    private static string BuildXml()
    {
        string user = SecurityElement.Escape($@"{Environment.UserDomainName}\{Environment.UserName}");
        string command = SecurityElement.Escape(AppInstall.ExePath);
        string directory = SecurityElement.Escape(AppInstall.Directory);
        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>Starts ChainMail in the notification area when you sign in.</Description>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                  <UserId>{user}</UserId>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{user}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>false</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <IdleSettings>
                  <StopOnIdleEnd>false</StopOnIdleEnd>
                  <RestartOnIdle>false</RestartOnIdle>
                </IdleSettings>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <RunOnlyIfIdle>false</RunOnlyIfIdle>
                <WakeToRun>false</WakeToRun>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>4</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>"{command}"</Command>
                  <Arguments>{TrayArgument}</Arguments>
                  <WorkingDirectory>{directory}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    private static int RunSchtasks(string[] arguments, out string output)
    {
        var psi = new ProcessStartInfo(SchtasksPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments)
        {
            psi.ArgumentList.Add(argument);
        }

        using Process process = Process.Start(psi) ?? throw new InvalidOperationException("Couldn't start schtasks.exe.");
        Task<string> stdout = process.StandardOutput.ReadToEndAsync();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        output = stderr.Length > 0 ? stderr : stdout.Result;
        return process.ExitCode;
    }
}
