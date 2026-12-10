using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.Text;
using ChainMail.App.Resources;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// Starts ChainMail when the user signs in. Windows won't start an app that needs administrator
/// rights from the Run key, so this is a per-user Task Scheduler task (keyed by SID) that runs
/// with the highest privileges at logon using the protected copy in Program Files.
/// </summary>
internal static class StartupTask
{
    public const string TrayArgument = "--tray";
    private const string LegacyTaskName = "ChainMail";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    private static string TaskName => $"ChainMail-{Win32Security.GetCurrentUserSid()}";
    private static string SchtasksPath { get; } = Path.Combine(Environment.SystemDirectory, "schtasks.exe");

    public static bool IsRegistered() =>
        RunSchtasks(["/Query", "/TN", TaskName], out _) == 0 ||
        RunSchtasks(["/Query", "/TN", LegacyTaskName], out _) == 0;

    public static void Register()
    {
        AppInstall.EnsureCurrent();
        Win32Security.EnsureNoReparsePoints(AppPaths.Root, rejectUnc: true);

        // Unique XML name in the admin-only data folder prevents collisions or races.
        string xmlPath = Path.Combine(AppPaths.Root, $"startup-task.{Guid.NewGuid():N}.xml");
        File.WriteAllText(xmlPath, BuildXml(), Encoding.Unicode);
        try
        {
            if (RunSchtasks(["/Create", "/TN", TaskName, "/XML", xmlPath, "/F"], out string output) != 0)
            {
                throw new InvalidOperationException(Loc.F(Strings.Startup_TaskCreateFailed, output.Trim()));
            }

            // Migrate away from the old shared task name if it exists.
            if (RunSchtasks(["/Query", "/TN", LegacyTaskName], out _) == 0)
            {
                RunSchtasks(["/Delete", "/TN", LegacyTaskName, "/F"], out _);
            }
        }
        finally
        {
            try { File.Delete(xmlPath); } catch { }
        }
    }

    public static void Unregister()
    {
        if (RunSchtasks(["/Query", "/TN", TaskName], out _) == 0 &&
            RunSchtasks(["/Delete", "/TN", TaskName, "/F"], out string output) != 0)
        {
            throw new InvalidOperationException(Loc.F(Strings.Startup_TaskRemoveFailed, output.Trim()));
        }

        if (RunSchtasks(["/Query", "/TN", LegacyTaskName], out _) == 0)
        {
            RunSchtasks(["/Delete", "/TN", LegacyTaskName, "/F"], out _);
        }

        AppInstall.RemoveIfUnused();
    }

    private static string BuildXml()
    {
        string userSid = SecurityElement.Escape(Win32Security.GetCurrentUserSid());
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
                  <UserId>{userSid}</UserId>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{userSid}</UserId>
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

        try
        {
            using Process process = Process.Start(psi) ?? throw new InvalidOperationException("Couldn't start schtasks.exe.");
            Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
            Task<string> stderrTask = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit((int)Timeout.TotalMilliseconds))
            {
                try { process.Kill(entireProcessTree: true); } catch { }
                output = "schtasks.exe timed out.";
                return -1;
            }

            Task.WaitAll([stdoutTask, stderrTask], TimeSpan.FromSeconds(2));
            string stdout = stdoutTask.IsCompletedSuccessfully ? stdoutTask.Result : "";
            string stderr = stderrTask.IsCompletedSuccessfully ? stderrTask.Result : "";
            output = stderr.Length > 0 ? stderr : stdout;
            return process.ExitCode;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException)
        {
            output = ex.Message;
            return -1;
        }
    }
}
