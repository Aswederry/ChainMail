using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using ChainMail.Cli;
using ChainMail.Core.Config;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Tunnel;
using ChainMail.Core.Tunnel.Windows;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace ChainMail.Cli;

internal static partial class Program
{
    private const uint LoadLibrarySearchSystem32 = 0x00000800;
    private const string ExpectedWintunSha256 = "E5DA8447DC2C320EDC0FC52FA01885C103DE8C118481F683643CACC3220DAFCE";

    public static async Task<int> Main(string[] args)
    {
        if (!SetDefaultDllDirectories(LoadLibrarySearchSystem32))
        {
            Console.Error.WriteLine($"Failed to harden DLL search order (Windows error {Marshal.GetLastPInvokeError()}).");
            return 2;
        }

        // chainmail-cli: a ChainMail node without a window, driven by typed commands.
        CliOptions? options = CliOptions.Parse(args);
        if (options is null)
        {
            Console.WriteLine(CliOptions.Usage);
            return 1;
        }

        string mutexName = @"Local\ChainMail.Cli." +
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(options.DataDirectory.ToUpperInvariant())))[..16];

        Mutex? instance = null;
        try
        {
            instance = new Mutex(initiallyOwned: true, mutexName, out bool isFirst);
            if (!isFirst)
            {
                instance.Dispose();
                Console.Error.WriteLine($"Another chainmail-cli instance is already using {options.DataDirectory}.");
                return 1;
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
        {
            instance?.Dispose();
            Console.Error.WriteLine($"Couldn't acquire instance lock: {ex.Message}");
            return 1;
        }

        using (instance)
        {
            try
            {
                EnsureNoReparsePoints(options.DataDirectory, rejectUnc: Environment.IsPrivilegedProcess);
                Directory.CreateDirectory(options.DataDirectory);
                EnsureNoReparsePoints(options.DataDirectory, rejectUnc: Environment.IsPrivilegedProcess);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"Couldn't prepare data folder '{options.DataDirectory}': {ex.Message}");
                return 2;
            }

            Log.FilePath = Path.Combine(options.DataDirectory, "chainmail.log");
            Log.EntryAdded += entry => Console.WriteLine($"  {entry}");

            ITunnelDevice? tunnel = null;
            if (options.UseTunnel)
            {
                try
                {
                    string wintunPath = Path.Combine(AppContext.BaseDirectory, "wintun.dll");
                    EnsureNoReparsePoints(wintunPath, rejectUnc: Environment.IsPrivilegedProcess);
                    tunnel = WintunTunnel.Create(wintunPath, new TunnelSettings(), NodeLog.Default, ExpectedWintunSha256);
                }
                catch (Exception ex) when (ex is TunnelException or IOException or UnauthorizedAccessException or InvalidOperationException or DllNotFoundException)
                {
                    Console.Error.WriteLine(ex.Message);
                    return 2;
                }
            }

            MeshNode node;
            try
            {
                node = MeshNode.Create(new MeshNodeOptions
                {
                    Store = new FileConfigStore(Path.Combine(options.DataDirectory, "config.json")),
                    Tunnel = tunnel,
                    UdpPortOverride = options.Port,
                    NameServerEndpoint = tunnel is null ? null : ChainMail.Core.Names.NameServer.DefaultEndpoint,
                    InstallNameRule = tunnel is not null,
                });
                tunnel = null; // owned by node now
            }
            catch (Exception ex)
            {
                tunnel?.Dispose();
                Console.Error.WriteLine($"Couldn't start node: {ex.Message}");
                return 3;
            }

            using (node)
            {
                try
                {
                    node.Start();
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"Couldn't start node: {ex.Message}");
                    return 3;
                }

                Console.WriteLine($"ChainMail CLI. Data in {options.DataDirectory}. Type 'help' for commands.");

                var commands = new CommandShell(node);
                using var shutdownCts = new CancellationTokenSource();
                ConsoleCancelEventHandler onCancel = (_, e) =>
                {
                    e.Cancel = true;
                    if (!commands.TryCancelActive())
                    {
                        shutdownCts.Cancel();
                    }
                };
                Console.CancelKeyPress += onCancel;

                try
                {
                    while (!shutdownCts.IsCancellationRequested)
                    {
                        Console.Write("> ");
                        string? line;
                        try
                        {
                            line = await Task.Run(Console.ReadLine).WaitAsync(shutdownCts.Token);
                        }
                        catch (OperationCanceledException)
                        {
                            Console.WriteLine();
                            break;
                        }

                        if (line is null || !await commands.RunAsync(line.Trim(), shutdownCts.Token))
                        {
                            break;
                        }
                    }
                }
                finally
                {
                    Console.CancelKeyPress -= onCancel;
                }
            }
        }

        return 0;
    }

    private static void EnsureNoReparsePoints(string path, bool rejectUnc)
    {
        string full = Path.GetFullPath(path);
        if (rejectUnc && full.StartsWith(@"\\", StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException($"Refusing to use network path '{full}' while elevated.");
        }

        string? root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return;
        }

        string relative = full[root.Length..];
        string current = root;
        foreach (string part in relative.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
        {
            current = Path.Combine(current, part);
            if (!Path.Exists(current))
            {
                break;
            }

            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"Refusing to follow reparse point at '{current}'.");
            }
        }
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetDefaultDllDirectories(uint directoryFlags);
}
