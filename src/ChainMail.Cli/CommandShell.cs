using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;

namespace ChainMail.Cli;

/// <summary>Parses and runs one command line at a time.</summary>
internal sealed class CommandShell(MeshNode node)
{
    private const string Help = """
          status               networks, members and how they're connected
          create <name>        create a network
          invite <network>     print an invite code (network: its name or number from 'status')
          reply <code>         (inviter) paste the joiner's reply code
          join <code>          join with an invite code; prints the reply code to send back
          leave <network>      leave a network
          name <new name>      change your display name
          quit                 stop the node
        """;

    private readonly Lock _activeGate = new();
    private CancellationTokenSource? _activeCommandCts;

    /// <summary>Cancels an in-flight command (such as join or invite). Returns true if one was running.</summary>
    public bool TryCancelActive()
    {
        CancellationTokenSource? cts;
        lock (_activeGate)
        {
            cts = _activeCommandCts;
        }

        if (cts is null)
        {
            return false;
        }

        try
        {
            cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        return true;
    }

    /// <summary>Runs a command. Returns false when the shell should exit.</summary>
    public async Task<bool> RunAsync(string line, CancellationToken shutdownToken = default)
    {
        if (line.Length == 0)
        {
            return true;
        }

        int space = line.IndexOfAny([' ', '\t']);
        string command = (space < 0 ? line : line[..space]).ToLowerInvariant();
        string argument = space < 0 ? "" : line[(space + 1)..].Trim();

        using var commandCts = CancellationTokenSource.CreateLinkedTokenSource(shutdownToken);
        lock (_activeGate)
        {
            _activeCommandCts = commandCts;
        }

        try
        {
            switch (command)
            {
                case "quit" or "exit":
                    return false;
                case "help":
                    Console.WriteLine(Help);
                    break;
                case "status":
                    PrintStatus();
                    break;
                case "create":
                    node.CreateNetwork(argument);
                    break;
                case "invite":
                    Console.WriteLine();
                    Console.WriteLine(await node.CreateInviteAsync(FindNetwork(argument).Id, commandCts.Token));
                    Console.WriteLine();
                    Console.WriteLine("Send that to the person joining, then paste their answer with 'reply <code>'.");
                    break;
                case "reply":
                    Console.WriteLine($"Connecting to {Log.SanitizeText(node.AcceptReplyCode(argument))}...");
                    break;
                case "join":
                    await JoinAsync(argument, commandCts.Token);
                    break;
                case "leave":
                    node.LeaveNetwork(FindNetwork(argument).Id);
                    break;
                case "name":
                    node.UpdateSettings(node.GetSettings() with { DisplayName = argument });
                    break;
                default:
                    Console.WriteLine($"Unknown command '{Log.SanitizeText(command)}'. Type 'help'.");
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("  Cancelled.");
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException or InvalidOperationException)
        {
            Console.WriteLine($"  {Log.SanitizeText(ex.Message)}");
        }
        finally
        {
            lock (_activeGate)
            {
                _activeCommandCts = null;
            }
        }

        return true;
    }

    private async Task JoinAsync(string code, CancellationToken token)
    {
        JoinHandle join = await node.BeginJoinAsync(code, token);
        using CancellationTokenRegistration cancelReg = token.Register(join.Cancel);
        Console.WriteLine();
        Console.WriteLine(join.ReplyCode);
        Console.WriteLine();
        Console.WriteLine($"Send that back to {Log.SanitizeText(join.InviterName)}. Waiting for them (press Ctrl+C to give up)...");
        await join.Completion;
        PrintStatus();
    }

    private NetworkSnapshot FindNetwork(string nameOrNumber)
    {
        IReadOnlyList<NetworkSnapshot> networks = node.GetSnapshot().Networks;
        if (int.TryParse(nameOrNumber, out int number) && number >= 1 && number <= networks.Count)
        {
            return networks[number - 1];
        }

        return networks.FirstOrDefault(n => string.Equals(n.Name, nameOrNumber, StringComparison.OrdinalIgnoreCase))
            ?? (networks.Count == 1 && nameOrNumber.Length == 0
                ? networks[0]
                : throw new ArgumentException($"No network called '{nameOrNumber}'. Type 'status' to see them."));
    }

    private void PrintStatus()
    {
        NodeSnapshot snapshot = node.GetSnapshot();
        string displayName = Log.SanitizeText(snapshot.DisplayName);
        Console.WriteLine($"  {displayName}  node {snapshot.Id.ToShortString()}  UDP {snapshot.UdpPort}  adapter: {(snapshot.TunnelAvailable ? "yes" : "no")}  public: {snapshot.PublicEndpoint ?? "unknown"}");
        for (int i = 0; i < snapshot.Networks.Count; i++)
        {
            NetworkSnapshot network = snapshot.Networks[i];
            string networkName = Log.SanitizeText(network.Name);
            Console.WriteLine($"  [{i + 1}] {networkName}  you: {network.MyIp}  {network.Subnet}{(network.IsJoining ? "  (joining)" : "")}");
            foreach (MemberSnapshot member in network.Members)
            {
                string rtt = member.RttMs >= 0 ? $"{member.RttMs} ms" : "";
                string memberName = Log.SanitizeText(member.Name);
                string pathDesc = Log.SanitizeText(member.PathDescription);
                Console.WriteLine($"        {memberName,-20} {member.VirtualIp,-15} {member.Status,-10} {rtt,-7} {pathDesc}");
            }
        }
    }
}
