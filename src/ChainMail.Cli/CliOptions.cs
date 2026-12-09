namespace ChainMail.Cli;

internal sealed record CliOptions(string DataDirectory, int? Port, bool UseTunnel)
{
    public const string Usage = """
        Usage: chainmail-cli [--data <folder>] [--port <udp port>] [--tunnel]

          --data    Where to keep the identity and networks (default: %LocalAppData%\ChainMail-cli)
          --port    UDP port to use instead of the saved one
          --tunnel  Create the virtual network adapter (needs administrator rights)
        """;

    public static CliOptions? Parse(string[] args)
    {
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "ChainMail-cli");
        int? port = null;
        bool tunnel = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--data" when i + 1 < args.Length:
                    string rawPath = args[++i];
                    if (string.IsNullOrWhiteSpace(rawPath))
                    {
                        return null;
                    }

                    try
                    {
                        data = Path.GetFullPath(rawPath);
                    }
                    catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
                    {
                        return null;
                    }

                    break;
                case "--port" when i + 1 < args.Length && int.TryParse(args[i + 1], out int p) && p is >= 0 and < 65536:
                    port = p;
                    i++;
                    break;
                case "--tunnel":
                    tunnel = true;
                    break;
                default:
                    return null;
            }
        }

        return new CliOptions(data, port, tunnel);
    }
}
