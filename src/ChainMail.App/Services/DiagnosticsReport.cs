using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using ChainMail.App.Services.Integration;
using ChainMail.App.ViewModels;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Nat;
using ChainMail.Core.Protocol;

namespace ChainMail.App.Services;

/// <summary>
/// A text file describing ChainMail's state and recent log, for users to send when asking for help.
/// Names become labels and addresses, ids and codes are removed (see <see cref="Redactor"/>). It is
/// written in English whatever the interface language, so that whoever helps can read it.
/// </summary>
internal static class DiagnosticsReport
{
    private const int MaxLogLines = 400;

    public static string Build(MainWindowViewModel main)
    {
        NodeSnapshot snapshot = main.GetSnapshot();
        var redactor = new Redactor(Environment.UserName, Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        redactor.AddName(snapshot.DisplayName, "[this computer]");

        var members = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int n = 0; n < snapshot.Networks.Count; n++)
        {
            redactor.AddName(snapshot.Networks[n].Name, $"Network {n + 1}");
            foreach (MemberSnapshot member in snapshot.Networks[n].Members)
            {
                if (!members.ContainsKey(member.Name))
                {
                    members[member.Name] = redactor.AddName(member.Name, $"Member {members.Count + 1}");
                }
            }
        }

        // Names no longer in the lists (members who left, networks left, earlier names, devices, adapters)
        // can still be in the log.
        int other = 0;
        foreach (string name in SeenNames.GetAll())
        {
            if (!redactor.HasName(name))
            {
                redactor.AddName(name, $"[name {++other}]");
            }
        }

        var text = new StringBuilder();
        text.AppendLine("ChainMail diagnostics");
        text.AppendLine(CultureInfo.InvariantCulture, $"Created: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC");
        text.AppendLine("Names are replaced by labels; public internet addresses, ids, .chainmail names and codes are removed.");
        text.AppendLine();

        text.AppendLine("[This computer]");
        text.AppendLine(CultureInfo.InvariantCulture, $"ChainMail: {ProtocolInfo.AppVersion} (protocol {ProtocolInfo.Version}, oldest compatible {ProtocolInfo.MinCompatible})");
        text.AppendLine(CultureInfo.InvariantCulture, $"Windows: {RuntimeInformation.OSDescription}, {RuntimeInformation.OSArchitecture}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Administrator: {YesNo(AppPaths.IsElevated)}; installed copy: {YesNo(AppInstall.IsRunningInstalledCopy)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Switched on: {YesNo(main.IsOn)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Virtual adapter: {(snapshot.TunnelAvailable ? "ready" : "not available")}{(main.AdapterProblem is { } problem ? " - " + redactor.Apply(problem) : "")}");
        text.AppendLine(CultureInfo.InvariantCulture, $"UDP port: {snapshot.UdpPort}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Public address known: {YesNo(snapshot.PublicEndpoint is not null)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Router: {Describe(snapshot.Nat)}");
        text.AppendLine(CultureInfo.InvariantCulture, $"Open invites: {snapshot.OpenInvites}; relayed for others: {snapshot.RelayedBytes:N0} bytes");

        for (int n = 0; n < snapshot.Networks.Count; n++)
        {
            NetworkSnapshot network = snapshot.Networks[n];
            text.AppendLine();
            text.AppendLine(CultureInfo.InvariantCulture, $"[Network {n + 1}]");
            text.AppendLine(CultureInfo.InvariantCulture, $"State: {(network.IsJoining ? "joining" : network.IsOn ? "on" : "switched off")}; range {network.Subnet}; this computer {network.MyIp}; role {network.MyRole}{(network.HasOwner ? "" : " (no owner)")}");
            if (network.Overlap is { } overlap)
            {
                text.AppendLine(CultureInfo.InvariantCulture, $"Overlaps a local network: {redactor.Apply(overlap.ToString())}");
            }

            text.AppendLine(CultureInfo.InvariantCulture, $"Shared devices: {network.Devices.Count}");
            foreach (MemberSnapshot member in network.Members)
            {
                string rtt = member.RttMs >= 0 ? $", {member.RttMs} ms" : "";
                text.AppendLine(CultureInfo.InvariantCulture,
                    $"  {members[member.Name]}: {member.Status}{rtt}, {redactor.Apply(member.PathDescription)}, ChainMail {member.AppVersion ?? "?"} ({member.VersionMatch}), role {member.Role}, router {Describe(member.Nat)}");
            }
        }

        text.AppendLine();
        text.AppendLine("[Recent log]");
        text.Append(redactor.ApplyLines(Log.GetRecent().TakeLast(MaxLogLines).Select(static e => e.ToString())));
        return text.ToString();
    }

    private static string YesNo(bool value) => value ? "yes" : "no";

    private static string Describe(NatBehavior behavior) => behavior switch
    {
        NatBehavior.Normal => "same public port for every destination",
        NatBehavior.Symmetric => "different public port per destination (symmetric NAT)",
        _ => "unknown",
    };
}
