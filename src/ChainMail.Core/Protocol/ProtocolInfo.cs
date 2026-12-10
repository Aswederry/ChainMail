namespace ChainMail.Core.Protocol;

/// <summary>
/// Which ChainMail versions can work together. The protocol version moves only when the wire format
/// changes; the app version (from Directory.Build.props) is what people see.
/// </summary>
public static class ProtocolInfo
{
    /// <summary>
    /// 1 = ChainMail 0.1 (sends no Hello).
    /// 2 = 0.2: Hello with versions.
    /// 3 = 0.4: network policies (owner, admins, removal) and network key changes.
    /// 4 = 0.5: chat and shared devices.
    /// 5 = 0.7: members share their ping to each other member, for choosing relays.
    /// </summary>
    public const ushort Version = 5;

    /// <summary>Oldest protocol this build still connects to. Raise it only for a breaking change.</summary>
    public const ushort MinCompatible = 1;

    /// <summary>What a peer that never sent a Hello is assumed to run.</summary>
    public const ushort Legacy = 1;

    public const string LegacyAppVersion = "0.1";

    public static string AppVersion { get; } = Format(typeof(ProtocolInfo).Assembly.GetName().Version);

    /// <summary>"0.2.0" style text for a version (no revision number).</summary>
    public static string Format(Version? version) =>
        version is null ? "0.0.0" : $"{version.Major}.{version.Minor}.{Math.Max(0, version.Build)}";

    /// <summary>How our protocol relates to a peer's (Unknown until their Hello arrives or times out).</summary>
    public static VersionMatch Compare(ushort peerVersion, ushort peerMinCompatible)
    {
        if (peerVersion == 0)
        {
            return VersionMatch.Unknown;
        }

        if (peerVersion < MinCompatible)
        {
            return VersionMatch.PeerTooOld;
        }

        if (Version < peerMinCompatible)
        {
            return VersionMatch.SelfTooOld;
        }

        return peerVersion < Version ? VersionMatch.PeerOlder
            : peerVersion > Version ? VersionMatch.PeerNewer
            : VersionMatch.Same;
    }
}

public enum VersionMatch
{
    Unknown,
    Same,

    /// <summary>Works, but features added since their version won't work with them.</summary>
    PeerOlder,

    /// <summary>Works; they have features we don't (a hint that an update exists).</summary>
    PeerNewer,

    /// <summary>Can't work together until they update.</summary>
    PeerTooOld,

    /// <summary>Can't work together until we update.</summary>
    SelfTooOld,
}
