# ChainMail

**ChainMail** is a peer-to-peer virtual private network (VPN) application for Microsoft Windows. It connects computers over the internet as though they shared a local area network (LAN), allowing LAN multiplayer games and other LAN software to be used between remote players. Unlike services such as LogMeIn Hamachi, ChainMail does not rely on a central coordination server: computers are introduced to one another with invite codes and then communicate directly, without port forwarding or changes to router settings.

| | |
| --- | --- |
| **Developer** | Aswederry |
| **Written in** | C# (.NET, compiled with NativeAOT) |
| **User interface** | Avalonia |
| **Operating system** | Windows 10 and Windows 11 (64-bit) |
| **Type** | Mesh virtual private network |
| **License** | MIT |
| **Releases** | [GitHub Releases](https://github.com/Aswederry/ChainMail/releases) |

## Overview

Each computer that joins a ChainMail network receives a virtual network adapter with a private address in the `10.0.0.0/8` range. Applications on that computer see the other members of the network as machines on the same LAN and can reach them at those addresses. ChainMail also forwards UDP broadcast and multicast traffic, which many games use to discover sessions on a local network; for example, Minecraft's list of "LAN worlds" works between members as it would on a physical LAN. A computer in several networks sends this traffic to the members of all of them, each from its address in that network. Windows' own discovery traffic, such as multicast DNS, LLMNR, SSDP and NetBIOS name lookups, is not forwarded, as it is not used by games and would reveal the computer's name to other members.

Windows sends broadcasts and multicast that an application does not direct to a particular adapter through only one adapter. By default ChainMail asks Windows to prefer its adapter, so that games find members. So that other computers on the local network still find games hosted on the computer, ChainMail sends a copy of such traffic out of each physical network adapter, from that adapter's address: a broadcast becomes a broadcast to that local network alone, and multicast is sent out of that adapter. This requires administrator rights; without them, or after clearing "Send local network discovery (broadcasts) through ChainMail" in Settings, Windows' own choice of adapter applies.

The program is distributed as a single self-contained executable of about 27 MB. It requires administrator rights, because creating the virtual adapter is a privileged operation.

## Usage

A network is created by one of its future members. To admit another person, an existing member generates an invite code and sends it to them through any messaging service. The recipient enters the code in ChainMail, which immediately tries to connect to the inviting member. If that succeeds, as it usually does when the inviting member's router accepts the connection, nothing more is needed. Otherwise ChainMail produces a reply code to be sent back; once the inviting member enters it, both computers try to reach each other at the same time, which works through most routers. Both members are told which of the two methods made the connection. Invite codes can be used only once and expire after 30 minutes.

Members who join later are introduced to the rest of the network automatically, so each newcomer needs to exchange codes with only one existing member.

Members find each other again on their own after a restart, using the addresses they last knew; a computer also keeps telling the others its last known public address for up to a day after a restart, until it learns the current one. If the internet addresses of every member changed while they were apart, for example because their routers were restarted, they may no longer be able to find one another; a network in this state shows a notice after a few minutes. Any member can then create a reconnect code from the network's Reconnect button and send it to another member, who enters it where invite codes are entered. Reconnect codes work like invite codes, including the reply in the other direction when needed, but they admit no one: they are accepted only by members of the same network and only tell them where the sender can be reached. Once two members are connected again, the others usually follow automatically.

### Names

Members can be reached by name as well as by address. Each member's display name, reduced to lowercase letters, digits and hyphens, is available as `name.network.chainmail`, and also as `name.chainmail` when no other network has a member of that name; for example, a member called Sam in a network called LAN party is `sam.chainmail` or `sam.lan-party.chainmail`. The names can be used wherever an application accepts a host name, such as the direct-connect field of a game. ChainMail answers these names itself, on the loopback address 127.77.77.77, and directs Windows to send it only names ending in `.chainmail` through a Name Resolution Policy Table rule; all other name lookups are unaffected.

### Chat

Each network has a chat, shown in a tab beside its member list. Messages are sent directly to the members connected at the time, over the same encrypted connections as other traffic; they are not stored on any server or on disk, and members who are offline do not receive them later. The chat also notes when members come online or go offline. A message that arrives while the chat is not in view shows a Windows notification, which can be turned off in the settings. Members running versions older than 0.5 cannot receive chat messages; the sender is told which members these are.

### Shared devices

A member can share a device on their local network, such as a network storage device or a game server running on another computer, or a server on their own computer that accepts only local connections. Other members reach the device through the sharing member's computer, at that member's name or address and a port chosen when sharing; for example, a server shared by Sam on port 25565 is reached at `sam.chainmail:25565`. ChainMail forwards TCP connections, UDP traffic or both, accepts them only from members of the network, and does not reveal the device's actual address to other members. Each network lists the devices shared with it in a separate tab.

### Roles

The member who creates a network is its owner. The owner can appoint other members as admins and remove anyone; admins can remove ordinary members and decide whether every member or only admins may invite new ones. A removed member is disconnected and cannot return without a new invite from an admin. Networks created before version 0.5 have no owner: when the first such change is made, every member at that time becomes an admin.

### Everyday operation

ChainMail can be switched off without leaving its networks. While off, it disconnects from every network, removes the virtual adapter and closes its network port, and other members see the computer as offline; the setting is remembered between sessions. Individual networks can be switched off in the same way, which disconnects only their members and removes only their address from the adapter. The application can minimize to the Windows notification area, where its icon is shown in grey while it is switched off.

Each member's entry in the member list shows how the member is reached (directly or through another member), its latency, and the amount of data exchanged with it in each direction since ChainMail started, with the current speed while data is moving.

When members come online or go offline, ChainMail shows a Windows notification, optionally accompanied by a short chime whose volume is set in Settings. The chime is not played while a full-screen application, such as a game, is running.

### Troubleshooting

Each member's menu offers a connection check, which explains whether that member is connected directly, through another member or not at all, and the likely reason. It describes in particular routers that use a different public port for every destination (symmetric NAT), which prevent some direct connections. The check can also ask the STUN servers how they see the computer. Members running version 0.6 or later tell each other how their routers behave in this respect, as last observed by the STUN servers, without sharing any address.

Settings can save a diagnostics file describing ChainMail's state, its networks and its recent activity, to be sent when asking for help. Member and network names in it are replaced by labels such as "Member 2", including the names of members who have left and earlier names, and public internet addresses, identifiers, `.chainmail` names, codes and the Windows user name are removed. The file is only saved where the user chooses. Problems are reported as issues on the project's GitHub page; the Report a problem button in Settings opens the report form in the browser, to which the file can be attached.

To limit accidental disclosure, for example during screen sharing or streaming, public IP addresses are hidden in the interface until clicked. This applies to the user's own address, the addresses of other members, and addresses in the activity log.

ChainMail can optionally add itself to the Start menu (for all users of the computer, whose Start menu only administrators can change) and start when the user signs in to Windows. Because Windows does not start applications that require administrator rights from its ordinary startup list, the latter is implemented as a Task Scheduler task for that user, which starts the program in the notification area.

### Installation and updates

When run from a downloaded file, ChainMail offers to install itself. Until then it keeps its own file locked, so that no other program can replace it before it is copied. Installation copies the program to `C:\Program Files\ChainMail`, a folder that only administrators can modify, adds a Start menu entry, and registers the program in the Windows list of installed applications, from which it can later be uninstalled. Uninstallation keeps the user's networks and identity by default, so that a reinstalled copy can rejoin them.

The program checks GitHub for new releases when it starts and twice a day afterwards; the check can be disabled. When a newer version is available, ChainMail shows a notification and offers to update and restart. An update is installed only if its release description carries a valid signature from the project's release key, is meant for 64-bit Windows and has not expired (descriptions are valid for a year from publication), the downloaded file matches the size and SHA-256 hash in that description, and its version is newer than the running one. If an updated installed copy fails to start, the previous version is restored.

Members can see which ChainMail version each other member is running. Different versions remain compatible with one another; features introduced in later versions work only between members whose versions support them.

## Design

ChainMail is designed to operate without infrastructure of its own. The functions that such programs usually delegate to a central server are distributed among the members of each network.

### Discovery and connection

Invite and reply codes take the place of a matchmaking server. Each code contains the sender's public key, the network addresses at which the sender can be reached, and a single-use secret. Reconnect codes contain the network's identifier, the sender's identifier and addresses, and an expiry time; they are signed with the sender's own key, so that no one can create one in another member's name, and authenticated with the network key.

Most home internet connections sit behind network address translation (NAT), which ordinarily prevents incoming connections. ChainMail establishes direct connections through NAT by UDP hole punching: both computers send packets to one another at the same time, causing each router to accept the other's traffic as replies. Universal Plug and Play (UPnP) and other mechanisms that alter router configuration are not used.

To learn its public address, a computer queries public STUN servers (by default those operated by Cloudflare and Google, configurable in the settings). These queries are made only while an invite or reconnect code is being created or answered, or when the user runs a connection check. STUN servers do not relay or observe any network traffic.

### Mesh and relaying

Once connected, members exchange signed membership records and the addresses at which each member can be reached, a process known as gossip. This allows every member to find and connect to every other member without further codes. Members running version 0.7 or later that already hold the same records exchange only a short fingerprint of them, and the full records only when the fingerprints differ.

When two members cannot establish a direct connection, their traffic is relayed through a third member that both can reach. Members running version 0.7 or later tell each other their latency to the members they are directly connected to, and the relay with the lowest latency over the whole route is chosen; a faster one replaces it only when it is clearly faster, so that the route does not change back and forth. Relayed traffic remains end-to-end encrypted between the two members, and ChainMail continues to attempt a direct connection in the background. While data is being sent to a member, a direct connection that stops answering is checked every second and, after six seconds of silence, abandoned for a relay; without traffic, the limit is 25 seconds.

### Security

Connections are established with a handshake modeled on the Noise Protocol Framework, using elliptic-curve cryptography on the NIST P-256 curve and HKDF-SHA256 for key derivation. Traffic is encrypted with AES-256-GCM, and session keys are replaced periodically. Private keys stored on disk are encrypted with the Windows Data Protection API (DPAPI).

Every member holds a shared network key, which is required to connect. Roles and removals are recorded in a network policy whose successive versions are each signed by the owner or an admin of the previous version, so members verify every change in order; a network's identifier is derived from its owner's public key, which prevents others from claiming ownership. Removing a member also replaces the network key. The new key is sent only over existing encrypted connections, while the previous key remains accepted from members who were already known when it was replaced, so that members who were offline at the time can still reconnect and receive it. Members running versions older than 0.5 cannot receive a new key and are disconnected until they update.

## Limitations

ChainMail runs only on 64-bit Windows 10 and Windows 11 and supports only IPv4.

Some networks assign a different public port to every destination, a behavior known as symmetric NAT; examples include some mobile hotspots, carrier-grade NAT deployments and corporate networks. A computer behind symmetric NAT cannot connect directly to another behind symmetric NAT, nor to one whose router accepts replies only from the exact address and port it sent to (a port-restricted router). Such computers can still communicate if a third member can reach both of them, and the connection check reports when this is the cause.

When run without administrator rights, ChainMail can manage networks but cannot create its virtual adapter, so applications on that computer cannot reach other members.

## Data storage

When running with administrator rights, ChainMail stores its data in folders accessible only to administrators:

| Location | Contents |
| --- | --- |
| `%ProgramData%\ChainMail\Users\<SID>\config.json` | Identity and network memberships; private keys are encrypted with DPAPI |
| `%ProgramData%\ChainMail\Users\<SID>\chainmail.log` | Activity log |
| `%ProgramData%\ChainMail\Users\<SID>\app.json` | Interface preferences |
| `%ProgramData%\ChainMail\native\` | Native libraries embedded in the executable and unpacked on first run |

While running, ChainMail also adds a Name Resolution Policy Table rule for `.chainmail` to the Windows registry (under `HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`) and removes it when it stops; the rule is also cleared when Windows restarts, and removed on uninstallation. When running with administrator rights, it maintains Windows Firewall rules that let members ping the computer and reach its shared devices: one set per network, each allowing only that network's subnet to reach this computer's address in it, and for shared devices only their ports. It also blocks Windows file and printer sharing (SMB and NetBIOS: TCP 139 and 445, UDP 137 and 138) on this computer's ChainMail addresses. Because the ChainMail adapter is marked as a private network so that games can accept connections, Windows' own file sharing rule would otherwise let every member reach the computer's shared folders and try passwords on its accounts. The block covers only ChainMail's addresses, leaves devices shared through ChainMail on those ports working, and can be turned off in Settings. Uninstalling removes all these rules.

`<SID>` is the Windows security identifier of the signed-in user. Development builds running without administrator rights use `%LocalAppData%\ChainMail`, or the folder named by the `CHAINMAIL_DATA_DIR` environment variable.

## Development

### Building

Building requires the .NET 11 SDK. The release executable is produced with:

```powershell
.\publish.ps1
```

This compiles the single self-contained executable `dist\ChainMail-<version>.exe` with NativeAOT. The native libraries embedded in it are compressed with Brotli, which requires building with the `dotnet` command-line tools; a build from Visual Studio embeds them uncompressed, producing a file about 12 MB larger. The `-AsInvoker` switch produces a development build, `dist\ChainMail-<version>-dev.exe`, which starts without a User Account Control prompt and runs without the virtual adapter.

### Testing

The test suite comprises unit tests and integration tests that run complete nodes over the loopback interface:

```powershell
dotnet test --project tests/ChainMail.Tests
```

A second instance can be run on the same computer by setting `CHAINMAIL_DATA_DIR` to a different folder.

### Translation

All text shown to users is kept in two resource files: `src/ChainMail.App/Resources/Strings.resx` for the interface and `src/ChainMail.Core/Resources/CoreStrings.resx` for the activity log and error messages. A translation consists of a copy of each file named with a language code, such as `Strings.it.resx` and `CoreStrings.it.resx`, in which the values are translated and the names left unchanged. Placeholders such as `{0}` are kept, and the comment beside an entry describes what each placeholder holds. Entries missing from a translation appear in English. Every language with a translation is listed automatically in the language setting, which takes effect after a restart.

### Releases

Releases are signed with an ECDSA P-256 key held by the maintainer, whose public half is embedded in the application (`src/ChainMail.App/Services/Updates/ReleaseKey.cs`). The key is managed with the release tool in `tools/ChainMail.ReleaseTool`:

```powershell
dotnet run --project tools/ChainMail.ReleaseTool -- keygen          # creates the key (once)
dotnet run --project tools/ChainMail.ReleaseTool -- backup key.pem  # copies it for safekeeping
```

The key is stored in `%AppData%\ChainMail-release`, encrypted with a passphrase that the tool requests each time it signs, and is never part of the repository. Installed copies accept only updates signed with this key, so its loss would prevent them from being updated. Keys created by the first version of the tool use the older `release-key.dpapi` format and can be converted with the `migrate` command.

To publish a release, the version number in `Directory.Build.props` is raised and `.\publish.ps1 -Sign` is run. The four files it places in `dist\release` (`ChainMail-<version>.exe`, `release.json`, `release.json.v2.sig` and `release.json.sig`) are then attached to a GitHub release tagged `v<version>`. `release.json.v2.sig` is the signature checked from version 0.5 on; `release.json.sig` signs the same file in the form that versions before 0.5 check, so that they can still update. The protocol version in `src/ChainMail.Core/Protocol/ProtocolInfo.cs` is raised whenever the wire format changes, and its minimum compatible version only for changes that break compatibility.

### Source layout

| Project | Contents |
| --- | --- |
| `src/ChainMail.Core` | Mesh networking, handshake and cryptography, NAT traversal, virtual adapter, configuration |
| `src/ChainMail.App` | Desktop application |
| `src/ChainMail.Cli` | Command-line version used for testing: `chainmail-cli --data <folder> [--tunnel]` |
| `tools/ChainMail.ReleaseTool` | Release signing |
| `tests/ChainMail.Tests` | Unit and integration tests |

## License

ChainMail is free and open-source software released under the [MIT License](LICENSE).

## Third-party components

The virtual network adapter is provided by [Wintun](https://www.wintun.net/), developed by WireGuard LLC. It is distributed unmodified inside the executable under its own license; see `native/wintun/LICENSE.txt`.
