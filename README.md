# ChainMail

Play LAN games, or run any LAN software, with friends over the internet. You don't need port forwarding, and no server sits in between.

ChainMail gives every PC in a network a virtual network adapter with a `10.x.y.z` address. To your games those PCs look like they're on the same LAN. LAN discovery works too: ChainMail forwards UDP broadcast and multicast, which games such as Minecraft use to show "LAN worlds".

## Using it

1. Run `ChainMail.exe`. It asks for administrator rights because it needs to create its virtual network adapter.
2. When Windows Firewall asks, allow ChainMail. It needs that to receive connections.
3. One person clicks **Create network**, then **Invite**, and sends the invite code to a friend through any chat.
4. The friend clicks **Join with invite code** and pastes it. ChainMail gives them a reply code to send back.
5. The inviter pastes that reply code into the invite window. Both PCs then connect to each other directly.

Each invite code works once and is valid for 30 minutes. Members who join later connect to everyone else automatically, so only one existing member has to invite each new person.

### Everyday use

- **On/off switch** in the header (also in the tray menu). Off disconnects you from every network, removes the virtual adapter and closes the UDP port. Your networks are kept, and the other members see you as offline. ChainMail remembers the choice next time it starts.
- **Minimize to tray**: minimizing hides the window, leaving only the notification-area icon. The icon turns grey while ChainMail is off. Click it, or launch ChainMail again, to bring the window back. You can turn this off in Settings.
- **Public IP addresses are hidden** until you click them, both yours in the header and the members'. Right-click a shown address to copy it. The activity log hides them too, unless you click **Show IPs**.
- **Start menu and start with Windows** (Settings, off by default). Both install a copy of ChainMail in `C:\Program Files\ChainMail`, where only administrators can change it. Starting with Windows uses a Task Scheduler task, because Windows won't start an administrator app from the normal startup list. The task starts ChainMail in the tray.

### Installing, updating and removing

- **Install**: when `ChainMail.exe` runs from a download, a bar offers to install it. Installing copies it to `C:\Program Files\ChainMail`, adds it to the Start menu and to Windows' Apps list, then restarts from there. The downloaded file can then be deleted.
- **Updates**: ChainMail checks GitHub at start and twice a day (you can turn this off in Settings). When a new version is out, a notification and a bar in the window offer **Update and restart**. An update is installed only if it's signed with the ChainMail release key, matches the size and SHA-256 in its signed description, and is newer than the running version.
- **Versions**: members see each other's ChainMail version on their cards, with a note when one side is older. Older and newer versions keep working together; features added later only work between members who have them.
- **Uninstall** from Windows' Apps list (Settings > Apps > Installed apps). It asks whether to also delete your networks and identity; by default they're kept.

## How it works without a server

- **Invite and reply codes** take the place of a matchmaking server. Each code carries the sender's public key, the addresses it can be reached on, and a one-time secret.
- **Hole punching**: both sides send packets to each other at the same time. This opens a path through both home routers without changing any router settings.
- **Public STUN** (Cloudflare and Google by default, editable in Settings) is used only while you create or answer an invite. It tells ChainMail your PC's public address. These servers never see your traffic.
- **Mesh gossip**: once connected, members share who is in the network and how to reach them. New members find everyone without exchanging more codes.
- **Relay fallback**: if two members can't reach each other directly, their traffic goes through another member they can both reach. It stays end-to-end encrypted. ChainMail keeps trying to switch back to a direct path.
- **Encryption**: every connection uses a Noise-style handshake (P-256, HKDF-SHA256) and AES-256-GCM.

## Limits

- Windows 10/11 64-bit, IPv4 only.
- Some networks give every PC a different public port for every destination ("symmetric NAT"). Examples include some mobile hotspots, some carrier-grade NAT, and some company networks. Two PCs that are both on such networks can't connect directly. They can still connect if a third member can reach both of them.
- If ChainMail runs without administrator rights, you can manage networks, but games won't see each other.

## Files

When running as administrator, ChainMail keeps its files in folders only administrators can open:

- `%ProgramData%\ChainMail\Users\<your SID>\config.json`: your identity and networks. Private keys are encrypted with Windows DPAPI.
- `chainmail.log` (same folder): the activity log.
- `app.json` (same folder): window and on/off preferences.
- `%ProgramData%\ChainMail\native\`: libraries that are packed inside the exe and unpacked on first run.

A dev build running without administrator rights uses `%LocalAppData%\ChainMail`, or `CHAINMAIL_DATA_DIR` if set.

## Building

You need the .NET 11 SDK.

```powershell
.\publish.ps1
```

This builds the single self-contained `dist\ChainMail.exe` (NativeAOT, about 24 MB). The native libraries inside it are Brotli-compressed. That needs the `dotnet` CLI; a Visual Studio build embeds them uncompressed, which makes the exe about 12 MB bigger. Add `-AsInvoker` to get a dev build, `dist\ChainMail-dev.exe`, which starts without a UAC prompt. It runs without the virtual adapter.

Run the tests:

```powershell
dotnet test --project tests/ChainMail.Tests
```

The tests use real UDP on loopback.

To run a second instance on the same PC, set `CHAINMAIL_DATA_DIR` to a different folder.

### Releasing

Releases are signed with an ECDSA P-256 key that only the maintainer holds. Its public half is built into the app (`src/ChainMail.App/Services/Updates/ReleaseKey.cs`). The key tool is `tools/ChainMail.ReleaseTool`:

```powershell
dotnet run --project tools/ChainMail.ReleaseTool -- keygen          # once: creates the key
dotnet run --project tools/ChainMail.ReleaseTool -- backup key.pem  # copy of the key for safekeeping
```

The key is stored in `%AppData%\ChainMail-release`, encrypted with a passphrase that the tool asks for every time it signs, so other programs on the PC can't use it. It's never in the repository. Losing the key or its passphrase means installed copies can't accept updates anymore, so keep the backup somewhere other than this PC. (A key made by the first version of the tool is in `release-key.dpapi`; `migrate` moves it to the passphrase format.)

To release: raise `<Version>` in `Directory.Build.props`, run `.\publish.ps1 -Sign`, then attach `ChainMail.exe`, `release.json` and `release.json.sig` from `dist\release` to a GitHub release tagged `v<version>`. Raise `ProtocolInfo.Version` in `src/ChainMail.Core/Protocol/ProtocolInfo.cs` when the wire format changes, and `MinCompatible` only for a breaking change.

### Layout

| Project | What's in it |
| --- | --- |
| `src/ChainMail.Core` | Mesh, handshake and crypto, NAT traversal, Wintun adapter, config |
| `src/ChainMail.App` | Avalonia desktop app |
| `src/ChainMail.Cli` | Console version for testing: `chainmail-cli --data <folder> [--tunnel]` |
| `tools/ChainMail.ReleaseTool` | Release signing key and release signing |
| `tests/ChainMail.Tests` | Unit tests and loopback integration tests |

## Third-party

[Wintun](https://www.wintun.net/) by WireGuard LLC provides the virtual adapter. It is shipped unmodified inside the exe; see `native/wintun/LICENSE.txt`.
