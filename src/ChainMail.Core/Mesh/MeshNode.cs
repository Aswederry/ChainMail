using ChainMail.Core.Resources;
using System.Net;
using System.Security.Cryptography;
using ChainMail.Core.Config;
using ChainMail.Core.Crypto;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Model;
using ChainMail.Core.Nat;
using ChainMail.Core.Net;
using ChainMail.Core.Protocol;
using ChainMail.Core.Transport;

namespace ChainMail.Core.Mesh;

/// <summary>
/// A ChainMail node: the public face of the mesh. Owns the UDP socket, the services that run the
/// mesh and a maintenance thread that drives their timers.
/// </summary>
public sealed class MeshNode : IDisposable
{
    private const int MaxNameLength = 32;
    private static readonly Comparison<NetworkSnapshot> CompareNetworks =
        static (a, b) => StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name);
    private static readonly Comparison<MemberSnapshot> CompareMembers = static (a, b) =>
    {
        int status = b.Status.CompareTo(a.Status);
        return status != 0 ? status : StringComparer.CurrentCultureIgnoreCase.Compare(a.Name, b.Name);
    };

    private readonly MeshContext _ctx;
    private readonly IConfigStore _store;
    private readonly ReceiveDispatcher _dispatcher;
    private readonly AutoResetEvent _wake = new(false);
    private NodeSettings _settings;
    private Thread? _maintenance;
    private readonly System.Net.IPEndPoint? _nameEndpoint;
    private readonly bool _installNameRule;
    private Names.NameServer? _names;
    private bool _nameRuleInstalled;
    private volatile bool _stopping;
    private int _disposed;
    private long _lastSave;
    private long _cachedPublicPacked;
    private string? _cachedPublicEndpointText;

    private MeshNode(MeshNodeOptions options, AppConfig config, StaticIdentity identity, UdpTransport transport)
    {
        _store = options.Store;
        _nameEndpoint = options.NameServerEndpoint;
        _installNameRule = options.InstallNameRule;
        _settings = new NodeSettings(
            SanitizeName(config.DisplayName),
            config.UdpPort,
            config.StunServers.ToArray(),
            config.PreferAdapterForBroadcast,
            config.MarkAdapterPrivate);

        bool allowLoopback = IPAddress.IsLoopback(options.BindAddress) || options.CandidateOverride is not null;
        _ctx = new MeshContext(identity, options.Timings, options.Log, transport, options.Tunnel, allowLoopback)
        {
            DisplayName = _settings.DisplayName,
            StunServers = _settings.StunServers,
            LanMirror = options.Tunnel is not null && config.PreferAdapterForBroadcast ? new LanMirror(options.Log) : null,
        };
        _ctx.Candidates = new CandidateGatherer(
            transport, _ctx.Stun, _ctx.PublicAddresses, () => _ctx.StunServers, _ctx.IsVirtualAddress, options.CandidateOverride, options.Log);
        _ctx.Control = new ControlMessageHandler(_ctx);
        _ctx.Handshakes = new HandshakeService(_ctx);
        _ctx.Connections = new ConnectionManager(_ctx);
        _ctx.Gossip = new GossipService(_ctx);
        _ctx.Policies = new PolicyService(_ctx);
        _ctx.Chat = new ChatService(_ctx);
        _ctx.Shares = new Sharing.ShareService(_ctx, options.ShareListenAddressForTests);
        _ctx.Paths = new PathService(_ctx);
        _ctx.Relay = new RelayService(_ctx);
        _ctx.Invites = new InviteService(_ctx);
        _ctx.Joins = new JoinService(_ctx);
        _ctx.Reconnects = new ReconnectService(_ctx);
        _ctx.NatInfo = new NatInfoService(_ctx);
        _ctx.DataPlane = new DataPlane(_ctx);
        _dispatcher = new ReceiveDispatcher(_ctx);
        _ctx.Dispatcher = _dispatcher;

        lock (_ctx.Sync)
        {
            ConfigMapper.Restore(_ctx, config);
            _ctx.TopologyChanged(tagKeysChanged: true);
        }
    }

    public NodeId Id => _ctx.Me;

    public IPv4Endpoint LocalEndpoint => _ctx.Transport.LocalEndpoint;

    /// <summary>Test hook: packets delivered to this node when it runs without a tunnel.</summary>
    internal DataPlane DataPlane => _ctx.DataPlane;

    internal UdpTransport Transport => _ctx.Transport;

    internal MeshContext Context => _ctx;

    /// <summary>Loads (or creates) the identity and saved networks, and binds the UDP socket.</summary>
    public static MeshNode Create(MeshNodeOptions options)
    {
        AppConfig config = options.Store.Load();
        bool isNewIdentity = false;
        StaticIdentity identity;
        try
        {
            if (config.IdentityPrivateKey is { } privateKey && config.IdentityPublicKey is { } publicKey)
            {
                byte[] privBytes = Convert.FromBase64String(privateKey);
                byte[] pubBytes = Convert.FromBase64String(publicKey);
                try
                {
                    identity = StaticIdentity.Import(privBytes, pubBytes);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(privBytes);
                }
            }
            else
            {
                throw new CryptographicException("No identity yet.");
            }
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            if (config.IdentityPrivateKey is not null)
            {
                options.Log.Error(Loc.F(CoreStrings.Node_IdentityReset, ex.Message));
                config.Networks.Clear();
            }

            identity = StaticIdentity.Generate();
            isNewIdentity = true;
        }

        // Clear transient plaintext private key from the loaded AppConfig object.
        config.IdentityPrivateKey = null;

        UdpTransport transport = UdpTransport.Bind(options.BindAddress, options.UdpPortOverride ?? config.UdpPort, options.Log);
        try
        {
            var node = new MeshNode(options, config, identity, transport);
            if (isNewIdentity)
            {
                node.SaveNow();
            }

            return node;
        }
        catch
        {
            transport.Dispose();
            identity.Dispose();
            throw;
        }
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_stopping, this);
        if (_maintenance is not null)
        {
            throw new InvalidOperationException("Already started.");
        }

        _ctx.Candidates.RefreshLanIfStale();
        lock (_ctx.Sync)
        {
            foreach (MeshNetwork network in _ctx.Networks.Values)
            {
                if (!network.IsJoining)
                {
                    _ctx.ApplyAdapterAddress(network);
                }
            }

            _ctx.Gossip.RefreshOwnCandidates();
        }

        _ctx.Transport.Start(_dispatcher);
        _ctx.Tunnel?.Start(_ctx.DataPlane);
        _maintenance = new Thread(MaintenanceLoop, maxStackSize: 256 * 1024) { IsBackground = true, Name = "ChainMail maintenance" };
        _maintenance.Start();
        _ctx.Log.Info(Loc.F(CoreStrings.Node_Listening, Id.ToShortString(), LocalEndpoint.Port));
        StartNames();
    }

    /// <summary>
    /// Chat messages from other members. Raised on a network thread, under the node's lock: hand the
    /// message to another thread and return.
    /// </summary>
    public event Action<ChatMessage>? ChatReceived
    {
        add => _ctx.Chat.Received += value;
        remove => _ctx.Chat.Received -= value;
    }

    /// <summary>
    /// Shares a device on this computer's local network with a network's members, who reach it at this
    /// computer's address and <paramref name="port"/>. Returns the share's id.
    /// </summary>
    public uint ShareDevice(NetworkId networkId, string name, string deviceAddress, int devicePort, int port, Sharing.ShareProtocols protocols)
    {
        name = Log.SanitizeText(name ?? "").Trim();
        if (name.Length == 0)
        {
            throw new ArgumentException(CoreStrings.Share_NameRequired);
        }

        if (name.Length > Sharing.SharedDevice.MaxNameBytes)
        {
            name = name[..Sharing.SharedDevice.MaxNameBytes].Trim();
        }

        if (!IPv4.TryParse((deviceAddress ?? "").Trim(), out uint device) || !Sharing.SharedDevice.IsAllowedTarget(device))
        {
            throw new ArgumentException(CoreStrings.Share_BadAddress);
        }

        if (devicePort is < 1 or > ushort.MaxValue || port is < 1 or > ushort.MaxValue)
        {
            throw new ArgumentException(CoreStrings.Share_BadPort);
        }

        if ((protocols & Sharing.ShareProtocols.Both) == 0)
        {
            throw new ArgumentException(CoreStrings.Share_NoProtocol);
        }

        lock (_ctx.Sync)
        {
            MeshNetwork network = ActiveNetwork(networkId);
            if (_ctx.IsVirtualAddress(device))
            {
                throw new ArgumentException(CoreStrings.Share_VirtualAddress);
            }

            if (network.Shares.Count >= Sharing.SharedDevice.MaxPerNetwork)
            {
                throw new InvalidOperationException(CoreStrings.Share_TooMany);
            }

            if (network.Shares.Any(s => s.Port == port && (s.Protocols & protocols) != 0))
            {
                throw new InvalidOperationException(Loc.F(CoreStrings.Share_PortTaken, port));
            }

            uint id;
            do
            {
                id = (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue);
            }
            while (network.Shares.Any(s => s.Id == id));

            network.Shares.Add(new Sharing.SharedDevice(id, name, (ushort)port, protocols & Sharing.ShareProtocols.Both, device, (ushort)devicePort));
            _ctx.MarkDirty();
            _ctx.Shares.Announce(network);
            _ctx.Shares.Tick(MeshContext.Now);
            return id;
        }
    }

    /// <summary>Stops sharing a device.</summary>
    public void StopSharing(NetworkId networkId, uint id)
    {
        lock (_ctx.Sync)
        {
            if ((_ctx.Networks.TryGetValue(networkId, out MeshNetwork? network) || _ctx.PausedNetworks.TryGetValue(networkId, out network)) &&
                network.Shares.RemoveAll(s => s.Id == id) > 0)
            {
                _ctx.MarkDirty();
                if (_ctx.Networks.ContainsKey(networkId))
                {
                    _ctx.Shares.Announce(network);
                }

                _ctx.Shares.Tick(MeshContext.Now);
            }
        }
    }

    /// <summary>Sends a chat message to every member connected now; there's no history for later.</summary>
    public ChatSendResult SendChat(NetworkId networkId, string text)
    {
        lock (_ctx.Sync)
        {
            return _ctx.Chat.Send(ActiveNetwork(networkId), text);
        }
    }

    /// <summary>The address of a .chainmail name, or null if no member has it.</summary>
    public uint? ResolveName(string name)
    {
        // Lookups come from any program on this computer: answer from a table at most a second old,
        // so a flood of queries can't keep the node's lock busy.
        Names.NameTable? table = _nameCache;
        if (table is null || MeshContext.Now - _nameCacheAt > 1000)
        {
            lock (_ctx.Sync)
            {
                table = BuildNameTable();
            }
        }

        return table.TryResolve(name, out uint address) ? address : null;
    }

    private volatile Names.NameTable? _nameCache;
    private long _nameCacheAt;

    /// <summary>The name server's address, when it's running.</summary>
    public System.Net.IPEndPoint? NameServerEndpoint => _names?.Endpoint;

    private void StartNames()
    {
        if (_nameEndpoint is not { } endpoint)
        {
            return;
        }

        try
        {
            _names = Names.NameServer.Start(endpoint, ResolveName, _ctx.Log);
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            _ctx.Log.Warn(Loc.F(CoreStrings.Names_PortTaken, endpoint, ex.Message));
            if (_installNameRule)
            {
                // Don't leave Windows sending .chainmail lookups to whatever holds the port.
                Tunnel.Windows.NameRule.Remove();
            }

            return;
        }

        if (_installNameRule)
        {
            try
            {
                Tunnel.Windows.NameRule.Install(Names.NameTable.Suffix, endpoint.Address.ToString());
                _nameRuleInstalled = true;
                _ctx.Log.Info(CoreStrings.Names_Ready);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                _ctx.Log.Warn(Loc.F(CoreStrings.Names_RuleFailed, ex.Message));
            }
        }
    }

    /// <summary>Names of every member of every network that's on, this computer included. Under the lock.</summary>
    private Names.NameTable BuildNameTable()
    {
        var entries = new List<Names.NameEntry>();
        foreach (MeshNetwork network in _ctx.Networks.Values)
        {
            if (network.IsJoining || network.MyIp == 0)
            {
                continue;
            }

            entries.Add(new Names.NameEntry(network.Id, network.Name, Id, _ctx.DisplayName, network.MyIp));
            foreach (Peer peer in network.PeerArray)
            {
                if (peer.Record.VirtualIp != 0 && !network.IsRemoved(peer.Id))
                {
                    entries.Add(new Names.NameEntry(network.Id, network.Name, peer.Id, peer.DisplayName, peer.Record.VirtualIp));
                }
            }
        }

        Names.NameTable built = Names.NameTable.Build(entries);
        _nameCacheAt = MeshContext.Now;
        _nameCache = built;
        return built;
    }

    /// <summary>Creates a new network with this node as its first member.</summary>
    public NetworkId CreateNetwork(string name)
    {
        name = Log.SanitizeText(name).Trim();
        if (name.Length == 0)
        {
            throw new ArgumentException(CoreStrings.Node_NameRequired, nameof(name));
        }

        List<LocalNetwork> localNetworks = LocalAddresses.GetLanNetworks(_ctx.IsVirtualAddress, Tunnel.WintunNames.AdapterName);
        lock (_ctx.Sync)
        {
            // The id is derived from our key, which proves to every member that we created (own) it.
            byte[] ownerNonce = RandomNumberGenerator.GetBytes(NetworkPolicy.OwnerNonceSize);
            NetworkId networkId = NetworkPolicy.OwnedNetworkId(_ctx.Identity.PublicKey, ownerNonce);
            var network = new MeshNetwork(networkId, name[..Math.Min(name.Length, 64)]);
            byte[] psk = RandomNumberGenerator.GetBytes(ControlMessages.PskSize);
            try
            {
                network.SetPsk(psk);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(psk);
            }

            _ctx.Policies.StartOwned(network, ownerNonce);

            network.SubnetBase = AddressAllocator.PickSubnet(_ctx.AllSubnets.ToList(), localNetworks);
            network.MyIp = AddressAllocator.AllocateHost(network, Id);
            network.Self = new MemberRecord
            {
                Id = Id,
                StaticKey = _ctx.Identity.PublicKey,
                Name = _ctx.DisplayName,
                VirtualIp = network.MyIp,
                Version = MemberVersions.Next(0),
                Candidates = _ctx.Candidates.GetCurrent(),
            }.Sign(_ctx.Identity, network.Id);
            _ctx.Networks[network.Id] = network;
            _ctx.ApplyAdapterAddress(network);
            _ctx.TopologyChanged(tagKeysChanged: true);
            _ctx.Log.Info(Loc.F(CoreStrings.Node_Created, network.Name, network.SubnetText, IPv4.Format(network.MyIp)));
            return network.Id;
        }
    }

    /// <summary>Makes an invite code for someone to join the network. May ask STUN for our public address.</summary>
    public Task<string> CreateInviteAsync(NetworkId network, CancellationToken cancellationToken = default) =>
        _ctx.Invites.CreateInviteAsync(network, cancellationToken);

    /// <summary>Inviter: who joined with this invite code, once they have; null before that.</summary>
    public InviteResult? GetInviteResult(string inviteCode)
    {
        ulong inviteId;
        try
        {
            inviteId = InviteCode.Decode(inviteCode).InviteId;
        }
        catch (FormatException)
        {
            return null;
        }

        lock (_ctx.Sync)
        {
            return _ctx.Invites.ResultFor(inviteId);
        }
    }

    /// <summary>Inviter: the joiner's reply code was pasted. Returns the joiner's name.</summary>
    public string AcceptReplyCode(string replyCode) => _ctx.Invites.AcceptReply(replyCode);

    /// <summary>Inviter: the joiner's reply code was pasted. Returns the joiner's name and authenticated NodeId.</summary>
    public string AcceptReplyCode(string replyCode, out NodeId joinerId) => _ctx.Invites.AcceptReply(replyCode, out joinerId);

    /// <summary>
    /// Makes a reconnect code: any other member of the network can paste it to reach this computer again
    /// after everyone's addresses changed. May ask STUN for our public address.
    /// </summary>
    public Task<string> CreateReconnectCodeAsync(NetworkId network, CancellationToken cancellationToken = default) =>
        _ctx.Reconnects.CreateCodeAsync(network, cancellationToken);

    /// <summary>
    /// Starts reaching the member who made a reconnect code. Throws <see cref="FormatException"/> for a damaged
    /// code and <see cref="InvalidOperationException"/> for one this computer can't use.
    /// </summary>
    public Task<ReconnectHandle> UseReconnectCodeAsync(string reconnectCode, CancellationToken cancellationToken = default) =>
        _ctx.Reconnects.UseCodeAsync(reconnectCode, cancellationToken);

    /// <summary>
    /// The connection check the user asked for: asks the STUN servers where they see this computer (the only
    /// use of STUN outside invites and reconnect codes, and only on request) and says how the router behaves.
    /// </summary>
    public async Task<ConnectionCheck> CheckConnectionAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_stopping, this);
        int answers = await _ctx.Candidates.QueryStunAsync(cancellationToken).ConfigureAwait(false);
        lock (_ctx.Sync)
        {
            ObjectDisposedException.ThrowIf(_stopping, this); // switched off meanwhile: no answers isn't the router's fault
            NatBehavior nat = _ctx.NatInfo.Refresh();
            IPv4Endpoint? publicEndpoint = _ctx.PublicAddresses.GetFresh(60_000) is { Length: > 0 } fresh ? fresh[0] : null;
            return new ConnectionCheck(answers, publicEndpoint?.ToString(), nat, LocalEndpoint.Port);
        }
    }

    /// <summary>Joiner: starts joining with an invite code; returns the reply code to send back.</summary>
    public Task<JoinHandle> BeginJoinAsync(string inviteCode, CancellationToken cancellationToken = default) =>
        _ctx.Joins.BeginJoinAsync(inviteCode, cancellationToken);

    public void LeaveNetwork(NetworkId id)
    {
        lock (_ctx.Sync)
        {
            if (_ctx.PausedNetworks.Remove(id, out MeshNetwork? paused))
            {
                // Nobody is connected to tell, so the other members keep listing this computer as offline.
                _ctx.Shares.StopForNetwork(id);
                paused.ZeroPsk();
                _ctx.MarkDirty();
                _ctx.Log.Info(Loc.F(CoreStrings.Node_Left, paused.Name));
                return;
            }

            if (!_ctx.Networks.TryGetValue(id, out MeshNetwork? network))
            {
                return;
            }

            if (!network.IsJoining)
            {
                // Tell everyone we're reachable now; they keep the signed tombstone so gossip can't revive us.
                _ctx.Gossip.UpdateSelf(network, r => r with { Flags = MemberFlags.Left });
            }

            _ctx.Shares.StopForNetwork(id);
            _ctx.DropNetwork(network);
            _ctx.Log.Info(Loc.F(CoreStrings.Node_Left, network.Name));
        }

        _wake.Set();
    }

    /// <summary>
    /// Switches one network off or back on without leaving it. While off, its address is removed from
    /// the adapter, its members are disconnected and their packets ignored, so they see this computer
    /// as offline. Saved, so it stays off after a restart.
    /// </summary>
    public void SetNetworkOn(NetworkId id, bool on)
    {
        lock (_ctx.Sync)
        {
            if (on)
            {
                if (!_ctx.PausedNetworks.Remove(id, out MeshNetwork? network))
                {
                    return;
                }

                _ctx.Networks[id] = network;
                _ctx.ApplyAdapterAddress(network);
                if (network.Self.Name != _ctx.DisplayName)
                {
                    _ctx.Gossip.UpdateSelf(network, r => r with { Name = _ctx.DisplayName });
                }

                _ctx.Log.Info(Loc.F(CoreStrings.Node_NetworkOn, network.Name));
            }
            else
            {
                if (!_ctx.Networks.TryGetValue(id, out MeshNetwork? network) || network.IsJoining)
                {
                    return;
                }

                long now = MeshContext.Now;
                foreach (Peer peer in network.Peers.Values)
                {
                    _ctx.Handshakes.CancelFor(peer);
                    _ctx.Connections.Disconnect(peer, now);
                }

                _ctx.Shares.StopForNetwork(id);
                _ctx.Invites.RemoveFor(network);
                _ctx.RemoveAdapterAddress(network);
                _ctx.Networks.Remove(id);
                _ctx.PausedNetworks[id] = network;
                _ctx.Log.Info(Loc.F(CoreStrings.Node_NetworkOff, network.Name));
            }

            _ctx.TopologyChanged(tagKeysChanged: true);
            _ctx.MarkDirty();
        }

        _wake.Set();
    }

    /// <summary>
    /// Removes a member (owner or admins only). Everyone disconnects from it and refuses it from then on;
    /// it can only come back through an invite from an admin.
    /// </summary>
    public void RemoveMember(NetworkId id, NodeId member)
    {
        lock (_ctx.Sync)
        {
            MeshNetwork network = ActiveNetwork(id);
            if (member == Id)
            {
                throw new InvalidOperationException(CoreStrings.Policy_NotAllowed);
            }

            // A new key, so the removed member can't come back under another identity with the one it knows.
            byte[] newKey = RandomNumberGenerator.GetBytes(ControlMessages.PskSize);
            try
            {
                ulong newTag = MeshNetwork.ComputeTag(newKey);
                _ctx.Policies.Change(
                    network,
                    p => p with
                    {
                        Admins = p.Admins.Where(a => a != member).ToArray(),
                        Removed = p.IsRemoved(member) ? p.Removed : p.Removed.Append(member).TakeLast(NetworkPolicy.MaxRemoved).ToArray(),
                        KeyEpoch = p.KeyEpoch + 1,
                        KeyTag = newTag,
                    },
                    newKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(newKey);
            }
        }

        _wake.Set();
    }

    /// <summary>Makes a member an admin or an ordinary member again (the owner only; in networks from before 0.4, any admin).</summary>
    public void SetAdmin(NetworkId id, NodeId member, bool admin)
    {
        lock (_ctx.Sync)
        {
            MeshNetwork network = ActiveNetwork(id);
            _ctx.Policies.Change(network, p =>
            {
                if (!admin)
                {
                    return p with { Admins = p.Admins.Where(a => a != member).ToArray() };
                }

                if (p.Admins.Length >= NetworkPolicy.MaxAdmins)
                {
                    throw new InvalidOperationException(Loc.F(CoreStrings.Policy_TooManyAdmins, NetworkPolicy.MaxAdmins));
                }

                return p.RoleOf(member) != MemberRole.Member ? p : p with { Admins = [.. p.Admins, member] };
            });
        }

        _wake.Set();
    }

    /// <summary>Lets only admins invite, or every member (owner or admins only).</summary>
    public void SetInvitesAdminsOnly(NetworkId id, bool adminsOnly)
    {
        lock (_ctx.Sync)
        {
            _ctx.Policies.Change(ActiveNetwork(id), p => p with { InvitesAdminsOnly = adminsOnly });
        }

        _wake.Set();
    }

    /// <summary>Networks this computer was removed from since the last call: (network name, who removed it).</summary>
    public List<(string Network, string By)> TakeRemovals()
    {
        lock (_ctx.Sync)
        {
            return _ctx.Policies.TakeRemovals();
        }
    }

    private MeshNetwork ActiveNetwork(NetworkId id)
    {
        if (_ctx.PausedNetworks.ContainsKey(id))
        {
            throw new InvalidOperationException(CoreStrings.Policy_NetworkOff);
        }

        return _ctx.Networks.TryGetValue(id, out MeshNetwork? network) && !network.IsJoining
            ? network
            : throw new InvalidOperationException(CoreStrings.Invite_NotMember);
    }

    public NodeSettings GetSettings()
    {
        lock (_ctx.Sync)
        {
            return _settings;
        }
    }

    /// <summary>Applies settings. Name and STUN servers take effect now; port and adapter options on restart.</summary>
    public void UpdateSettings(NodeSettings settings)
    {
        lock (_ctx.Sync)
        {
            string name = SanitizeName(settings.DisplayName);
            _settings = settings with
            {
                DisplayName = name,
                StunServers = settings.StunServers.Select(s => s.Trim()).Where(s => s.Length > 0).ToArray(),
            };
            _ctx.StunServers = _settings.StunServers;
            if (name != _ctx.DisplayName)
            {
                _ctx.DisplayName = name;
                foreach (MeshNetwork network in _ctx.ActiveNetworks.ToList())
                {
                    _ctx.Gossip.UpdateSelf(network, r => r with { Name = name });
                }
            }

            _ctx.MarkDirty();
        }

        _wake.Set();
    }

    public NodeSnapshot GetSnapshot()
    {
        lock (_ctx.Sync)
        {
            long now = MeshContext.Now;
            MeshTimings t = _ctx.Timings;
            Names.NameTable names = BuildNameTable();
            int networkCount = _ctx.Networks.Count + _ctx.PausedNetworks.Count;
            IReadOnlyList<LocalNetwork> localNetworks = _ctx.Candidates.LocalNetworks;
            NetworkSnapshot[] networks = networkCount == 0 ? [] : new NetworkSnapshot[networkCount];
            int ni = 0;
            foreach (MeshNetwork n in _ctx.PausedNetworks.Count == 0 ? _ctx.Networks.Values : _ctx.Networks.Values.Concat(_ctx.PausedNetworks.Values))
            {
                Peer[] peerArray = n.PeerArray;
                bool isOn = !_ctx.PausedNetworks.ContainsKey(n.Id);
                MemberSnapshot[] members;
                if (!n.IsJoining)
                {
                    members = peerArray.Length == 0 ? [] : new MemberSnapshot[peerArray.Length];
                    for (int i = 0; i < peerArray.Length; i++)
                    {
                        members[i] = Describe(peerArray[i], now, t, isOn, n.RoleOf(peerArray[i].Id), names.NameOf(n.Id, peerArray[i].Id));
                    }
                }
                else
                {
                    int visiblePeers = 0;
                    for (int i = 0; i < peerArray.Length; i++)
                    {
                        if (peerArray[i].Record.Version > 0)
                        {
                            visiblePeers++;
                        }
                    }

                    members = visiblePeers == 0 ? [] : new MemberSnapshot[visiblePeers];
                    int mi = 0;
                    for (int i = 0; i < peerArray.Length; i++)
                    {
                        if (peerArray[i].Record.Version > 0)
                        {
                            members[mi++] = Describe(peerArray[i], now, t, isOn, n.RoleOf(peerArray[i].Id), null);
                        }
                    }
                }

                // PeerArray is already pre-sorted by (DisplayName, Id); skip Array.Sort when already ordered.
                if (members.Length > 1 && !IsSorted(members))
                {
                    Array.Sort(members, CompareMembers);
                }

                LocalNetwork? overlap = null;
                if (isOn && !n.IsJoining)
                {
                    foreach (LocalNetwork local in localNetworks)
                    {
                        if (local.Overlaps(n.SubnetBase, 16))
                        {
                            overlap = local;
                            break;
                        }
                    }
                }

                List<DeviceSnapshot>? devices = null;
                if (!n.IsJoining && (n.Shares.Count > 0 || peerArray.Any(p => p.Shares.Count > 0)))
                {
                    devices = [];
                    string myAddress = names.NameOf(n.Id, Id) ?? n.MyIpText;
                    foreach (Sharing.SharedDevice share in n.Shares)
                    {
                        string? problem = isOn ? _ctx.Shares.ProblemOf(n.Id, share.Id) : null;
                        devices.Add(new DeviceSnapshot(
                            Id, _ctx.DisplayName, myAddress, share.Name, share.Port, share.Protocols, Mine: true, Available: isOn && problem is null,
                            share.Id, $"{IPv4.Format(share.DeviceAddress)}:{share.DevicePort}", problem));
                    }

                    foreach (Peer peer in peerArray)
                    {
                        if (n.IsRemoved(peer.Id))
                        {
                            continue;
                        }

                        string address = names.NameOf(n.Id, peer.Id) ?? peer.VirtualIpText;
                        bool online = isOn && peer.IsAlive(now, t.SessionTimeoutMs);
                        foreach (Sharing.SharedDeviceInfo share in peer.Shares)
                        {
                            devices.Add(new DeviceSnapshot(peer.Id, peer.DisplayName, address, share.Name, share.Port, share.Protocols, Mine: false, Available: online));
                        }
                    }
                }

                networks[ni++] = new NetworkSnapshot(
                    n.Id,
                    n.Name,
                    n.MyIpText,
                    n.SubnetText,
                    n.IsJoining,
                    members,
                    isOn,
                    overlap,
                    n.RoleOf(Id),
                    n.Policy?.InvitesAdminsOnly == true,
                    n.Policy?.HasOwner == true,
                    names.NameOf(n.Id, Id),
                    devices);
            }

            if (networks.Length > 1)
            {
                Array.Sort(networks, CompareNetworks);
            }

            string? publicEndpointText = null;
            if (_ctx.PublicAddresses.TryGetPrimaryFresh(10 * 60_000, out IPv4Endpoint primaryPublic))
            {
                long packed = (long)primaryPublic.Pack();
                if (packed == _cachedPublicPacked && _cachedPublicEndpointText is not null)
                {
                    publicEndpointText = _cachedPublicEndpointText;
                }
                else
                {
                    publicEndpointText = primaryPublic.ToString();
                    _cachedPublicPacked = packed;
                    _cachedPublicEndpointText = publicEndpointText;
                }
            }

            return new NodeSnapshot(
                Id,
                _ctx.DisplayName,
                LocalEndpoint.Port,
                _ctx.Tunnel is not null,
                publicEndpointText,
                _ctx.PublicAddresses.LooksSymmetric(10 * 60_000),
                _ctx.Invites.ActiveCount,
                _ctx.Relay.RelayedBytes,
                networks,
                _ctx.NatInfo.Current);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _stopping = true;
        _wake.Set();
        if (_nameRuleInstalled)
        {
            Tunnel.Windows.NameRule.Remove();
        }

        _names?.Dispose();
        bool maintenanceExited = _maintenance is null || _maintenance.Join(3000);
        SaveNow();
        _ctx.Candidates.Dispose();
        _ctx.Tunnel?.Dispose();
        _ctx.LanMirror?.Dispose();
        _ctx.Transport.Dispose();
        _dispatcher.Dispose();

        lock (_ctx.Sync)
        {
            _ctx.Shares.Dispose();
            _ctx.Policies.Dispose();
            _ctx.Handshakes.Dispose();
            _ctx.Sessions.DisposeAll();
            _ctx.Invites.Dispose();
            _ctx.Joins.Dispose();
            foreach (MeshNetwork network in _ctx.Networks.Values.Concat(_ctx.PausedNetworks.Values))
            {
                network.ZeroPsk();
            }

            _ctx.ZeroTagIndex();
        }

        _ctx.Identity.Dispose();
        if (maintenanceExited)
        {
            _wake.Dispose();
        }
    }

    private static bool IsSorted(MemberSnapshot[] members)
    {
        for (int i = 1; i < members.Length; i++)
        {
            if (CompareMembers(members[i - 1], members[i]) > 0)
            {
                return false;
            }
        }

        return true;
    }

    private static MemberSnapshot Describe(Peer peer, long now, MeshTimings t, bool networkOn, MemberRole role, string? dnsName)
    {
        bool alive = peer.IsAlive(now, t.SessionTimeoutMs);
        PeerStatus status;
        string path;
        string? publicEndpoint = null;
        if (alive && peer.Paths.IsDirectActive(now, t.DirectPathTimeoutMs))
        {
            IPv4Endpoint endpoint = peer.Paths.Direct;
            status = PeerStatus.Direct;
            path = peer.GetDirectPathText(endpoint, out string endpointText);
            if (!endpoint.IsPrivate)
            {
                publicEndpoint = endpointText;
            }
        }
        else if (alive)
        {
            status = PeerStatus.Relayed;
            path = peer.GetRelayedPathText(peer.Paths.Relay);
        }
        else
        {
            status = networkOn && now - peer.DisconnectedAt < 60_000 ? PeerStatus.Connecting : PeerStatus.Offline;
            path = status == PeerStatus.Connecting ? CoreStrings.Path_Connecting : CoreStrings.Path_Offline;
        }

        return new MemberSnapshot(
            peer.Id,
            peer.DisplayName,
            peer.VirtualIpText,
            status,
            alive ? peer.RttMs : -1,
            path,
            publicEndpoint,
            peer.BytesIn,
            peer.BytesOut,
            peer.AppVersion,
            ProtocolInfo.Compare(peer.ProtocolVersion, peer.ProtocolMinCompatible),
            role,
            dnsName,
            peer.Nat);
    }

    private void MaintenanceLoop()
    {
        while (!_stopping)
        {
            try
            {
                _ctx.Candidates.RefreshLanIfStale();
                AppConfig? toSave = null;
                lock (_ctx.Sync)
                {
                    long now = MeshContext.Now;
                    _ctx.Handshakes.Tick(now);
                    _ctx.Connections.Tick(now);
                    _ctx.Paths.Tick(now);
                    _ctx.Gossip.Tick(now);
                    _ctx.Invites.Tick(now);
                    _ctx.Joins.Tick(now);
                    _ctx.Reconnects.Tick(now);
                    _ctx.NatInfo.Tick(now);
                    _ctx.Sessions.Tick(now);
                    _ctx.Shares.Tick(now);
                    if (_ctx.ConfigDirty && now - _lastSave >= _ctx.Timings.SaveDebounceMs)
                    {
                        toSave = ConfigMapper.Capture(_ctx, _settings);
                        _ctx.ClearDirty();
                        _lastSave = now;
                    }
                }

                if (toSave is not null)
                {
                    Save(toSave);
                }
            }
            catch (Exception ex)
            {
                _ctx.Log.Error(Loc.F(CoreStrings.Node_MaintenanceError, ex));
            }

            if (!_stopping)
            {
                _wake.WaitOne(_ctx.Timings.TickMs);
            }
        }
    }

    private void SaveNow()
    {
        AppConfig config;
        lock (_ctx.Sync)
        {
            config = ConfigMapper.Capture(_ctx, _settings);
            _ctx.ClearDirty();
        }

        Save(config);
    }

    private void Save(AppConfig config)
    {
        try
        {
            _store.Save(config);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            _ctx.Log.Error(Loc.F(CoreStrings.Node_SaveFailed, ex.Message));
        }
    }

    /// <summary>Cleans a display name the same way the node does (control characters, length, fallback).</summary>
    public static string SanitizeName(string? name)
    {
        string cleaned = Log.SanitizeText(name).Trim();
        if (cleaned.Length == 0)
        {
            cleaned = Log.SanitizeText(Environment.MachineName).Trim();
        }

        if (cleaned.Length == 0)
        {
            cleaned = "Node";
        }

        return cleaned.Length > MaxNameLength ? cleaned[..MaxNameLength] : cleaned;
    }
}
