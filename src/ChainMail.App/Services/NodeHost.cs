using ChainMail.App.Resources;
using ChainMail.Core.Config;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Mesh;
using ChainMail.Core.Names;
using ChainMail.Core.Model;
using ChainMail.Core.Tunnel;
using ChainMail.Core.Tunnel.Windows;

namespace ChainMail.App.Services;

/// <summary>
/// Owns the virtual adapter and the mesh node, and switches them on and off. While off nothing is
/// listening or sending: the saved networks are only shown, and settings go straight to config.json.
/// </summary>
internal sealed class NodeHost : IDisposable
{
    private readonly FileConfigStore _store;
    private readonly Lock _gate = new();
    private volatile MeshNode? _node;
    private volatile NodeSnapshot _offlineSnapshot;
    private volatile string? _adapterProblem;
    private NodeId _id;
    private bool _disposed;

    private NodeHost(FileConfigStore store, AppConfig config)
    {
        _store = store;
        _offlineSnapshot = SavedState.Describe(config);
        _id = _offlineSnapshot.Id;
    }

    /// <summary>The running node, or null while ChainMail is off.</summary>
    public MeshNode? Node => _node;

    /// <summary>Chat messages from whichever node is running, on a network thread.</summary>
    public event Action<ChatMessage>? ChatReceived;

    public bool IsOn => _node is not null;

    public NodeId Id => _node?.Id ?? _id;

    /// <summary>Why there's no virtual adapter while on (null when it's running). Without it, peers connect but no traffic flows.</summary>
    public string? AdapterProblem => _adapterProblem;

    /// <summary>Reads the saved state without starting anything.</summary>
    public static NodeHost Load()
    {
        var store = new FileConfigStore(AppPaths.ConfigFile);
        AppConfig config = store.Load();
        config.IdentityPrivateKey = null;
        ClearNetworkSecrets(config);
        return new NodeHost(store, config);
    }

    /// <summary>Creates the adapter, binds the UDP port and starts the mesh. Blocks for a few seconds; call off the UI thread.</summary>
    public void TurnOn()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_node is not null)
            {
                return;
            }

            AppConfig config = _store.Load();
            ITunnelDevice? tunnel = CreateTunnel(config, out string? problem);
            if (problem is not null)
            {
                Log.Warn(problem);
            }

            MeshNode? node = null;
            try
            {
                node = MeshNode.Create(new MeshNodeOptions
                {
                    Store = new CachingConfigStore(_store, config),
                    Tunnel = tunnel,
                    NameServerEndpoint = tunnel is null ? null : NameServer.DefaultEndpoint,
                    InstallNameRule = tunnel is not null,
                });
                tunnel = null; // owned by node now
                node.ChatReceived += message => ChatReceived?.Invoke(message);
                node.Start();
            }
            catch
            {
                node?.Dispose();
                tunnel?.Dispose();
                throw;
            }

            _id = node.Id;
            _adapterProblem = problem;
            _node = node;
        }
    }

    /// <summary>Disconnects from everyone, removes the adapter and closes the UDP port. Networks stay saved.</summary>
    public void TurnOff()
    {
        lock (_gate)
        {
            if (_node is not { } node)
            {
                return;
            }

            // Swap in the offline view first so the window never shows an empty list mid-shutdown.
            _offlineSnapshot = SavedState.AsOffline(node.GetSnapshot());
            _node = null;
            _adapterProblem = null;
            node.Dispose();
            Log.Info(Strings.Power_OffLog);
        }
    }

    /// <summary>Networks this computer was removed from since the last call: (network name, removed by).</summary>
    public List<(string Network, string By)> TakeRemovals()
    {
        try
        {
            return _node?.TakeRemovals() ?? [];
        }
        catch (ObjectDisposedException)
        {
            return [];
        }
    }

    public NodeSnapshot GetSnapshot()
    {
        if (_node is { } node)
        {
            try
            {
                return node.GetSnapshot();
            }
            catch (ObjectDisposedException)
            {
                // Turned off between the read and the call.
            }
        }

        return _offlineSnapshot;
    }

    public NodeSettings GetSettings()
    {
        if (_node is { } node)
        {
            try
            {
                return node.GetSettings();
            }
            catch (ObjectDisposedException)
            {
                // Turned off between reading _node and invoking GetSettings().
            }
        }

        lock (_gate)
        {
            AppConfig config = _store.Load();
            config.IdentityPrivateKey = null;
            ClearNetworkSecrets(config);
            return new NodeSettings(
                MeshNode.SanitizeName(config.DisplayName),
                config.UdpPort,
                config.StunServers.ToArray(),
                config.PreferAdapterForBroadcast,
                config.MarkAdapterPrivate);
        }
    }

    private static void ClearNetworkSecrets(AppConfig config)
    {
        foreach (NetworkConfig network in config.Networks)
        {
            network.Psk = "";
            network.OldKeys.Clear();
        }
    }

    public void UpdateSettings(NodeSettings settings)
    {
        lock (_gate)
        {
            if (_node is { } node)
            {
                node.UpdateSettings(settings);
                return;
            }

            AppConfig config = _store.Load();
            config.DisplayName = MeshNode.SanitizeName(settings.DisplayName);
            config.UdpPort = settings.UdpPort;
            config.StunServers = settings.StunServers.ToList();
            config.PreferAdapterForBroadcast = settings.PreferAdapterForBroadcast;
            config.MarkAdapterPrivate = settings.MarkAdapterPrivate;
            _store.Save(config);
            _offlineSnapshot = _offlineSnapshot with { DisplayName = config.DisplayName, UdpPort = config.UdpPort };
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            MeshNode? node = _node;
            _node = null;
            node?.Dispose();
        }
    }

    private static ITunnelDevice? CreateTunnel(AppConfig config, out string? problem)
    {
        problem = null;
        if (!Environment.IsPrivilegedProcess)
        {
            problem = Strings.Adapter_NotAdmin;
            return null;
        }

        if (NativeAssets.WintunHandle == 0 && NativeAssets.WintunPath is null)
        {
            problem = Strings.Adapter_WintunMissing;
            return null;
        }

        var settings = new TunnelSettings
        {
            PreferForBroadcast = config.PreferAdapterForBroadcast,
            MarkPrivate = config.MarkAdapterPrivate,
        };
        try
        {
            return NativeAssets.WintunHandle != 0
                ? WintunTunnel.CreateFromHandle(NativeAssets.WintunHandle, settings, NodeLog.Default)
                : WintunTunnel.Create(NativeAssets.WintunPath!, settings, NodeLog.Default, NativeAssets.ExpectedWintunSha256);
        }
        catch (TunnelException ex)
        {
            problem = ex.Message;
            return null;
        }
    }

    /// <summary>Serves the already-loaded config once so turning on doesn't read and decrypt config.json twice.</summary>
    private sealed class CachingConfigStore(IConfigStore inner, AppConfig initial) : IConfigStore
    {
        private AppConfig? _initial = initial;

        public AppConfig Load() => Interlocked.Exchange(ref _initial, null) ?? inner.Load();

        public void Save(AppConfig config) => inner.Save(config);
    }
}
