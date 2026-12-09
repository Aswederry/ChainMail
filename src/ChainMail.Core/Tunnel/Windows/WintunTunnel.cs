using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using ChainMail.Core.Diagnostics;
using ChainMail.Core.Net;

namespace ChainMail.Core.Tunnel.Windows;

public sealed class TunnelSettings
{
    public static readonly Guid DefaultAdapterGuid = new("6c1f3f0e-5a7b-4d2e-9b8a-43c1a9e5d7f2");
    public const uint DefaultRingCapacity = 1 * 1024 * 1024;
    public const uint MinRingCapacity = 128 * 1024;
    public const uint MaxRingCapacity = 16 * 1024 * 1024;

    /// <summary>Leaves room for encryption and relay headers inside a 1500-byte internet path.</summary>
    public int Mtu { get; init; } = 1280;

    /// <summary>Wintun ring capacity per direction (power of two in [128 KiB, 16 MiB]; default 1 MiB = 2 MiB total).</summary>
    public uint RingCapacity { get; init; } = DefaultRingCapacity;

    /// <summary>
    /// Gives the adapter the lowest interface metric so Windows sends LAN-game broadcasts and
    /// multicasts through it, the way Hamachi does. Without it most games won't see each other.
    /// </summary>
    public bool PreferForBroadcast { get; init; } = true;

    /// <summary>Marks the adapter's network as Private so Windows Firewall lets games accept connections on it.</summary>
    public bool MarkPrivate { get; init; } = true;

    /// <summary>Adapter name shown in Windows network connections.</summary>
    public string AdapterName { get; init; } = WintunNames.AdapterName;

    /// <summary>Requested adapter GUID; override to run multiple tunnel instances side by side.</summary>
    public Guid AdapterGuid { get; init; } = DefaultAdapterGuid;
}

/// <summary>
/// The virtual adapter, backed by Wintun. Packets are read straight out of Wintun's shared ring
/// (no copies, no GC allocations) on a dedicated thread. Native session/adapter handles are
/// reference-counted across <see cref="TryInject"/>, <see cref="ReadLoop"/>, and <see cref="Dispose"/>
/// so native teardown never races active ring accesses.
/// </summary>
public sealed unsafe class WintunTunnel : ITunnelDevice
{
    private const int ThreadStackSize = 256 * 1024;
    private static NodeLog s_driverLog = NodeLog.Default;

    private readonly WintunApi _api;
    private readonly NodeLog _log;
    private readonly ulong _luid;
    private readonly ManualResetEvent _quit = new(false);
    private readonly CancellationTokenSource? _cts;
    private readonly Lock _startGate = new();
    private nint _adapter;
    private nint _session;
    private Thread? _thread;
    private int _disposing;
    private int _nativeRefs = 1; // 1 = owned by the tunnel until Dispose releases it

    private WintunTunnel(WintunApi api, nint adapter, nint session, ulong luid, NodeLog log, CancellationTokenSource? cts)
    {
        _api = api;
        _adapter = adapter;
        _session = session;
        _luid = luid;
        _log = log;
        _cts = cts;
    }

    /// <summary>
    /// Creates the adapter from an explicit wintun.dll path (optionally SHA-256 verified).
    /// Requires administrator rights. Throws <see cref="TunnelException"/> on failure.
    /// </summary>
    public static WintunTunnel Create(string wintunDllPath, TunnelSettings settings, NodeLog log, string? expectedSha256Hex = null)
    {
        WintunApi api;
        try
        {
            api = WintunApi.Load(wintunDllPath, expectedSha256Hex);
        }
        catch (TunnelException)
        {
            throw;
        }
        catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException or EntryPointNotFoundException or ArgumentException or IOException or UnauthorizedAccessException)
        {
            throw new TunnelException($"Couldn't load wintun.dll: {ex.Message}");
        }

        return CreateCore(api, settings, log);
    }

    /// <summary>
    /// Creates the adapter using an already-preloaded wintun.dll module handle.
    /// Requires administrator rights. Throws <see cref="TunnelException"/> on failure.
    /// </summary>
    public static WintunTunnel CreateFromHandle(nint wintunModuleHandle, TunnelSettings settings, NodeLog log)
    {
        WintunApi api;
        try
        {
            api = WintunApi.LoadFromHandle(wintunModuleHandle);
        }
        catch (Exception ex) when (ex is EntryPointNotFoundException or ArgumentException)
        {
            throw new TunnelException($"Couldn't resolve wintun.dll exports: {ex.Message}");
        }

        return CreateCore(api, settings, log);
    }

    private static WintunTunnel CreateCore(WintunApi api, TunnelSettings settings, NodeLog log)
    {
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(log);

        if (settings.Mtu is < 576 or > 1500)
        {
            api.Dispose();
            throw new TunnelException($"Invalid tunnel MTU {settings.Mtu} (must be between 576 and 1500).");
        }

        if (settings.RingCapacity < TunnelSettings.MinRingCapacity ||
            settings.RingCapacity > TunnelSettings.MaxRingCapacity ||
            !uint.IsPow2(settings.RingCapacity))
        {
            api.Dispose();
            throw new TunnelException($"Invalid tunnel ring capacity {settings.RingCapacity} (must be a power of two between 128 KiB and 16 MiB).");
        }

        string adapterName = string.IsNullOrWhiteSpace(settings.AdapterName) ? WintunNames.AdapterName : settings.AdapterName;
        nint adapter = 0;
        nint session = 0;
        try
        {
            Volatile.Write(ref s_driverLog, log);
            api.SetLogger(&OnDriverLog);

            Guid guid = settings.AdapterGuid == Guid.Empty ? TunnelSettings.DefaultAdapterGuid : settings.AdapterGuid;
            fixed (char* name = adapterName)
            fixed (char* type = "ChainMail")
            {
                Marshal.SetLastSystemError(0);
                adapter = api.CreateAdapter(name, type, &guid);
            }

            if (adapter == 0)
            {
                int error = Marshal.GetLastSystemError();
                throw new TunnelException(error == 5
                    ? "Creating the virtual adapter needs administrator rights. Run ChainMail as administrator."
                    : $"Couldn't create the virtual adapter (Windows error {error}).");
            }

            ulong luid;
            api.GetAdapterLuid(adapter, &luid);

            int configError = -1;
            for (int attempt = 0; attempt < 20 && configError != 0; attempt++)
            {
                // The interface can take a moment to appear in the IP stack after creation.
                configError = IpHelper.ConfigureInterface(luid, (uint)settings.Mtu, settings.PreferForBroadcast ? 1u : null);
                if (configError != 0)
                {
                    Thread.Sleep(100);
                }
            }

            if (configError != 0)
            {
                throw new TunnelException($"Couldn't configure the virtual adapter's MTU/metric (Windows error {configError}).");
            }

            Marshal.SetLastSystemError(0);
            session = api.StartSession(adapter, settings.RingCapacity);
            if (session == 0)
            {
                int error = Marshal.GetLastSystemError();
                throw new TunnelException($"Couldn't start the virtual adapter session (Windows error {error}).");
            }

            uint version = api.GetRunningDriverVersion();
            log.Info($"Virtual adapter \"{adapterName}\" is up (Wintun {version >> 16}.{version & 0xFFFF}).");

            CancellationTokenSource? cts = settings.MarkPrivate ? new CancellationTokenSource() : null;
            var tunnel = new WintunTunnel(api, adapter, session, luid, log, cts);
            if (cts is not null)
            {
                Guid actualGuid = IpHelper.TryGetInterfaceGuid(luid, out Guid resolvedGuid) ? resolvedGuid : guid;
                _ = NetworkProfile.TrySetPrivateAsync(actualGuid, log, cts.Token);
            }

            return tunnel;
        }
        catch
        {
            if (session != 0)
            {
                api.EndSession(session);
            }

            if (adapter != 0)
            {
                api.CloseAdapter(adapter);
            }

            api.SetLogger(null);
            api.Dispose();
            throw;
        }
    }

    public void Start(ITunnelPacketHandler handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        lock (_startGate)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposing) != 0, this);
            if (_thread is not null)
            {
                throw new InvalidOperationException("Already started.");
            }

            if (!TryAcquireNative())
            {
                throw new ObjectDisposedException(nameof(WintunTunnel));
            }

            try
            {
                var thread = new Thread(() => ReadLoop(handler), ThreadStackSize)
                {
                    IsBackground = true,
                    Name = "ChainMail tunnel read",
                    Priority = ThreadPriority.AboveNormal,
                };
                _thread = thread;
                thread.Start();
            }
            catch
            {
                _thread = null;
                ReleaseNative();
                throw;
            }
        }
    }

    public bool TryInject(ReadOnlySpan<byte> packet)
    {
        if (packet.IsEmpty || packet.Length > 0xFFFF || !TryAcquireNative())
        {
            return false;
        }

        try
        {
            nint session = Volatile.Read(ref _session);
            if (session == 0)
            {
                return false;
            }

            byte* destination = _api.AllocateSendPacket(session, (uint)packet.Length);
            if (destination == null)
            {
                return false;
            }

            packet.CopyTo(new Span<byte>(destination, packet.Length));
            _api.SendPacket(session, destination);
            return true;
        }
        finally
        {
            ReleaseNative();
        }
    }

    public void AddAddress(uint address, byte prefixLength)
    {
        if (!TryAcquireNative())
        {
            throw new ObjectDisposedException(nameof(WintunTunnel));
        }

        try
        {
            int error = IpHelper.AddAddress(_luid, address, prefixLength);
            if (error != 0)
            {
                throw new TunnelException($"Couldn't assign {IPv4.Format(address)}/{prefixLength} to the adapter (Windows error {error}).");
            }
        }
        finally
        {
            ReleaseNative();
        }
    }

    public void RemoveAddress(uint address, byte prefixLength)
    {
        if (!TryAcquireNative())
        {
            return;
        }

        try
        {
            int error = IpHelper.RemoveAddress(_luid, address, prefixLength);
            if (error != 0)
            {
                _log.Warn($"Couldn't remove {IPv4.Format(address)} from the adapter (Windows error {error}).");
            }
        }
        finally
        {
            ReleaseNative();
        }
    }

    private void ReadLoop(ITunnelPacketHandler handler)
    {
        bool quitRefAdded = false;
        try
        {
            nint session = Volatile.Read(ref _session);
            if (session == 0)
            {
                return;
            }

            _quit.SafeWaitHandle.DangerousAddRef(ref quitRefAdded);
            nint* handles = stackalloc nint[2];
            handles[0] = _api.GetReadWaitEvent(session);
            handles[1] = _quit.SafeWaitHandle.DangerousGetHandle();
            int consecutiveErrors = 0;

            while (Volatile.Read(ref _disposing) == 0)
            {
                uint size;
                Marshal.SetLastSystemError(0);
                byte* packet = _api.ReceivePacket(session, &size);
                if (packet != null)
                {
                    consecutiveErrors = 0;
                    try
                    {
                        if (size <= 0xFFFF)
                        {
                            handler.OnOutboundPacket(new ReadOnlySpan<byte>(packet, (int)size));
                        }
                    }
                    catch (Exception ex)
                    {
                        _log.Error($"Error forwarding a packet from the adapter: {ex.Message}");
                    }
                    finally
                    {
                        _api.ReleaseReceivePacket(session, packet);
                    }

                    continue;
                }

                int error = Marshal.GetLastSystemError();
                if (error == WintunApi.ErrorNoMoreItems)
                {
                    uint waitResult = Kernel32.WaitForMultipleObjects(2, handles, 0, Kernel32.Infinite);
                    if (waitResult == 1) // _quit signaled
                    {
                        break;
                    }

                    if (waitResult == Kernel32.WaitFailed)
                    {
                        int waitError = Marshal.GetLastPInvokeError();
                        if (Volatile.Read(ref _disposing) == 0)
                        {
                            _log.Error($"Virtual adapter wait failed (Windows error {waitError}).");
                        }

                        if (++consecutiveErrors > 50)
                        {
                            break;
                        }

                        Thread.Sleep(50);
                    }

                    continue;
                }

                // Error == 0 indicates the TEB last error was clobbered by a runtime transition; retry briefly without killing the loop.
                if (error == 0)
                {
                    Thread.Sleep(1);
                    continue;
                }

                if (error == WintunApi.ErrorHandleEof || ++consecutiveErrors > 50)
                {
                    if (Volatile.Read(ref _disposing) == 0)
                    {
                        _log.Error($"The virtual adapter stopped (Windows error {error}).");
                    }

                    break;
                }

                Thread.Sleep(20);
            }
        }
        finally
        {
            if (quitRefAdded)
            {
                _quit.SafeWaitHandle.DangerousRelease();
            }

            ReleaseNative();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposing, 1) != 0)
        {
            return;
        }

        _cts?.Cancel();
        _quit.Set();

        Thread? thread;
        lock (_startGate)
        {
            thread = _thread;
        }

        thread?.Join(5000);
        ReleaseNative();

        // Wait briefly for any concurrent TryInject to drop its native reference and run DestroyNativeResources.
        SpinWait.SpinUntil(() => Volatile.Read(ref _nativeRefs) == 0, 2000);
    }

    private bool TryAcquireNative()
    {
        while (true)
        {
            int current = Volatile.Read(ref _nativeRefs);
            if (current <= 0 || Volatile.Read(ref _disposing) != 0)
            {
                return false;
            }

            if (Interlocked.CompareExchange(ref _nativeRefs, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    private void ReleaseNative()
    {
        if (Interlocked.Decrement(ref _nativeRefs) == 0)
        {
            DestroyNativeResources();
        }
    }

    private void DestroyNativeResources()
    {
        nint session = Interlocked.Exchange(ref _session, 0);
        if (session != 0)
        {
            _api.EndSession(session);
        }

        nint adapter = Interlocked.Exchange(ref _adapter, 0);
        if (adapter != 0)
        {
            _api.CloseAdapter(adapter); // Wintun 0.14 removes adapters it created when they're closed.
        }

        _api.SetLogger(null);
        _api.Dispose();
        _quit.Dispose();
        _cts?.Dispose();
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnDriverLog(int level, ulong timestamp, char* message)
    {
        try
        {
            if (level == 0 && Log.MinimumLevel > LogLevel.Debug)
            {
                return;
            }

            NodeLog log = Volatile.Read(ref s_driverLog);
            string text = "Wintun: " + new string(message);
            switch (level)
            {
                case 0:
                    log.Debug(text);
                    break;
                case 1:
                    log.Warn(text);
                    break;
                default:
                    log.Error(text);
                    break;
            }
        }
        catch
        {
            // Never let a managed exception cross an [UnmanagedCallersOnly] boundary into native code.
        }
    }
}

internal static unsafe partial class Kernel32
{
    public const uint Infinite = 0xFFFFFFFF;
    public const uint WaitFailed = 0xFFFFFFFF;

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint WaitForMultipleObjects(uint count, nint* handles, int waitAll, uint milliseconds);
}
