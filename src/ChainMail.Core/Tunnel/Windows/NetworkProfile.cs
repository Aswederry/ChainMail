using System.Runtime.InteropServices;
using ChainMail.Core.Diagnostics;

namespace ChainMail.Core.Tunnel.Windows;

/// <summary>
/// Windows files a new adapter without a gateway under "Public", where the firewall blocks most
/// incoming game connections. This marks our specific adapter (matched by interface GUID) as Private
/// directly via the Windows Network List Manager COM API, without spawning any external process.
/// </summary>
internal static partial class NetworkProfile
{
    private const uint CoInitMultithreaded = 0x0;
    private const uint ClsCtxAll = 0x17;
    private const int RpcEChangedMode = unchecked((int)0x80010106);
    private const int NlmNetworkCategoryPrivate = 1;

    private static readonly Guid ClsidNetworkListManager = new("DCB00C01-570F-4A9B-8D69-199FDBA5723B");
    private static readonly Guid IidINetworkListManager = new("DCB00000-570F-4A9B-8D69-199FDBA5723B");

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int CoInitializeEx(void* pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int CoCreateInstance(Guid* rclsid, void* pUnkOuter, uint dwClsContext, Guid* riid, void** ppv);

    public static async Task TrySetPrivateAsync(Guid adapterGuid, NodeLog log, CancellationToken cancellationToken)
    {
        if (adapterGuid == Guid.Empty)
        {
            log.Warn("Couldn't mark the ChainMail adapter as a private network (missing adapter GUID).");
            return;
        }

        int lastHResult = 0;

        // Windows Network Location Awareness needs a few seconds to identify the new adapter before a profile exists.
        for (int attempt = 0; attempt < 10; attempt++)
        {
            try
            {
                await Task.Delay(2000, cancellationToken).ConfigureAwait(false);
                if (TrySetPrivateOnce(adapterGuid, out lastHResult))
                {
                    log.Info("Marked the ChainMail adapter as a private network so games can accept connections.");
                    return;
                }
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (Exception ex)
            {
                log.Warn($"Couldn't set the ChainMail adapter to private: {ex.Message}");
                return;
            }
        }

        string detail = lastHResult != 0 ? $" (HRESULT 0x{lastHResult:X8})" : "";
        log.Warn($"Couldn't mark the ChainMail adapter as a private network{detail}; games hosting on this PC may be blocked by Windows Firewall.");
    }

    /// <summary>
    /// Runs COM initialization, enumeration, category update, and cleanup synchronously on a single thread.
    /// Vtable indices match Windows SDK netlistmgr.h (all interfaces inherit from IDispatch, slots 0..6):
    /// - IUnknown::Release = 2
    /// - INetworkListManager::GetNetworkConnections = 9
    /// - IEnumNetworkConnections::Next = 8 (slot 7 is get__NewEnum)
    /// - INetworkConnection::GetNetwork = 7, GetAdapterId = 12
    /// - INetwork::GetCategory = 18, SetCategory = 19
    /// </summary>
    private static unsafe bool TrySetPrivateOnce(Guid adapterGuid, out int lastHResult)
    {
        lastHResult = 0;
        int initHr = CoInitializeEx(null, CoInitMultithreaded);
        bool mustUninit = initHr >= 0; // S_OK (0) or S_FALSE (1)
        if (!mustUninit && initHr != RpcEChangedMode)
        {
            lastHResult = initHr;
            return false;
        }

        void* manager = null;
        void* enumConnections = null;
        try
        {
            Guid clsid = ClsidNetworkListManager;
            Guid iid = IidINetworkListManager;
            int hr = CoCreateInstance(&clsid, null, ClsCtxAll, &iid, &manager);
            if (hr < 0 || manager == null)
            {
                lastHResult = hr;
                return false;
            }

            // INetworkListManager::GetNetworkConnections (slot 9)
            hr = ((delegate* unmanaged[Stdcall]<void*, void**, int>)VTable(manager)[9])(manager, &enumConnections);
            if (hr < 0 || enumConnections == null)
            {
                lastHResult = hr;
                return false;
            }

            var enumNext = (delegate* unmanaged[Stdcall]<void*, uint, void**, uint*, int>)VTable(enumConnections)[8];
            while (true)
            {
                void* connection = null;
                uint fetched = 0;
                hr = enumNext(enumConnections, 1, &connection, &fetched);
                if (hr != 0 || fetched == 0 || connection == null)
                {
                    break;
                }

                void* network = null;
                try
                {
                    // INetworkConnection::GetAdapterId (slot 12)
                    Guid currentAdapterId = default;
                    hr = ((delegate* unmanaged[Stdcall]<void*, Guid*, int>)VTable(connection)[12])(connection, &currentAdapterId);
                    if (hr < 0 || currentAdapterId != adapterGuid)
                    {
                        continue;
                    }

                    // INetworkConnection::GetNetwork (slot 7)
                    hr = ((delegate* unmanaged[Stdcall]<void*, void**, int>)VTable(connection)[7])(connection, &network);
                    if (hr < 0 || network == null)
                    {
                        lastHResult = hr;
                        return false;
                    }

                    // INetwork::GetCategory (slot 18)
                    int category = 0;
                    hr = ((delegate* unmanaged[Stdcall]<void*, int*, int>)VTable(network)[18])(network, &category);
                    if (hr >= 0 && category == NlmNetworkCategoryPrivate)
                    {
                        return true;
                    }

                    // INetwork::SetCategory (slot 19)
                    hr = ((delegate* unmanaged[Stdcall]<void*, int, int>)VTable(network)[19])(network, NlmNetworkCategoryPrivate);
                    if (hr >= 0)
                    {
                        return true;
                    }

                    lastHResult = hr;
                    return false;
                }
                finally
                {
                    Release(network);
                    Release(connection);
                }
            }

            return false;
        }
        finally
        {
            Release(enumConnections);
            Release(manager);
            if (mustUninit)
            {
                CoUninitialize();
            }
        }
    }

    private static unsafe void** VTable(void* comObject) => *(void***)comObject;

    private static unsafe void Release(void* comObject)
    {
        if (comObject != null)
        {
            ((delegate* unmanaged[Stdcall]<void*, uint>)VTable(comObject)[2])(comObject);
        }
    }
}
