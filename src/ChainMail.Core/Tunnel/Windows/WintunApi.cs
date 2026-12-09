using ChainMail.Core.Resources;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace ChainMail.Core.Tunnel.Windows;

/// <summary>
/// Function pointers into wintun.dll, resolved from a preloaded module handle or an explicit full
/// path (optionally SHA-256 verified and loaded with System32-only dependency search), keeping
/// everything NativeAOT-friendly and preventing handle leaks or DLL hijacking.
/// </summary>
internal sealed unsafe partial class WintunApi : IDisposable
{
    private const uint LoadLibrarySearchSystem32 = 0x00000800;

    private nint _library;
    private readonly bool _ownsLibrary;

    public readonly delegate* unmanaged[Stdcall]<char*, char*, Guid*, nint> CreateAdapter;
    public readonly delegate* unmanaged[Stdcall]<nint, void> CloseAdapter;
    public readonly delegate* unmanaged[Stdcall]<nint, ulong*, void> GetAdapterLuid;
    public readonly delegate* unmanaged[Stdcall]<uint> GetRunningDriverVersion;
    public readonly delegate* unmanaged[Stdcall]<delegate* unmanaged[Stdcall]<int, ulong, char*, void>, void> SetLogger;
    public readonly delegate* unmanaged[Stdcall]<nint, uint, nint> StartSession;
    public readonly delegate* unmanaged[Stdcall]<nint, void> EndSession;
    public readonly delegate* unmanaged[Stdcall]<nint, nint> GetReadWaitEvent;
    public readonly delegate* unmanaged[Stdcall]<nint, uint*, byte*> ReceivePacket;
    public readonly delegate* unmanaged[Stdcall]<nint, byte*, void> ReleaseReceivePacket;
    public readonly delegate* unmanaged[Stdcall]<nint, uint, byte*> AllocateSendPacket;
    public readonly delegate* unmanaged[Stdcall]<nint, byte*, void> SendPacket;

    private WintunApi(nint library, bool ownsLibrary)
    {
        _library = library;
        _ownsLibrary = ownsLibrary;
        try
        {
            CreateAdapter = (delegate* unmanaged[Stdcall]<char*, char*, Guid*, nint>)Export(library, "WintunCreateAdapter");
            CloseAdapter = (delegate* unmanaged[Stdcall]<nint, void>)Export(library, "WintunCloseAdapter");
            GetAdapterLuid = (delegate* unmanaged[Stdcall]<nint, ulong*, void>)Export(library, "WintunGetAdapterLUID");
            GetRunningDriverVersion = (delegate* unmanaged[Stdcall]<uint>)Export(library, "WintunGetRunningDriverVersion");
            SetLogger = (delegate* unmanaged[Stdcall]<delegate* unmanaged[Stdcall]<int, ulong, char*, void>, void>)Export(library, "WintunSetLogger");
            StartSession = (delegate* unmanaged[Stdcall]<nint, uint, nint>)Export(library, "WintunStartSession");
            EndSession = (delegate* unmanaged[Stdcall]<nint, void>)Export(library, "WintunEndSession");
            GetReadWaitEvent = (delegate* unmanaged[Stdcall]<nint, nint>)Export(library, "WintunGetReadWaitEvent");
            ReceivePacket = (delegate* unmanaged[Stdcall]<nint, uint*, byte*>)Export(library, "WintunReceivePacket");
            ReleaseReceivePacket = (delegate* unmanaged[Stdcall]<nint, byte*, void>)Export(library, "WintunReleaseReceivePacket");
            AllocateSendPacket = (delegate* unmanaged[Stdcall]<nint, uint, byte*>)Export(library, "WintunAllocateSendPacket");
            SendPacket = (delegate* unmanaged[Stdcall]<nint, byte*, void>)Export(library, "WintunSendPacket");
        }
        catch
        {
            Dispose();
            throw;
        }
    }

    public const int ErrorNoMoreItems = 259;
    public const int ErrorHandleEof = 38;

    /// <summary>Loads wintun.dll from an explicit fully qualified path, optionally verifying its SHA-256 digest while holding a read lock.</summary>
    public static WintunApi Load(string fullPath, string? expectedSha256Hex = null)
    {
        if (string.IsNullOrWhiteSpace(fullPath) || !Path.IsPathFullyQualified(fullPath))
        {
            throw new ArgumentException("wintun.dll path must be fully qualified.", nameof(fullPath));
        }

        FileStream? lockStream = null;
        try
        {
            if (expectedSha256Hex is not null)
            {
                byte[] expectedHash;
                try
                {
                    expectedHash = Convert.FromHexString(expectedSha256Hex.Trim());
                }
                catch (FormatException ex)
                {
                    throw new ArgumentException("Invalid expected SHA-256 hex digest.", nameof(expectedSha256Hex), ex);
                }

                if (expectedHash.Length != SHA256.HashSizeInBytes)
                {
                    throw new ArgumentException("Expected SHA-256 digest must be 32 bytes (64 hex chars).", nameof(expectedSha256Hex));
                }

                // Hold a read-only share handle across hashing and LoadLibraryExW to prevent TOCTOU replacement.
                lockStream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                byte[] actualHash = SHA256.HashData(lockStream);
                if (!CryptographicOperations.FixedTimeEquals(actualHash, expectedHash))
                {
                    throw new TunnelException(CoreStrings.Tunnel_HashFailed);
                }
            }

            nint handle = LoadLibraryExW(fullPath, 0, LoadLibrarySearchSystem32);
            if (handle == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new DllNotFoundException($"Couldn't load '{fullPath}' (Windows error {error}).");
            }

            return new WintunApi(handle, ownsLibrary: true);
        }
        finally
        {
            lockStream?.Dispose();
        }
    }

    /// <summary>Resolves Wintun exports from an already-loaded module handle (does not free the handle on dispose).</summary>
    public static WintunApi LoadFromHandle(nint handle)
    {
        if (handle == 0)
        {
            throw new ArgumentException("Module handle cannot be zero.", nameof(handle));
        }

        return new WintunApi(handle, ownsLibrary: false);
    }

    public void Dispose()
    {
        nint library = Interlocked.Exchange(ref _library, 0);
        if (_ownsLibrary && library != 0)
        {
            NativeLibrary.Free(library);
        }
    }

    private static nint Export(nint library, string name) => NativeLibrary.GetExport(library, name);

    [LibraryImport("kernel32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint LoadLibraryExW(string lpLibFileName, nint hFile, uint dwFlags);
}
