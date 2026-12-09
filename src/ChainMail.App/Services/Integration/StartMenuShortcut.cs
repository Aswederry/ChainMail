using ChainMail.App.Resources;
using System.Runtime.InteropServices;

namespace ChainMail.App.Services.Integration;

/// <summary>
/// The ChainMail shortcut in the user's Start menu, written through the shell's IShellLinkW COM object.
/// Vtable slots follow shobjidl_core.h / objidl.h:
/// - IUnknown: QueryInterface = 0, Release = 2
/// - IShellLinkW: SetDescription = 7, SetWorkingDirectory = 9, SetIconLocation = 17, SetPath = 20
/// - IPersistFile: Save = 6
/// </summary>
internal static unsafe partial class StartMenuShortcut
{
    private const uint CoInitMultithreaded = 0x0;
    private const uint ClsCtxInprocServer = 0x1;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    private static readonly Guid ClsidShellLink = new("00021401-0000-0000-C000-000000000046");
    private static readonly Guid IidIShellLinkW = new("000214F9-0000-0000-C000-000000000046");
    private static readonly Guid IidIPersistFile = new("0000010B-0000-0000-C000-000000000046");

    /// <summary>
    /// In the all-users Start menu, which only administrators can change: ChainMail runs elevated, and
    /// a shortcut in the user's own Start menu could be swapped or redirected by any program of theirs.
    /// </summary>
    public static string ShortcutPath { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms), "ChainMail.lnk");

    /// <summary>Where versions before 0.5 put the shortcut.</summary>
    private static string LegacyShortcutPath { get; } =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), "ChainMail.lnk");

    public static bool Exists => File.Exists(ShortcutPath) || File.Exists(LegacyShortcutPath);

    /// <summary>Installs ChainMail into Program Files and points a Start menu shortcut at it.</summary>
    public static void Create()
    {
        AppInstall.EnsureCurrent();
        Win32Security.EnsureNoReparsePoints(Path.GetDirectoryName(ShortcutPath)!, rejectUnc: true);
        Directory.CreateDirectory(Path.GetDirectoryName(ShortcutPath)!);
        RemoveLegacy();

        int init = CoInitializeEx(null, CoInitMultithreaded);
        bool uninitialize = init >= 0;
        if (init < 0 && init != RpcEChangedMode)
        {
            Marshal.ThrowExceptionForHR(init);
        }

        void* link = null;
        void* persist = null;
        try
        {
            Guid clsid = ClsidShellLink;
            Guid iidLink = IidIShellLinkW;
            Check(CoCreateInstance(&clsid, null, ClsCtxInprocServer, &iidLink, &link));
            Check(CallString(link, 20, AppInstall.ExePath));
            Check(CallString(link, 9, AppInstall.Directory));
            Check(CallString(link, 7, Strings.Shortcut_Description));
            fixed (char* icon = AppInstall.ExePath)
            {
                Check(((delegate* unmanaged[Stdcall]<void*, char*, int, int>)VTable(link)[17])(link, icon, 0));
            }

            Guid iidPersist = IidIPersistFile;
            Check(((delegate* unmanaged[Stdcall]<void*, Guid*, void**, int>)VTable(link)[0])(link, &iidPersist, &persist));
            fixed (char* path = ShortcutPath)
            {
                Check(((delegate* unmanaged[Stdcall]<void*, char*, int, int>)VTable(persist)[6])(persist, path, 1));
            }
        }
        finally
        {
            Release(persist);
            Release(link);
            if (uninitialize)
            {
                CoUninitialize();
            }
        }
    }

    public static void Remove()
    {
        Win32Security.EnsureNoReparsePoints(Path.GetDirectoryName(ShortcutPath)!, rejectUnc: true);
        if (File.Exists(ShortcutPath))
        {
            File.Delete(ShortcutPath);
        }

        RemoveLegacy();
        AppInstall.RemoveIfUnused();
    }

    /// <summary>Deletes a shortcut an earlier version left in the user's own Start menu, unless its folder is redirected.</summary>
    private static void RemoveLegacy()
    {
        try
        {
            Win32Security.EnsureNoReparsePoints(Path.GetDirectoryName(LegacyShortcutPath)!, rejectUnc: true);
            if (File.Exists(LegacyShortcutPath) && !File.GetAttributes(LegacyShortcutPath).HasFlag(FileAttributes.ReparsePoint))
            {
                File.Delete(LegacyShortcutPath);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // left as it is
        }
    }

    private static int CallString(void* obj, int slot, string value)
    {
        fixed (char* text = value)
        {
            return ((delegate* unmanaged[Stdcall]<void*, char*, int>)VTable(obj)[slot])(obj, text);
        }
    }

    private static void Check(int hr)
    {
        if (hr < 0)
        {
            Marshal.ThrowExceptionForHR(hr);
        }
    }

    private static void** VTable(void* comObject) => *(void***)comObject;

    private static void Release(void* comObject)
    {
        if (comObject is not null)
        {
            ((delegate* unmanaged[Stdcall]<void*, uint>)VTable(comObject)[2])(comObject);
        }
    }

    [LibraryImport("ole32.dll")]
    private static partial int CoInitializeEx(void* pvReserved, uint dwCoInit);

    [LibraryImport("ole32.dll")]
    private static partial void CoUninitialize();

    [LibraryImport("ole32.dll")]
    private static partial int CoCreateInstance(Guid* rclsid, void* pUnkOuter, uint dwClsContext, Guid* riid, void** ppv);
}
