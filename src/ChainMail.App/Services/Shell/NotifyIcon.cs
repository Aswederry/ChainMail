using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace ChainMail.App.Services.Shell;

/// <summary>One entry of the tray icon's right-click menu. A null text is a separator.</summary>
internal readonly record struct TrayMenuItem(string? Text, Action? OnClick = null, bool Enabled = true)
{
    public static TrayMenuItem Separator => new(null);
}

/// <summary>
/// The notification-area icon, talking to Shell_NotifyIcon directly. Avalonia's tray icon can't show
/// notifications; these balloons become regular Windows toasts, which Windows holds back during
/// fullscreen games, presentations and Do Not Disturb. Create and use it on the UI thread, whose
/// message loop delivers its window messages.
/// </summary>
internal sealed unsafe partial class NotifyIcon : IDisposable
{
    private const uint WmApp = 0x8000;
    private const uint CallbackMessage = WmApp + 1;
    private const uint WmCommand = 0x0111;
    private const uint WmNull = 0x0000;
    private const uint WmContextMenu = 0x007B;
    private const uint WmTimer = 0x0113;
    private const uint MsgFltAllow = 1;
    private const nuint RetryTimerId = 1;
    private const uint RetryIntervalMs = 2000;
    private const int MaxAddRetries = 60; // two minutes: the taskbar can appear late at sign-in
    private const uint WmLButtonUp = 0x0202;
    private const uint NinSelect = 0x0400;
    private const uint NinKeySelect = 0x0401;
    private const uint NinBalloonHide = 0x0403;
    private const uint NinBalloonTimeout = 0x0404;
    private const uint NinBalloonUserClick = 0x0405;
    private const uint NimAdd = 0, NimModify = 1, NimDelete = 2, NimSetVersion = 4;
    private const uint NifMessage = 0x01, NifIcon = 0x02, NifTip = 0x04, NifInfo = 0x10, NifShowTip = 0x80;
    private const uint NiifUser = 0x04, NiifNoSound = 0x10, NiifLargeIcon = 0x20, NiifRespectQuietTime = 0x80;
    private const uint NotifyIconVersion4 = 4;
    private const uint MfString = 0x0000, MfGrayed = 0x0001, MfSeparator = 0x0800;
    private const uint TpmRightButton = 0x0002, TpmReturnCmd = 0x0100, TpmNoNotify = 0x0080;
    private const uint IconId = 1;
    private static readonly char[] ClassName = "ChainMail.NotifyIcon\0".ToCharArray();

    private static NotifyIcon? s_current;
    private static uint s_taskbarCreated;

    private nint _window;
    private nint _icon;
    private string _tooltip = "ChainMail";
    private bool _added;
    private bool _disposed;
    private bool _menuOpen;
    private int _addRetries;
    private Action? _pendingBalloonClick;
    private TrayMenuItem[] _menu = [];

    public NotifyIcon(nint icon, string tooltip)
    {
        if (s_current is not null)
        {
            throw new InvalidOperationException("Only one tray icon is supported.");
        }

        s_current = this;
        _icon = icon;
        _tooltip = tooltip;
        nint instance = GetModuleHandleW(null);
        s_taskbarCreated = RegisterWindowMessageW("TaskbarCreated");
        fixed (char* className = ClassName)
        {
            var windowClass = new WndClassEx
            {
                Size = (uint)sizeof(WndClassEx),
                WndProc = &WndProc,
                Instance = instance,
                ClassName = className,
            };
            RegisterClassExW(&windowClass); // Fails harmlessly if already registered.

            // A hidden top-level window (not message-only) so Explorer's TaskbarCreated broadcast reaches us.
            _window = CreateWindowExW(0, className, className, 0, 0, 0, 0, 0, 0, 0, instance, null);
        }

        if (_window == 0)
        {
            s_current = null;
            throw new InvalidOperationException($"Couldn't create the tray icon window (Windows error {Marshal.GetLastPInvokeError()}).");
        }

        // ChainMail runs elevated, and Windows doesn't deliver Explorer's (lower-integrity) broadcasts
        // to elevated windows unless asked; without this the icon is lost when Explorer restarts.
        if (s_taskbarCreated != 0)
        {
            ChangeWindowMessageFilterEx(_window, s_taskbarCreated, MsgFltAllow, null);
        }

        Add();
    }

    /// <summary>Whether the icon is in the notification area (it can be missing for a while at sign-in).</summary>
    public bool IsAdded => _added;

    /// <summary>Raised when the icon couldn't be added after retrying, so there's no tray to hide in.</summary>
    public event Action? Unavailable;

    /// <summary>Left click (or Enter on the focused icon).</summary>
    public event Action? Clicked;

    /// <summary>Builds the right-click menu each time it opens, so labels are current.</summary>
    public Func<IReadOnlyList<TrayMenuItem>>? MenuProvider { get; set; }

    public void SetIcon(nint icon, string tooltip)
    {
        if (_disposed || _window == 0)
        {
            return;
        }

        _icon = icon;
        _tooltip = tooltip ?? "";
        NotifyIconData data = NewData(NifIcon | NifTip | NifShowTip);
        Shell_NotifyIconW(NimModify, &data);
    }

    /// <summary>
    /// Shows a Windows notification from the tray icon. Windows plays no sound (the app plays its own,
    /// at the volume set in Settings). <paramref name="onClick"/> runs if the user clicks it.
    /// </summary>
    public void ShowNotification(string title, string text, nint largeIcon, Action? onClick)
    {
        if (_disposed || _window == 0)
        {
            return;
        }

        _pendingBalloonClick = onClick;
        NotifyIconData data = NewData(NifInfo);
        data.InfoFlags = NiifUser | NiifLargeIcon | NiifNoSound | NiifRespectQuietTime;
        data.BalloonIcon = largeIcon;
        Copy(title, data.InfoTitle, 64);
        Copy(text, data.Info, 256);
        Shell_NotifyIconW(NimModify, &data);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_window != 0)
        {
            KillTimer(_window, RetryTimerId);
        }

        if (_added)
        {
            NotifyIconData data = NewData(0);
            Shell_NotifyIconW(NimDelete, &data);
            _added = false;
        }

        if (_window != 0)
        {
            DestroyWindow(_window);
            _window = 0;
        }

        s_current = null;
    }

    private void Add()
    {
        NotifyIconData data = NewData(NifMessage | NifIcon | NifTip | NifShowTip);
        data.CallbackMessage = CallbackMessage;

        // After TaskbarCreated the icon may still exist (DPI or taskbar changes), so try updating it first.
        bool ok = (_added && Shell_NotifyIconW(NimModify, &data)) || Shell_NotifyIconW(NimAdd, &data);
        if (!ok)
        {
            // The taskbar isn't there yet (early at sign-in): keep trying for a while.
            SetTimer(_window, RetryTimerId, RetryIntervalMs, 0);
            return;
        }

        _added = true;
        data.TimeoutOrVersion = NotifyIconVersion4;
        Shell_NotifyIconW(NimSetVersion, &data);
    }

    private void OnRetryTimer()
    {
        if (_added)
        {
            KillTimer(_window, RetryTimerId);
            return;
        }

        Add();
        if (_added)
        {
            KillTimer(_window, RetryTimerId);
        }
        else if (++_addRetries >= MaxAddRetries)
        {
            KillTimer(_window, RetryTimerId);
            Core.Diagnostics.Log.Warn("Couldn't add the notification-area icon.");
            Unavailable?.Invoke();
        }
    }

    private NotifyIconData NewData(uint flags)
    {
        var data = new NotifyIconData
        {
            Size = (uint)sizeof(NotifyIconData),
            Window = _window,
            Id = IconId,
            Flags = flags,
            Icon = _icon,
        };
        Copy(_tooltip, data.Tip, 128);
        return data;
    }

    private static void Copy(string? text, char* destination, int capacity)
    {
        if (capacity <= 0)
        {
            return;
        }

        if (string.IsNullOrEmpty(text))
        {
            destination[0] = '\0';
            return;
        }

        int length = Math.Min(text.Length, capacity - 1);
        // Never split a UTF-16 surrogate pair at the truncation boundary.
        if (length > 0 && length < text.Length && char.IsHighSurrogate(text[length - 1]))
        {
            length--;
        }

        text.AsSpan(0, length).CopyTo(new Span<char>(destination, capacity));
        destination[length] = '\0';
    }

    private void OnCallback(uint notification, int x, int y)
    {
        switch (notification)
        {
            case NinSelect or NinKeySelect: // version 4 sends these after WM_LBUTTONUP; handling both would fire twice
                Clicked?.Invoke();
                break;
            case WmContextMenu:
                ShowMenu(x, y);
                break;
            case NinBalloonUserClick:
                // Kept until the next notification: it can also be clicked later in the notification
                // center, and a replaced balloon's hide event arrives after the new one is set.
                _pendingBalloonClick?.Invoke();
                break;
        }
    }

    private void ShowMenu(int x, int y)
    {
        if (_disposed || _menuOpen || _window == 0)
        {
            return;
        }

        nint menu = CreatePopupMenu();
        if (menu == 0)
        {
            return;
        }

        _menuOpen = true;
        try
        {
            IReadOnlyList<TrayMenuItem> items = MenuProvider?.Invoke() ?? [];
            _menu = [.. items];
            for (int i = 0; i < _menu.Length; i++)
            {
                TrayMenuItem item = _menu[i];
                if (item.Text is null)
                {
                    AppendMenuW(menu, MfSeparator, 0, null);
                }
                else
                {
                    fixed (char* text = item.Text)
                    {
                        AppendMenuW(menu, MfString | (item.Enabled ? 0 : MfGrayed), (nuint)(i + 1), text);
                    }
                }
            }

            // Without this the menu doesn't close when clicking elsewhere (documented TrackPopupMenu quirk).
            SetForegroundWindow(_window);
            int chosen = TrackPopupMenuEx(menu, TpmRightButton | TpmReturnCmd | TpmNoNotify, x, y, _window, null);
            PostMessageW(_window, WmNull, 0, 0);
            if (!_disposed && chosen > 0 && chosen <= _menu.Length && _menu[chosen - 1] is { Enabled: true, OnClick: { } action })
            {
                action();
            }
        }
        finally
        {
            _menuOpen = false;
            DestroyMenu(menu);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint WndProc(nint window, uint message, nuint wParam, nint lParam)
    {
        NotifyIcon? current = s_current;
        if (current is not null && window == current._window)
        {
            try
            {
                if (message == CallbackMessage)
                {
                    // NOTIFYICON_VERSION_4: event in LOWORD(lParam), anchor point in wParam.
                    current.OnCallback((uint)(lParam & 0xFFFF), (short)(wParam & 0xFFFF), (short)((wParam >> 16) & 0xFFFF));
                    return 0;
                }

                if (message == s_taskbarCreated && s_taskbarCreated != 0)
                {
                    current.Add(); // Explorer restarted.
                    return 0;
                }

                if (message == WmTimer && wParam == RetryTimerId)
                {
                    current.OnRetryTimer();
                    return 0;
                }
            }
            catch (Exception ex)
            {
                Core.Diagnostics.Log.Error($"Tray icon error: {ex}");
            }
        }

        return DefWindowProcW(window, message, wParam, lParam);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NotifyIconData
    {
        public uint Size;
        public nint Window;
        public uint Id;
        public uint Flags;
        public uint CallbackMessage;
        public nint Icon;
        public fixed char Tip[128];
        public uint State;
        public uint StateMask;
        public fixed char Info[256];
        public uint TimeoutOrVersion;
        public fixed char InfoTitle[64];
        public uint InfoFlags;
        public Guid Item;
        public nint BalloonIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WndClassEx
    {
        public uint Size;
        public uint Style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint SmallIcon;
    }

    [LibraryImport("shell32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool Shell_NotifyIconW(uint message, NotifyIconData* data);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string? moduleName);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterWindowMessageW(string name);

    [LibraryImport("user32.dll")]
    private static partial ushort RegisterClassExW(WndClassEx* windowClass);

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint CreateWindowExW(uint exStyle, char* className, char* windowName, uint style, int x, int y, int width, int height, nint parent, nint menu, nint instance, void* param);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint window);

    [LibraryImport("user32.dll")]
    private static partial nint DefWindowProcW(nint window, uint message, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    private static partial nint CreatePopupMenu();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AppendMenuW(nint menu, uint flags, nuint id, char* text);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyMenu(nint menu);

    [LibraryImport("user32.dll")]
    private static partial int TrackPopupMenuEx(nint menu, uint flags, int x, int y, nint window, void* parameters);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ChangeWindowMessageFilterEx(nint window, uint message, uint action, void* changeFilterStruct);

    [LibraryImport("user32.dll")]
    private static partial nuint SetTimer(nint window, nuint id, uint elapseMs, nint timerProc);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool KillTimer(nint window, nuint id);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint window, uint message, nuint wParam, nint lParam);
}
