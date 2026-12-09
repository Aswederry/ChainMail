using System.Runtime.InteropServices;

namespace ChainMail.App.Services;

/// <summary>Plain Win32 message boxes, for errors that happen before the UI exists.</summary>
internal static partial class NativeDialogs
{
    private const uint MbOk = 0x0;
    private const uint MbIconError = 0x10;
    private const uint MbIconInformation = 0x40;

    public static void ShowInfo(string title, string message) => MessageBoxW(0, message, title, MbOk | MbIconInformation);

    public static void ShowError(string title, string message) => MessageBoxW(0, message, title, MbOk | MbIconError);

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int MessageBoxW(nint owner, string text, string caption, uint type);
}
