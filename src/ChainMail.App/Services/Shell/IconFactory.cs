using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Platform;

namespace ChainMail.App.Services.Shell;

/// <summary>Builds Windows icon handles (HICON) from the app's PNG artwork, optionally dimmed for "off".</summary>
internal static unsafe partial class IconFactory
{
    private const int SmCxSmIcon = 49;
    private const int SmCxIcon = 11;

    /// <summary>Tray-sized (small) icon for the current DPI.</summary>
    public static nint CreateSmall(bool dimmed) => Create(GetSystemMetricsForDpi(SmCxSmIcon, GetDpiForSystem()), dimmed);

    /// <summary>Notification-sized (large) icon for the current DPI.</summary>
    public static nint CreateLarge() => Create(GetSystemMetricsForDpi(SmCxIcon, GetDpiForSystem()), dimmed: false);

    public static void Destroy(nint icon)
    {
        if (icon != 0)
        {
            DestroyIcon(icon);
        }
    }

    private static nint Create(int size, bool dimmed)
    {
        size = Math.Clamp(size, 16, 256);
        using Stream assetStream = AssetLoader.Open(new Uri("avares://ChainMail/Assets/chainmail-256.png"));
        using var source = new Bitmap(assetStream);
        using Bitmap scaled = source.CreateScaledBitmap(new PixelSize(size, size), BitmapInterpolationMode.HighQuality);
        int stride = size * 4;
        byte[] pixels = new byte[stride * size];
        fixed (byte* buffer = pixels)
        {
            scaled.CopyPixels(new PixelRect(0, 0, size, size), (nint)buffer, pixels.Length, stride);
        }

        bool premultiplied = scaled.AlphaFormat is not AlphaFormat.Unpremul;
        for (int i = 0; i < pixels.Length; i += 4)
        {
            byte alpha = pixels[i + 3];
            if (premultiplied && alpha is > 0 and < 255)
            {
                // Icons want straight alpha.
                pixels[i] = (byte)Math.Min(255, pixels[i] * 255 / alpha);
                pixels[i + 1] = (byte)Math.Min(255, pixels[i + 1] * 255 / alpha);
                pixels[i + 2] = (byte)Math.Min(255, pixels[i + 2] * 255 / alpha);
            }

            if (dimmed)
            {
                int gray = ((pixels[i] * 29) + (pixels[i + 1] * 150) + (pixels[i + 2] * 77)) >> 8;
                byte value = (byte)(gray * 3 / 4);
                pixels[i] = pixels[i + 1] = pixels[i + 2] = value;
            }
        }

        if (scaled.Format is { } format && format != PixelFormat.Bgra8888)
        {
            // Rgba8888: swap red and blue for the Windows BGRA layout.
            for (int i = 0; i < pixels.Length; i += 4)
            {
                (pixels[i], pixels[i + 2]) = (pixels[i + 2], pixels[i]);
            }
        }

        var header = new BitmapV5Header
        {
            Size = (uint)sizeof(BitmapV5Header),
            Width = size,
            Height = -size, // top-down rows
            Planes = 1,
            BitCount = 32,
            Compression = 3, // BI_BITFIELDS
            RedMask = 0x00FF0000,
            GreenMask = 0x0000FF00,
            BlueMask = 0x000000FF,
            AlphaMask = 0xFF000000,
        };

        nint color = CreateDIBSection(0, &header, 0, out void* bits, 0, 0);
        if (color == 0)
        {
            throw new InvalidOperationException("Couldn't create the icon bitmap.");
        }

        nint mask = 0;
        try
        {
            Marshal.Copy(pixels, 0, (nint)bits, pixels.Length);
            byte[] maskBits = new byte[((size + 15) / 16) * 2 * size]; // all zero: the alpha channel decides
            fixed (byte* maskPointer = maskBits)
            {
                mask = CreateBitmap(size, size, 1, 1, maskPointer);
            }

            var info = new IconInfo { IsIcon = 1, Mask = mask, Color = color };
            nint icon = CreateIconIndirect(&info);
            return icon != 0 ? icon : throw new InvalidOperationException("Couldn't create the icon.");
        }
        finally
        {
            DeleteObject(color);
            if (mask != 0)
            {
                DeleteObject(mask);
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapV5Header
    {
        public uint Size;
        public int Width;
        public int Height;
        public ushort Planes;
        public ushort BitCount;
        public uint Compression;
        public uint SizeImage;
        public int XPelsPerMeter;
        public int YPelsPerMeter;
        public uint ClrUsed;
        public uint ClrImportant;
        public uint RedMask;
        public uint GreenMask;
        public uint BlueMask;
        public uint AlphaMask;
        public uint CsType;
        public fixed byte Endpoints[36];
        public uint GammaRed;
        public uint GammaGreen;
        public uint GammaBlue;
        public uint Intent;
        public uint ProfileData;
        public uint ProfileSize;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        public int IsIcon;
        public uint HotspotX;
        public uint HotspotY;
        public nint Mask;
        public nint Color;
    }

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForSystem();

    [LibraryImport("user32.dll")]
    private static partial int GetSystemMetricsForDpi(int index, uint dpi);

    [LibraryImport("gdi32.dll")]
    private static partial nint CreateDIBSection(nint dc, BitmapV5Header* header, uint usage, out void* bits, nint section, uint offset);

    [LibraryImport("gdi32.dll")]
    private static partial nint CreateBitmap(int width, int height, uint planes, uint bitCount, void* bits);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(nint obj);

    [LibraryImport("user32.dll")]
    private static partial nint CreateIconIndirect(IconInfo* info);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint icon);
}
