using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using ChainMail.App.ViewModels;

namespace ChainMail.App.Views;

/// <summary>The notification-area icon: shows the window, switches ChainMail on and off, and quits.</summary>
internal sealed class TrayIconController : IDisposable
{
    private readonly Application _app;
    private readonly MainWindowViewModel _viewModel;
    private readonly TrayIcon _icon;
    private readonly NativeMenuItem _powerItem;
    private readonly WindowIcon _onIcon;
    private readonly WindowIcon _offIcon;

    public TrayIconController(Application app, MainWindowViewModel viewModel, Action showWindow, Action quit)
    {
        _app = app;
        _viewModel = viewModel;
        _onIcon = new WindowIcon(AssetLoader.Open(new Uri("avares://ChainMail/Assets/chainmail.ico")));
        _offIcon = CreateDimmedIcon();

        var openItem = new NativeMenuItem { Header = "Open ChainMail" };
        openItem.Click += (_, _) => showWindow();
        _powerItem = new NativeMenuItem { Header = "Turn off" };
        _powerItem.Click += (_, _) => _ = _viewModel.SetPowerAsync(!_viewModel.IsOn);
        var quitItem = new NativeMenuItem { Header = "Quit ChainMail" };
        quitItem.Click += (_, _) => quit();

        var menu = new NativeMenu();
        menu.Items.Add(openItem);
        menu.Items.Add(_powerItem);
        menu.Items.Add(new NativeMenuItemSeparator());
        menu.Items.Add(quitItem);

        _icon = new TrayIcon { Icon = _offIcon, ToolTipText = "ChainMail", Menu = menu, IsVisible = true };
        _icon.Clicked += (_, _) => showWindow();
        TrayIcon.SetIcons(app, [_icon]);

        _viewModel.PropertyChanged += OnViewModelChanged;
        Update();
    }

    public void Dispose()
    {
        _viewModel.PropertyChanged -= OnViewModelChanged;
        _icon.IsVisible = false;
        TrayIcon.SetIcons(_app, []);
        _icon.Dispose();
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName is nameof(MainWindowViewModel.IsOn) or nameof(MainWindowViewModel.IsBusy))
        {
            Update();
        }
    }

    private void Update()
    {
        bool on = _viewModel.IsOn;
        _icon.Icon = on ? _onIcon : _offIcon;
        _icon.ToolTipText = $"ChainMail ({_viewModel.PowerStatusText.TrimEnd('.').ToLowerInvariant()})";
        _powerItem.Header = on ? "Turn off" : "Turn on";
        _powerItem.IsEnabled = !_viewModel.IsBusy;
    }

    /// <summary>A grey, dimmer copy of the app icon, so "off" is visible at a glance in the tray.</summary>
    private static unsafe WindowIcon CreateDimmedIcon()
    {
        using var source = new Bitmap(AssetLoader.Open(new Uri("avares://ChainMail/Assets/chainmail-64.png")));
        var dimmed = new WriteableBitmap(source.PixelSize, source.Dpi, PixelFormat.Bgra8888, AlphaFormat.Premul);
        using (ILockedFramebuffer frame = dimmed.Lock())
        {
            source.CopyPixels(new PixelRect(source.PixelSize), frame.Address, frame.RowBytes * frame.Size.Height, frame.RowBytes);
            for (int y = 0; y < frame.Size.Height; y++)
            {
                byte* row = (byte*)frame.Address + (y * frame.RowBytes);
                for (int x = 0; x < frame.Size.Width; x++)
                {
                    byte* pixel = row + (x * 4);
                    int gray = ((pixel[0] * 29) + (pixel[1] * 150) + (pixel[2] * 77)) >> 8;
                    byte value = (byte)(gray * 3 / 4);
                    pixel[0] = value;
                    pixel[1] = value;
                    pixel[2] = value;
                }
            }
        }

        return new WindowIcon(dimmed);
    }
}
