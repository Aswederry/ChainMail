using ChainMail.App.Resources;
using System.ComponentModel;
using ChainMail.App.Services.Shell;
using ChainMail.App.ViewModels;

namespace ChainMail.App.Views;

/// <summary>The notification-area icon: shows the window, switches ChainMail on and off, quits, and shows notifications.</summary>
internal sealed class TrayIconController : IDisposable
{
    private readonly MainWindowViewModel _viewModel;
    private readonly NotifyIcon _icon;
    private readonly nint _onIcon;
    private readonly nint _offIcon;
    private readonly nint _largeIcon;
    private bool _disposed;

    public TrayIconController(MainWindowViewModel viewModel, Action showWindow, Action quit)
    {
        _viewModel = viewModel;
        try
        {
            _onIcon = IconFactory.CreateSmall(dimmed: false);
            _offIcon = IconFactory.CreateSmall(dimmed: true);
            _largeIcon = IconFactory.CreateLarge();
            _icon = new NotifyIcon(_offIcon, "ChainMail");
        }
        catch
        {
            IconFactory.Destroy(_onIcon);
            IconFactory.Destroy(_offIcon);
            IconFactory.Destroy(_largeIcon);
            throw;
        }

        _icon.Clicked += showWindow;
        _icon.MenuProvider = () =>
        [
            new TrayMenuItem(Strings.Tray_Open, showWindow),
            new TrayMenuItem(_viewModel.IsOn ? Strings.Tray_TurnOff : Strings.Main_TurnOn, () => _ = _viewModel.SetPowerAsync(!_viewModel.IsOn), !_viewModel.IsBusy),
            TrayMenuItem.Separator,
            new TrayMenuItem(Strings.Tray_Quit, quit),
        ];

        _viewModel.PropertyChanged += OnViewModelChanged;
        Update();
    }

    /// <summary>Whether there's a tray icon to hide the window behind.</summary>
    public bool IsAvailable => !_disposed && _icon.IsAdded;

    /// <summary>The icon couldn't be added, even after retrying.</summary>
    public event Action? Unavailable
    {
        add => _icon.Unavailable += value;
        remove => _icon.Unavailable -= value;
    }

    /// <summary>A Windows notification from the tray icon; <paramref name="onClick"/> runs if it's clicked.</summary>
    public void ShowNotification(string title, string text, Action? onClick = null)
    {
        if (!_disposed)
        {
            _icon.ShowNotification(title, text, _largeIcon, onClick);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _viewModel.PropertyChanged -= OnViewModelChanged;
        _icon.Dispose();
        IconFactory.Destroy(_onIcon);
        IconFactory.Destroy(_offIcon);
        IconFactory.Destroy(_largeIcon);
    }

    private void OnViewModelChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (!_disposed && e.PropertyName is nameof(MainWindowViewModel.IsOn) or nameof(MainWindowViewModel.IsBusy))
        {
            Update();
        }
    }

    private void Update()
    {
        if (!_disposed)
        {
            _icon.SetIcon(_viewModel.IsOn ? _onIcon : _offIcon, Loc.F(Strings.Tray_Tooltip, _viewModel.PowerStatusText));
        }
    }
}
