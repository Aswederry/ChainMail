using ChainMail.App.Resources;
using ChainMail.Core.Sharing;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>Shares a device on the local network (or a server on this computer) with a network's members.</summary>
public sealed partial class ShareDeviceDialogViewModel(MainWindowViewModel owner, NetworkViewModel network) : DialogViewModel(owner)
{
    private bool _portEdited;

    [ObservableProperty]
    private string _deviceName = "";

    [ObservableProperty]
    private string _deviceAddress = "";

    [ObservableProperty]
    private string _devicePort = "";

    [ObservableProperty]
    private string _port = "";

    [ObservableProperty]
    private bool _tcp = true;

    [ObservableProperty]
    private bool _udp;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string? _error;

    public string Title => Loc.F(Strings.Share_Title, network.Name);

    public bool HasError => Error is not null;

    /// <summary>Members' port follows the device's until it's changed by hand.</summary>
    partial void OnDevicePortChanged(string value)
    {
        if (!_portEdited)
        {
            _port = value;
            OnPropertyChanged(nameof(Port));
        }
    }

    partial void OnPortChanged(string value) => _portEdited = value != DevicePort;

    [RelayCommand]
    private void Share()
    {
        if (!int.TryParse(DevicePort?.Trim(), out int devicePort) || !int.TryParse(Port?.Trim(), out int port))
        {
            Error = Strings.Share_BadPortText;
            return;
        }

        var protocols = (Tcp ? ShareProtocols.Tcp : ShareProtocols.None) | (Udp ? ShareProtocols.Udp : ShareProtocols.None);
        try
        {
            Node.ShareDevice(network.Id, DeviceName ?? "", DeviceAddress ?? "", devicePort, port, protocols);
            Owner.CloseDialog();
            Owner.Refresh();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            Error = ex.Message;
        }
    }
}
