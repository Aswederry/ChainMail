using ChainMail.App.Resources;
using ChainMail.Core.Mesh;
using ChainMail.Core.Sharing;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

/// <summary>A device shared with the network, by this computer or another member.</summary>
public sealed partial class DeviceViewModel(DeviceSnapshot device, Func<string?, Task<bool>> copy, Action? stop, Func<bool> canStop)
{
    public string Name { get; } = device.Name;

    /// <summary>Where members connect, such as sam.chainmail:8080.</summary>
    public string Address { get; } = $"{device.OwnerAddress}:{device.Port}";

    public string ProtocolText { get; } = device.Protocols switch
    {
        ShareProtocols.Tcp => "TCP",
        ShareProtocols.Udp => "UDP",
        _ => Strings.Devices_TcpAndUdp,
    };

    public string SharedBy { get; } = device.Mine
        ? Loc.F(Strings.Devices_SharedByYou, device.Device ?? "")
        : Loc.F(Strings.Devices_SharedBy, device.OwnerName);

    public string StatusText { get; } = device.Available
        ? Strings.Devices_Available
        : device.Problem ?? (device.Mine ? Strings.Devices_NotSharing : Strings.Devices_OwnerOffline);

    public bool IsAvailable { get; } = device.Available;

    public bool IsMine { get; } = device.Mine;

    [RelayCommand]
    private Task CopyAddress() => copy(Address);

    /// <summary>Stopping needs ChainMail running; the button is greyed out while it is off.</summary>
    [RelayCommand(CanExecute = nameof(CanStop))]
    private void Stop() => stop?.Invoke();

    private bool CanStop() => stop is not null && canStop();
}
