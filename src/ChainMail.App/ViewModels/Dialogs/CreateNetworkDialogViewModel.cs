using ChainMail.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

public sealed partial class CreateNetworkDialogViewModel(MainWindowViewModel owner) : DialogViewModel(owner)
{
    [ObservableProperty]
    private string _networkName = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasError))]
    private string? _error;

    public bool HasError => Error is not null;

    [RelayCommand]
    private void Create()
    {
        try
        {
            NetworkId id = Node.CreateNetwork(NetworkName ?? "");
            Owner.CloseDialog();
            Owner.ShowNetwork(id);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            Error = ex.Message;
        }
    }
}
