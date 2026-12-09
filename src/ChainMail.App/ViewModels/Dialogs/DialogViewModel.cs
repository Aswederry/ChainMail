using ChainMail.Core.Mesh;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

/// <summary>Base for the dialogs shown over the main window.</summary>
public abstract partial class DialogViewModel(MainWindowViewModel owner) : ObservableObject
{
    protected MainWindowViewModel Owner { get; } = owner;

    internal MeshNode Node => Owner.Node;

    /// <summary>Called every second with fresh node state.</summary>
    public virtual void OnRefresh(NodeSnapshot snapshot)
    {
    }

    [RelayCommand]
    protected virtual void Close() => Owner.CloseDialog();
}
