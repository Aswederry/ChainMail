using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels.Dialogs;

public sealed partial class ConfirmDialogViewModel(
    MainWindowViewModel owner,
    string title,
    string message,
    string confirmText,
    Action onConfirm) : DialogViewModel(owner)
{
    public string Title { get; } = title;

    public string Message { get; } = message;

    public string ConfirmText { get; } = confirmText;

    [RelayCommand]
    private void Confirm()
    {
        Owner.CloseDialog();
        onConfirm();
    }
}
