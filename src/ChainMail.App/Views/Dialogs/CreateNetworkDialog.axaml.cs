using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ChainMail.App.Views.Dialogs;

public partial class CreateNetworkDialog : UserControl
{
    public CreateNetworkDialog()
    {
        InitializeComponent();
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        NameBox.Focus();
    }
}
