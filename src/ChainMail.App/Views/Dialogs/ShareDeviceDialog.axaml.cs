using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ChainMail.App.Views.Dialogs;

public partial class ShareDeviceDialog : UserControl
{
    public ShareDeviceDialog()
    {
        InitializeComponent();
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        NameBox.Focus();
    }
}
