using Avalonia.Controls;
using Avalonia.Interactivity;

namespace ChainMail.App.Views.Dialogs;

public partial class JoinDialog : UserControl
{
    public JoinDialog()
    {
        InitializeComponent();
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        InviteBox.Focus();
    }
}
