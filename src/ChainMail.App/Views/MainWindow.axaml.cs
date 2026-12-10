using ChainMail.App.Resources;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using ChainMail.App.ViewModels;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Views;

public partial class MainWindow : Window
{
    private WindowState _restoreState = WindowState.Normal;

    private bool _chatAtEnd = true;

    public MainWindow()
    {
        InitializeComponent();
        Activated += (_, _) => SetActive(true);
        Deactivated += (_, _) => SetActive(false);
        ChatScroll.ScrollChanged += OnChatScrollChanged;
    }

    private void SetActive(bool active)
    {
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.IsWindowActive = active;
        }
    }

    /// <summary>New chat lines scroll into view, unless the reader has scrolled up to older ones.</summary>
    private void OnChatScrollChanged(object? sender, ScrollChangedEventArgs e)
    {
        if (e.ExtentDelta.Y > 0 && _chatAtEnd)
        {
            ChatScroll.ScrollToEnd();
            return;
        }

        _chatAtEnd = ChatScroll.Offset.Y + ChatScroll.Viewport.Height >= ChatScroll.Extent.Height - 8;
    }

    /// <summary>Set once the tray icon exists; without it, hiding the window would lose it.</summary>
    /// <summary>Whether a tray icon exists to bring the window back from.</summary>
    internal Func<bool> CanHideToTray { get; set; } = static () => false;

    /// <summary>Brings the window back from the tray (or the taskbar) to the front.</summary>
    public void ShowFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = _restoreState;
        }

        Activate();
        UpdatePolling();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == WindowStateProperty)
        {
            if (WindowState != WindowState.Minimized)
            {
                _restoreState = WindowState;
            }
            else if (CanHideToTray() && DataContext is MainWindowViewModel { Preferences.MinimizeToTray: true })
            {
                // Hide after the minimize finishes, so Windows doesn't animate a window that's already gone.
                Dispatcher.UIThread.Post(Hide);
            }

            UpdatePolling();
        }
        else if (change.Property == IsVisibleProperty)
        {
            UpdatePolling();
        }
    }

    private void UpdatePolling()
    {
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.SetPollingPaused(WindowState == WindowState.Minimized || !IsVisible);
        }
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (DataContext is MainWindowViewModel viewModel)
        {
            viewModel.CopyToClipboard = async text =>
            {
                try
                {
                    if (Clipboard is { } clipboard)
                    {
                        await clipboard.SetTextAsync(text);
                        return true;
                    }
                }
                catch (Exception ex)
                {
                    Log.Warn(Loc.F(Strings.Log_ClipboardFailed, ex.Message));
                }

                return false;
            };

            viewModel.SaveTextFile = async (suggestedName, text) =>
            {
                IStorageFile? file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
                {
                    Title = Strings.Settings_SaveDiagnostics,
                    SuggestedFileName = suggestedName,
                    DefaultExtension = "txt",
                    FileTypeChoices = [new FilePickerFileType(Strings.Settings_TextFiles) { Patterns = ["*.txt"] }],
                });
                if (file is null)
                {
                    return null;
                }

                using (file)
                {
                    await using Stream stream = await file.OpenWriteAsync();
                    stream.SetLength(0);
                    await using var writer = new StreamWriter(stream, new System.Text.UTF8Encoding(false));
                    await writer.WriteAsync(text);
                    return file.Name;
                }
            };
        }
    }
}
