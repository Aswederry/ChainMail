using ChainMail.App.Resources;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;

namespace ChainMail.App.Controls;

/// <summary>
/// Text that stays hidden until clicked, for public IP addresses (handy when streaming or sharing
/// a screenshot). Clicking again hides it; right-click copies it.
/// </summary>
public sealed class SecretText : Button
{
    public static readonly StyledProperty<string?> SecretProperty =
        AvaloniaProperty.Register<SecretText, string?>(nameof(Secret));

    public static readonly StyledProperty<bool> IsRevealedProperty =
        AvaloniaProperty.Register<SecretText, bool>(nameof(IsRevealed));

    public static readonly StyledProperty<string> HiddenTextProperty =
        AvaloniaProperty.Register<SecretText, string>(nameof(HiddenText), "Click to show");

    private readonly TextBlock _text = new();
    private readonly MenuItem _copyItem = new() { Header = Strings.Common_Copy };

    public SecretText()
    {
        Classes.Add("secret");
        Content = _text;
        _copyItem.Click += OnCopyClick;
        ContextMenu = new ContextMenu { Items = { _copyItem } };
        UpdateText();
    }

    public string? Secret
    {
        get => GetValue(SecretProperty);
        set => SetValue(SecretProperty, value);
    }

    public bool IsRevealed
    {
        get => GetValue(IsRevealedProperty);
        set => SetValue(IsRevealedProperty, value);
    }

    public string HiddenText
    {
        get => GetValue(HiddenTextProperty);
        set => SetValue(HiddenTextProperty, value);
    }

    protected override Type StyleKeyOverride => typeof(Button);

    protected override void OnClick()
    {
        IsRevealed = !IsRevealed;
        base.OnClick();
    }

    protected override void OnPropertyChanged(AvaloniaPropertyChangedEventArgs change)
    {
        base.OnPropertyChanged(change);
        if (change.Property == SecretProperty || change.Property == IsRevealedProperty || change.Property == HiddenTextProperty)
        {
            UpdateText();
        }
    }

    private void UpdateText()
    {
        bool shown = IsRevealed && !string.IsNullOrEmpty(Secret);
        _text.Text = shown ? Secret : HiddenText;
        _text.Classes.Set("revealed", shown);
        ToolTip.SetTip(this, shown ? Strings.Secret_HideTip : Strings.Secret_ShowTip);
    }

    private async void OnCopyClick(object? sender, RoutedEventArgs e)
    {
        if (Secret is { Length: > 0 } secret && TopLevel.GetTopLevel(this)?.Clipboard is { } clipboard)
        {
            try
            {
                await clipboard.SetTextAsync(secret);
            }
            catch (Exception)
            {
                // Clipboard busy (another app holds it); nothing useful to tell the user.
            }
        }
    }
}
