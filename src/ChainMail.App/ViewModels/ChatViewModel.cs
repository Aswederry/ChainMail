using System.Collections.ObjectModel;
using ChainMail.App.Resources;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace ChainMail.App.ViewModels;

/// <summary>One line of a network's chat: a message, or a note such as someone coming online.</summary>
public sealed class ChatLineViewModel(string time, string? name, string text, bool isMine)
{
    public string Time { get; } = time;

    /// <summary>Who wrote it; null for notes from ChainMail itself.</summary>
    public string? Name { get; } = name;

    public string Text { get; } = text;

    public bool IsMine { get; } = isMine;

    public bool IsMessage => Name is not null;

    public bool IsNote => Name is null;
}

/// <summary>A network's live chat. Lines are kept only while ChainMail runs.</summary>
public sealed partial class ChatViewModel(Action<string> send) : ObservableObject
{
    public const int MaxLines = 500;

    /// <summary>Most characters in a message; the network limit is 1000 bytes, which this always fits.</summary>
    public const int MaxLength = 300;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(SendCommand))]
    private string _draft = "";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Header))]
    private int _unread;

    private readonly HashSet<string> _toldTooOld = [];

    public ObservableCollection<ChatLineViewModel> Lines { get; } = [];

    /// <summary>The tab title: "Chat", with the number of unread messages.</summary>
    public string Header => Unread > 0 ? Loc.F(Strings.Chat_TabUnread, Unread) : Strings.Chat_Tab;

    public bool HasLines => Lines.Count > 0;

    public void AddMessage(string name, string text, DateTimeOffset at, bool mine) =>
        Add(new ChatLineViewModel(at.ToLocalTime().ToString("t"), name, text, mine));

    public void AddNote(string text) => Add(new ChatLineViewModel(DateTimeOffset.Now.ToString("t"), null, text, false));

    /// <summary>Says once per member that it can't receive chat (its ChainMail predates 0.5).</summary>
    public void NoteTooOld(string id, string name)
    {
        if (_toldTooOld.Add(id))
        {
            AddNote(Loc.F(Strings.Chat_TooOld, name));
        }
    }

    private void Add(ChatLineViewModel line)
    {
        Lines.Add(line);
        while (Lines.Count > MaxLines)
        {
            Lines.RemoveAt(0);
        }

        OnPropertyChanged(nameof(HasLines));
    }

    private bool CanSend() => !string.IsNullOrWhiteSpace(Draft);

    [RelayCommand(CanExecute = nameof(CanSend))]
    private void Send()
    {
        string text = (Draft ?? "").Trim();
        if (text.Length == 0)
        {
            return;
        }

        Draft = "";
        send(text);
    }
}
