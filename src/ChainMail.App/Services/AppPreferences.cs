using ChainMail.App.Resources;
using System.Text.Json;
using System.Text.Json.Serialization;
using ChainMail.Core.Diagnostics;

namespace ChainMail.App.Services;

/// <summary>Window and power preferences of the desktop app (the mesh keeps its own settings in config.json).</summary>
internal sealed class AppPreferences
{
    private static readonly Lock Gate = new();
    private static AppPreferences? s_cached;

    /// <summary>Whether ChainMail was on when it last ran; it comes back the same way.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Minimizing hides the window and leaves only the tray icon.</summary>
    public bool MinimizeToTray { get; set; } = true;

    /// <summary>Interface language code ("it", "pt-BR"), or null for the Windows display language.</summary>
    public string? Language { get; set; }

    /// <summary>Windows notifications when members come online or go offline.</summary>
    public bool NotifyMemberChanges { get; set; } = true;

    /// <summary>Windows notifications for chat messages that arrive while the chat isn't in view.</summary>
    public bool NotifyChat { get; set; } = true;

    /// <summary>ChainMail's chime plays with its notifications.</summary>
    public bool NotificationSound { get; set; } = true;

    /// <summary>Volume of the chime, 0-100.</summary>
    public int NotificationVolume { get; set; } = 50;

    /// <summary>Look for new releases on GitHub at start and twice a day.</summary>
    public bool CheckForUpdates { get; set; } = true;

    /// <summary>
    /// Members may reach Windows file and printer sharing on this computer. Off by default: ChainMail then
    /// blocks it on its own addresses (see FileSharingBlockRule).
    /// </summary>
    public bool AllowWindowsFileSharing { get; set; }

    /// <summary>The user said no to installing a copy that runs from a download.</summary>
    public bool InstallOfferDismissed { get; set; }

    private static string FilePath => Path.Combine(AppPaths.Root, "app.json");

    /// <summary>Returns the cached preferences instance, loading from disk once.</summary>
    public static AppPreferences LoadCached()
    {
        lock (Gate)
        {
            return s_cached ??= LoadCore();
        }
    }

    public static AppPreferences Load()
    {
        lock (Gate)
        {
            s_cached = LoadCore();
            return s_cached;
        }
    }

    private static AppPreferences LoadCore()
    {
        try
        {
            Win32Security.EnsureNoReparsePoints(AppPaths.Root, rejectUnc: true);
            if (File.Exists(FilePath))
            {
                Win32Security.EnsureNoReparsePoints(FilePath, rejectUnc: true);
                using FileStream stream = File.OpenRead(FilePath);
                return JsonSerializer.Deserialize(stream, PreferencesJsonContext.Default.AppPreferences) ?? new AppPreferences();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or ArgumentException)
        {
            Log.Warn(Loc.F(Strings.Prefs_ReadFailed, ex.Message));
        }

        return new AppPreferences();
    }

    public void Save()
    {
        lock (Gate)
        {
            string temp = $"{FilePath}.{Guid.NewGuid():N}.tmp";
            try
            {
                Win32Security.EnsureNoReparsePoints(AppPaths.Root, rejectUnc: true);
                byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(this, PreferencesJsonContext.Default.AppPreferences);
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
                {
                    stream.Write(bytes);
                    stream.Flush(flushToDisk: true);
                }

                if (File.Exists(FilePath))
                {
                    Win32Security.EnsureNoReparsePoints(FilePath, rejectUnc: true);
                }

                File.Move(temp, FilePath, overwrite: true);
                s_cached = this;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
            {
                Log.Warn(Loc.F(Strings.Prefs_SaveFailed, ex.Message));
            }
            finally
            {
                try { File.Delete(temp); } catch { }
            }
        }
    }
}

[JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(AppPreferences))]
internal sealed partial class PreferencesJsonContext : JsonSerializerContext;
