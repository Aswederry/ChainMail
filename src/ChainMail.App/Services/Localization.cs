using System.Globalization;
using ChainMail.App.Resources;

namespace ChainMail.App.Services;

/// <summary>One entry of the language list in Settings. A null code follows the Windows display language.</summary>
public sealed record LanguageOption(string? Code, string DisplayName);

/// <summary>
/// Chooses the language of the interface. Translations are the Strings.&lt;code&gt;.resx files next to
/// Strings.resx; every one that's built in shows up in the list automatically.
/// </summary>
internal static class Localization
{
    /// <summary>Uses <paramref name="code"/> (such as "it" or "pt-BR"), or the Windows language when null.</summary>
    public static void Apply(string? code)
    {
        if (string.IsNullOrWhiteSpace(code))
        {
            return;
        }

        try
        {
            CultureInfo culture = CultureInfo.GetCultureInfo(code);
            CultureInfo.DefaultThreadCurrentUICulture = culture;
            CultureInfo.CurrentUICulture = culture;
        }
        catch (CultureNotFoundException)
        {
            // An unknown code in app.json: keep the Windows language.
        }
    }

    private static IReadOnlyList<LanguageOption>? s_available;

    /// <summary>"System default", English, then every language with a translation, by name. Scanning takes ~0.1 s, so it's done once.</summary>
    public static IReadOnlyList<LanguageOption> Available() => s_available ??= FindAvailable();

    private static IReadOnlyList<LanguageOption> FindAvailable()
    {
        var translated = new List<LanguageOption>();
        foreach (CultureInfo culture in CultureInfo.GetCultures(CultureTypes.AllCultures))
        {
            if (culture.Name.Length == 0 || culture.TwoLetterISOLanguageName == "en")
            {
                continue;
            }

            if (Strings.ResourceManager.GetResourceSet(culture, createIfNotExists: true, tryParents: false) is not null)
            {
                translated.Add(new LanguageOption(culture.Name, NameOf(culture)));
            }
        }

        translated.Sort(static (a, b) => string.Compare(a.DisplayName, b.DisplayName, StringComparison.CurrentCultureIgnoreCase));
        return
        [
            new LanguageOption(null, Strings.Settings_LanguageSystem),
            new LanguageOption("en", NameOf(CultureInfo.GetCultureInfo("en"))),
            .. translated,
        ];
    }

    private static string NameOf(CultureInfo culture)
    {
        string name = culture.NativeName;
        return name.Length == 0 ? culture.Name : culture.TextInfo.ToUpper(name[0]) + name[1..];
    }
}
