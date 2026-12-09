using System.Globalization;

namespace ChainMail.Core.Resources;

/// <summary>Fills in a translated text with placeholders ({0}, {1}, ...) for the current language.</summary>
internal static class Loc
{
    public static string F(string format, params object?[] args) => string.Format(CultureInfo.CurrentCulture, format, args);
}
