using System.Globalization;
using System.Windows.Markup;

namespace ProcessHunter.Core;

/// <summary>
/// Text shown to the user: Portuguese when Windows is in Portuguese, English for every other language.
/// PROCESSHUNTER_LANG (en or pt-BR) overrides it, to check the other language.
/// </summary>
public static class Lang
{
    public static readonly bool Portuguese = IsPortuguese(Environment.GetEnvironmentVariable("PROCESSHUNTER_LANG"), CultureInfo.CurrentUICulture.Name);

    public static string Pick(string english, string portuguese) => Portuguese ? portuguese : english;

    internal static bool IsPortuguese(string? chosen, string system)
    {
        var tag = string.IsNullOrWhiteSpace(chosen) ? system : chosen.Trim();
        return tag.Equals("pt", StringComparison.OrdinalIgnoreCase) || tag.StartsWith("pt-", StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>Same as <see cref="Lang.Pick"/> for XAML: Text="{l:Pick 'Settings', 'Configurações'}".</summary>
[MarkupExtensionReturnType(typeof(string))]
public sealed class PickExtension : MarkupExtension
{
    readonly string _english, _portuguese;

    public PickExtension(string english, string portuguese)
    {
        _english = english;
        _portuguese = portuguese;
    }

    public override object ProvideValue(IServiceProvider serviceProvider) => Lang.Pick(_english, _portuguese);
}
