using ProcessHunter.Core;
using Xunit;

namespace ProcessHunter.Tests;

public class LangTests
{
    [Theory]
    [InlineData(null, "pt-BR", true)]
    [InlineData(null, "pt-PT", true)]
    [InlineData(null, "en-US", false)]
    [InlineData(null, "es-ES", false)]
    [InlineData("", "pt-BR", true)]
    [InlineData("en", "pt-BR", false)]
    [InlineData("pt-BR", "en-US", true)]
    public void Portuguese_FollowsWindowsUnlessOverridden(string? chosen, string system, bool expected)
    {
        Assert.Equal(expected, Lang.IsPortuguese(chosen, system));
    }

    [Fact]
    public void PickExtension_GivesTheSameTextAsPick()
    {
        Assert.Equal(Lang.Pick("Settings", "Configurações"), new PickExtension("Settings", "Configurações").ProvideValue(null!));
    }
}
