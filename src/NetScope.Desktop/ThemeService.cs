using MaterialDesignThemes.Wpf;
using NetScope.Domain;

namespace NetScope.Desktop;

public sealed class ThemeService
{
    private readonly PaletteHelper _palette = new();

    public void Apply(AppTheme theme)
    {
        var t = _palette.GetTheme();
        t.SetBaseTheme(theme == AppTheme.Dark ? BaseTheme.Dark : BaseTheme.Light);
        _palette.SetTheme(t);
    }
}
