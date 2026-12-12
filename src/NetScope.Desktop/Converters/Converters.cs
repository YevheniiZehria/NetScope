using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using MaterialDesignThemes.Wpf;
using NetScope.Domain;

namespace NetScope.Desktop.Converters;

public sealed class InverseBoolToVisibilityConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value is true ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class NullToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type t, object p, CultureInfo c) =>
        value is null || (value is string s && s.Length == 0) ? Visibility.Collapsed : Visibility.Visible;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class CheckStatusToBrushConverter : IValueConverter
{
    private static readonly Brush Ok = Freeze(new SolidColorBrush(Color.FromRgb(0x2E, 0xB8, 0x72)));
    private static readonly Brush Warn = Freeze(new SolidColorBrush(Color.FromRgb(0xE8, 0xA3, 0x17)));
    private static readonly Brush Bad = Freeze(new SolidColorBrush(Color.FromRgb(0xE0, 0x4F, 0x4F)));
    private static Brush Freeze(Brush b) { b.Freeze(); return b; }

    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        CheckStatus.Ok => Ok, CheckStatus.Warning => Warn, _ => Bad,
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class CheckStatusToIconConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        CheckStatus.Ok => PackIconKind.CheckCircle,
        CheckStatus.Warning => PackIconKind.AlertCircle,
        _ => PackIconKind.CloseCircle,
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class InverseBoolConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value is not true;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => value is not true;
}
