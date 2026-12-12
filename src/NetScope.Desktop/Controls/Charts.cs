using System.Globalization;
using System.Windows;
using System.Windows.Media;
using NetScope.Domain;

namespace NetScope.Desktop.Controls;

public sealed record ChartSlice(string Name, double Value, double Percent, Brush Brush)
{
    public string PercentText => $"{Percent:0.#}%";
}

public static class ChartPalette
{
    private static readonly Brush[] Brushes = new[] { "#26A69A", "#42A5F5", "#FFA726", "#AB47BC", "#EF5350", "#66BB6A", "#FFEE58", "#8D6E63", "#78909C", "#EC407A" }
        .Select(c => { var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(c)); b.Freeze(); return (Brush)b; }).ToArray();

    public static Brush At(int i) => Brushes[i % Brushes.Length];

    public static IReadOnlyList<ChartSlice> Slices(IEnumerable<ProtocolStat> stats, int max = 7)
    {
        var list = stats.ToList();
        var top = list.Take(max).Select((s, i) => new ChartSlice(s.Name, s.Bytes, s.Percent, At(i))).ToList();
        if (list.Count > max)
        {
            var rest = list.Skip(max).ToList();
            top.Add(new ChartSlice("Other", rest.Sum(r => r.Bytes), rest.Sum(r => r.Percent), At(max)));
        }
        return top;
    }
}

internal static class ThemeBrushes
{
    public static Brush Foreground(FrameworkElement e) => e.TryFindResource("MaterialDesign.Brush.Foreground") as Brush ?? System.Windows.Media.Brushes.Gray;
    public static Brush Divider(FrameworkElement e) => e.TryFindResource("MaterialDesign.Brush.Separator") as Brush ?? new SolidColorBrush(Color.FromArgb(0x40, 0x80, 0x80, 0x80));
    public static Typeface Typeface { get; } = new("Segoe UI");
    public static Typeface Mono { get; } = new("Consolas");

    public static FormattedText Text(FrameworkElement e, string s, double size, Brush brush, Typeface? face = null) =>
        new(s, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight, face ?? Typeface, size, brush, VisualTreeHelper.GetDpi(e).PixelsPerDip);
}

public enum ChartValueFormat { Number, Bits, Bytes }

/// <summary>Lightweight line chart for one or two series (e.g. download / upload). Re-renders only when a series array is replaced.</summary>
public sealed class SparklineChart : FrameworkElement
{
    public static readonly DependencyProperty PrimaryProperty = Dp<double[]?>(nameof(Primary), null);
    public static readonly DependencyProperty SecondaryProperty = Dp<double[]?>(nameof(Secondary), null);
    public static readonly DependencyProperty PrimaryBrushProperty = Dp<Brush>(nameof(PrimaryBrush), Brushes.Teal);
    public static readonly DependencyProperty SecondaryBrushProperty = Dp<Brush>(nameof(SecondaryBrush), Brushes.Orange);
    public static readonly DependencyProperty FormatProperty = Dp(nameof(Format), ChartValueFormat.Bits);
    public static readonly DependencyProperty ShowAxisProperty = Dp(nameof(ShowAxis), true);

    private static DependencyProperty Dp<T>(string name, T def) =>
        DependencyProperty.Register(name, typeof(T), typeof(SparklineChart), new FrameworkPropertyMetadata(def, FrameworkPropertyMetadataOptions.AffectsRender));

    public double[]? Primary { get => (double[]?)GetValue(PrimaryProperty); set => SetValue(PrimaryProperty, value); }
    public double[]? Secondary { get => (double[]?)GetValue(SecondaryProperty); set => SetValue(SecondaryProperty, value); }
    public Brush PrimaryBrush { get => (Brush)GetValue(PrimaryBrushProperty); set => SetValue(PrimaryBrushProperty, value); }
    public Brush SecondaryBrush { get => (Brush)GetValue(SecondaryBrushProperty); set => SetValue(SecondaryBrushProperty, value); }
    public ChartValueFormat Format { get => (ChartValueFormat)GetValue(FormatProperty); set => SetValue(FormatProperty, value); }
    public bool ShowAxis { get => (bool)GetValue(ShowAxisProperty); set => SetValue(ShowAxisProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        double w = ActualWidth, h = ActualHeight;
        if (w < 10 || h < 10) return;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h)); // hit-testable
        var p = Primary ?? [];
        var s = Secondary ?? [];
        double max = Math.Max(1, Math.Max(p.DefaultIfEmpty(0).Max(), s.DefaultIfEmpty(0).Max())) * 1.15;
        var grid = new Pen(ThemeBrushes.Divider(this), 1);
        grid.Freeze();
        for (int i = 1; i <= 3; i++) dc.DrawLine(grid, new Point(0, h * i / 4), new Point(w, h * i / 4));

        Draw(dc, s, SecondaryBrush, max, w, h, false);
        Draw(dc, p, PrimaryBrush, max, w, h, true);

        if (ShowAxis)
        {
            var fg = ThemeBrushes.Foreground(this);
            dc.PushOpacity(0.7);
            dc.DrawText(ThemeBrushes.Text(this, FormatValue(max), 11, fg), new Point(4, 2));
            dc.Pop();
        }
    }

    private string FormatValue(double v) => Format switch
    {
        ChartValueFormat.Bits => ByteFormat.Bits(v),
        ChartValueFormat.Bytes => ByteFormat.Bytes(v),
        _ => v.ToString("N0"),
    };

    private static void Draw(DrawingContext dc, double[] values, Brush brush, double max, double w, double h, bool fill)
    {
        if (values.Length < 2) return;
        double step = w / (values.Length - 1);
        var line = new StreamGeometry();
        using (var g = line.Open())
        {
            g.BeginFigure(new Point(0, h - values[0] / max * h), false, false);
            for (int i = 1; i < values.Length; i++) g.LineTo(new Point(i * step, h - values[i] / max * h), true, true);
        }
        line.Freeze();
        if (fill)
        {
            var area = new StreamGeometry();
            using (var g = area.Open())
            {
                g.BeginFigure(new Point(0, h), true, true);
                for (int i = 0; i < values.Length; i++) g.LineTo(new Point(i * step, h - values[i] / max * h), true, true);
                g.LineTo(new Point(w, h), true, true);
            }
            area.Freeze();
            dc.PushOpacity(0.18);
            dc.DrawGeometry(brush, null, area);
            dc.Pop();
        }
        var pen = new Pen(brush, 1.6) { LineJoin = PenLineJoin.Round };
        pen.Freeze();
        dc.DrawGeometry(null, pen, line);
    }
}

/// <summary>Donut chart of <see cref="ChartSlice"/>s.</summary>
public sealed class DonutChart : FrameworkElement
{
    public static readonly DependencyProperty SlicesProperty = DependencyProperty.Register(nameof(Slices), typeof(IReadOnlyList<ChartSlice>), typeof(DonutChart),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty CenterTextProperty = DependencyProperty.Register(nameof(CenterText), typeof(string), typeof(DonutChart),
        new FrameworkPropertyMetadata("", FrameworkPropertyMetadataOptions.AffectsRender));

    public IReadOnlyList<ChartSlice>? Slices { get => (IReadOnlyList<ChartSlice>?)GetValue(SlicesProperty); set => SetValue(SlicesProperty, value); }
    public string CenterText { get => (string)GetValue(CenterTextProperty); set => SetValue(CenterTextProperty, value); }

    protected override void OnRender(DrawingContext dc)
    {
        double size = Math.Min(ActualWidth, ActualHeight);
        if (size < 20) return;
        var c = new Point(ActualWidth / 2, ActualHeight / 2);
        double r = size / 2 - 2, thickness = r * 0.38;
        var slices = Slices ?? [];
        double total = slices.Sum(s => s.Value);
        if (total <= 0)
        {
            var pen = new Pen(ThemeBrushes.Divider(this), thickness);
            dc.DrawEllipse(null, pen, c, r - thickness / 2, r - thickness / 2);
        }
        else
        {
            double angle = -90;
            foreach (var s in slices)
            {
                double sweep = s.Value / total * 360;
                if (sweep <= 0) continue;
                dc.DrawGeometry(s.Brush, null, Arc(c, r, r - thickness, angle, Math.Min(sweep, 359.99)));
                angle += sweep;
            }
        }
        if (!string.IsNullOrEmpty(CenterText))
        {
            var ft = ThemeBrushes.Text(this, CenterText, Math.Max(10, r * 0.22), ThemeBrushes.Foreground(this));
            ft.TextAlignment = TextAlignment.Center;
            dc.DrawText(ft, new Point(c.X, c.Y - ft.Height / 2));
        }
    }

    private static Geometry Arc(Point c, double outer, double inner, double start, double sweep)
    {
        Point P(double r, double a) => new(c.X + r * Math.Cos(a * Math.PI / 180), c.Y + r * Math.Sin(a * Math.PI / 180));
        bool large = sweep > 180;
        var g = new StreamGeometry();
        using (var ctx = g.Open())
        {
            ctx.BeginFigure(P(outer, start), true, true);
            ctx.ArcTo(P(outer, start + sweep), new Size(outer, outer), 0, large, SweepDirection.Clockwise, true, true);
            ctx.LineTo(P(inner, start + sweep), true, true);
            ctx.ArcTo(P(inner, start), new Size(inner, inner), 0, large, SweepDirection.Counterclockwise, true, true);
        }
        g.Freeze();
        return g;
    }
}
