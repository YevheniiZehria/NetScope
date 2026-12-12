using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace NetScope.Desktop.Controls;

/// <summary>Offset / hex / ASCII dump with a highlighted byte range. Clicking a byte sets <see cref="ClickedOffset"/>.</summary>
public sealed class HexViewer : FrameworkElement
{
    private const int BytesPerLine = 16;
    private const double FontSize = 12.5;

    public static readonly DependencyProperty DataProperty = DependencyProperty.Register(nameof(Data), typeof(byte[]), typeof(HexViewer),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsMeasure | FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty SelectionStartProperty = DependencyProperty.Register(nameof(SelectionStart), typeof(int), typeof(HexViewer),
        new FrameworkPropertyMetadata(-1, FrameworkPropertyMetadataOptions.AffectsRender, OnSelectionChanged));
    public static readonly DependencyProperty SelectionLengthProperty = DependencyProperty.Register(nameof(SelectionLength), typeof(int), typeof(HexViewer),
        new FrameworkPropertyMetadata(0, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty ClickedOffsetProperty = DependencyProperty.Register(nameof(ClickedOffset), typeof(int), typeof(HexViewer),
        new FrameworkPropertyMetadata(-1, FrameworkPropertyMetadataOptions.BindsTwoWayByDefault));

    public byte[]? Data { get => (byte[]?)GetValue(DataProperty); set => SetValue(DataProperty, value); }
    public int SelectionStart { get => (int)GetValue(SelectionStartProperty); set => SetValue(SelectionStartProperty, value); }
    public int SelectionLength { get => (int)GetValue(SelectionLengthProperty); set => SetValue(SelectionLengthProperty, value); }
    public int ClickedOffset { get => (int)GetValue(ClickedOffsetProperty); set => SetValue(ClickedOffsetProperty, value); }

    private double _charW = 7.5, _lineH = 17;
    private const int HexCol = 6, AsciiCol = 6 + BytesPerLine * 3 + 2;

    public HexViewer()
    {
        Focusable = true;
        Cursor = Cursors.IBeam;
    }

    private void MeasureFont()
    {
        var ft = ThemeBrushes.Text(this, "0", FontSize, Brushes.Black, ThemeBrushes.Mono);
        _charW = ft.WidthIncludingTrailingWhitespace;
        _lineH = Math.Ceiling(ft.Height + 2);
    }

    protected override Size MeasureOverride(Size availableSize)
    {
        MeasureFont();
        int lines = Data is null ? 0 : (Data.Length + BytesPerLine - 1) / BytesPerLine;
        return new Size((AsciiCol + BytesPerLine + 1) * _charW, Math.Max(lines, 1) * _lineH + 4);
    }

    protected override void OnRender(DrawingContext dc)
    {
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(RenderSize));
        var data = Data;
        if (data is null || data.Length == 0) return;
        var fg = ThemeBrushes.Foreground(this);
        var dim = fg.Clone();
        dim.Opacity = 0.55;
        dim.Freeze();
        var hi = (TryFindResource("MaterialDesign.Brush.Primary") as Brush ?? Brushes.Teal).Clone();
        hi.Opacity = 0.45;
        hi.Freeze();

        int selStart = SelectionStart, selEnd = SelectionStart + Math.Max(SelectionLength, SelectionStart >= 0 ? 1 : 0);
        int lines = (data.Length + BytesPerLine - 1) / BytesPerLine;
        var sb = new System.Text.StringBuilder();
        for (int line = 0; line < lines; line++)
        {
            double y = 2 + line * _lineH;
            int off = line * BytesPerLine;
            int n = Math.Min(BytesPerLine, data.Length - off);
            for (int i = 0; i < n; i++)
            {
                int b = off + i;
                if (b < selStart || b >= selEnd) continue;
                double hx = (HexCol + i * 3 + (i >= 8 ? 1 : 0)) * _charW;
                dc.DrawRectangle(hi, null, new Rect(hx - 1, y, _charW * 2 + 2, _lineH));
                dc.DrawRectangle(hi, null, new Rect((AsciiCol + i) * _charW, y, _charW, _lineH));
            }
            dc.DrawText(ThemeBrushes.Text(this, off.ToString("X4"), FontSize, dim, ThemeBrushes.Mono), new Point(0, y));
            sb.Clear();
            for (int i = 0; i < BytesPerLine; i++)
            {
                if (i == 8) sb.Append(' ');
                sb.Append(i < n ? data[off + i].ToString("X2") : "  ").Append(' ');
            }
            dc.DrawText(ThemeBrushes.Text(this, sb.ToString(), FontSize, fg, ThemeBrushes.Mono), new Point(HexCol * _charW, y));
            sb.Clear();
            for (int i = 0; i < n; i++) { byte c = data[off + i]; sb.Append(c is >= 0x20 and < 0x7F ? (char)c : '·'); }
            dc.DrawText(ThemeBrushes.Text(this, sb.ToString(), FontSize, fg, ThemeBrushes.Mono), new Point(AsciiCol * _charW, y));
        }
    }

    protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonDown(e);
        Focus();
        if (Data is null) return;
        var p = e.GetPosition(this);
        int line = (int)((p.Y - 2) / _lineH);
        int col = (int)(p.X / _charW);
        int idx;
        if (col >= AsciiCol && col < AsciiCol + BytesPerLine) idx = col - AsciiCol;
        else if (col >= HexCol && col < AsciiCol - 2)
        {
            int c = col - HexCol;
            if (c >= 8 * 3 + 1) c -= 1;
            idx = Math.Min(BytesPerLine - 1, c / 3);
        }
        else return;
        int offset = line * BytesPerLine + idx;
        if (offset >= 0 && offset < Data.Length) ClickedOffset = offset;
    }

    private static void OnSelectionChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is HexViewer hv && e.NewValue is int start and >= 0) hv.BringIntoView(new Rect(0, start / BytesPerLine * hv._lineH, 10, hv._lineH * 2));
    }
}
