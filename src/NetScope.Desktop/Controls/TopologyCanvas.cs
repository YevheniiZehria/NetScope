using System.Collections;
using System.Collections.Specialized;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using NetScope.Domain;

namespace NetScope.Desktop.Controls;

/// <summary>Radial LAN map: the gateway in the centre, this computer next to it, every other device on rings around it.</summary>
public sealed class TopologyCanvas : FrameworkElement
{
    public static readonly DependencyProperty DevicesProperty = DependencyProperty.Register(nameof(Devices), typeof(IEnumerable), typeof(TopologyCanvas),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender, OnDevicesChanged));
    public static readonly DependencyProperty VersionProperty = DependencyProperty.Register(nameof(Version), typeof(int), typeof(TopologyCanvas),
        new FrameworkPropertyMetadata(0, FrameworkPropertyMetadataOptions.AffectsRender));
    public static readonly DependencyProperty SelectedDeviceProperty = DependencyProperty.Register(nameof(SelectedDevice), typeof(DiscoveredDevice), typeof(TopologyCanvas),
        new FrameworkPropertyMetadata(null, FrameworkPropertyMetadataOptions.AffectsRender | FrameworkPropertyMetadataOptions.BindsTwoWayByDefault));

    public IEnumerable? Devices { get => (IEnumerable?)GetValue(DevicesProperty); set => SetValue(DevicesProperty, value); }
    public int Version { get => (int)GetValue(VersionProperty); set => SetValue(VersionProperty, value); }
    public DiscoveredDevice? SelectedDevice { get => (DiscoveredDevice?)GetValue(SelectedDeviceProperty); set => SetValue(SelectedDeviceProperty, value); }

    private readonly List<(Rect Bounds, DiscoveredDevice Device)> _hits = [];

    private static void OnDevicesChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        var c = (TopologyCanvas)d;
        if (e.OldValue is INotifyCollectionChanged o) o.CollectionChanged -= c.OnCollectionChanged;
        if (e.NewValue is INotifyCollectionChanged n) n.CollectionChanged += c.OnCollectionChanged;
    }

    private void OnCollectionChanged(object? sender, NotifyCollectionChangedEventArgs e) => InvalidateVisual();

    protected override void OnRender(DrawingContext dc)
    {
        _hits.Clear();
        double w = ActualWidth, h = ActualHeight;
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h));
        var all = Devices?.OfType<DiscoveredDevice>().ToList() ?? [];
        var fg = ThemeBrushes.Foreground(this);
        if (all.Count == 0)
        {
            var t = ThemeBrushes.Text(this, "No devices yet. Scan the network or start a capture to discover devices.", 14, fg);
            t.TextAlignment = TextAlignment.Center;
            dc.DrawText(t, new Point(w / 2, h / 2 - 10));
            return;
        }
        var center = new Point(w / 2, h / 2);
        var gateway = all.FirstOrDefault(d => d.DeviceType == DeviceType.Gateway);
        var rest = all.Where(d => !ReferenceEquals(d, gateway))
            .OrderBy(d => d.DeviceType == DeviceType.LocalHost ? 0 : 1).ThenBy(d => NetScope.DeviceDiscovery.DeviceFilter.IpKey(d.IpAddress)).ToList();

        var positions = new List<(DiscoveredDevice D, Point P)>();
        double maxR = Math.Min(w, h) / 2 - 46;
        int ringCapacity = 10, placed = 0, ring = 0;
        while (placed < rest.Count && maxR > 40)
        {
            ring++;
            int cap = ringCapacity * ring;
            int count = Math.Min(cap, rest.Count - placed);
            double r = maxR * ring / Math.Max(1, (int)Math.Ceiling(Rings(rest.Count, ringCapacity)));
            for (int i = 0; i < count; i++)
            {
                double a = 2 * Math.PI * i / count - Math.PI / 2 + ring * 0.3;
                positions.Add((rest[placed + i], new Point(center.X + r * Math.Cos(a), center.Y + r * Math.Sin(a))));
            }
            placed += count;
        }

        var linePen = new Pen(ThemeBrushes.Divider(this), 1.2);
        linePen.Freeze();
        foreach (var (_, p) in positions) dc.DrawLine(linePen, center, p);

        if (gateway is not null) DrawNode(dc, gateway, center, 26, fg);
        else
        {
            dc.DrawEllipse(null, linePen, center, 18, 18);
            var t = ThemeBrushes.Text(this, "LAN", 11, fg);
            dc.DrawText(t, new Point(center.X - t.Width / 2, center.Y - t.Height / 2));
        }
        foreach (var (d, p) in positions) DrawNode(dc, d, p, d.DeviceType == DeviceType.LocalHost ? 20 : 16, fg);
    }

    private static double Rings(int n, int cap)
    {
        int rings = 0, placed = 0;
        while (placed < n) { rings++; placed += cap * rings; }
        return rings;
    }

    private void DrawNode(DrawingContext dc, DiscoveredDevice d, Point p, double r, Brush fg)
    {
        var color = Color(d.DeviceType);
        var fill = new SolidColorBrush(color) { Opacity = d.IsOnline ? 0.9 : 0.25 };
        fill.Freeze();
        bool selected = ReferenceEquals(d, SelectedDevice);
        var pen = new Pen(selected ? fg : new SolidColorBrush(color), selected ? 3 : 1.5);
        pen.Freeze();
        dc.DrawEllipse(fill, pen, p, r, r);
        var icon = ThemeBrushes.Text(this, Abbrev(d.DeviceType), r * 0.62, Brushes.White);
        icon.SetFontWeight(FontWeights.SemiBold);
        dc.DrawText(icon, new Point(p.X - icon.Width / 2, p.Y - icon.Height / 2));

        var label = ThemeBrushes.Text(this, Trim(d.DisplayName), 11, fg);
        label.TextAlignment = TextAlignment.Center;
        label.SetFontWeight(FontWeights.SemiBold);
        dc.PushOpacity(d.IsOnline ? 1 : 0.55);
        dc.DrawText(label, new Point(p.X, p.Y + r + 2));
        if (d.DisplayName != d.IpAddress)
        {
            var ip = ThemeBrushes.Text(this, d.IpAddress, 10, fg);
            ip.TextAlignment = TextAlignment.Center;
            dc.PushOpacity(0.7);
            dc.DrawText(ip, new Point(p.X, p.Y + r + 2 + label.Height));
            dc.Pop();
        }
        dc.Pop();
        _hits.Add((new Rect(p.X - r - 4, p.Y - r - 4, 2 * r + 8, 2 * r + 30), d));
    }

    private static string Trim(string s) => s.Length > 22 ? s[..20] + "…" : s;

    private static string Abbrev(DeviceType t) => t switch
    {
        DeviceType.Gateway => "GW", DeviceType.LocalHost => "ME", DeviceType.Computer => "PC", DeviceType.Phone => "PH", DeviceType.Printer => "PR",
        DeviceType.MediaDevice => "TV", DeviceType.IoT => "IoT", DeviceType.Nas => "NAS", DeviceType.NetworkDevice => "NET", _ => "?",
    };

    private static Color Color(DeviceType t) => t switch
    {
        DeviceType.Gateway => Colors.SeaGreen, DeviceType.LocalHost => Colors.Teal, DeviceType.Computer => Colors.SteelBlue,
        DeviceType.Phone => Colors.MediumPurple, DeviceType.Printer => Colors.SandyBrown, DeviceType.MediaDevice => Colors.IndianRed,
        DeviceType.IoT => Colors.Goldenrod, DeviceType.Nas => Colors.SlateBlue, DeviceType.NetworkDevice => Colors.DarkCyan, _ => Colors.SlateGray,
    };

    protected override void OnMouseLeftButtonDown(MouseButtonEventArgs e)
    {
        base.OnMouseLeftButtonDown(e);
        var p = e.GetPosition(this);
        for (int i = _hits.Count - 1; i >= 0; i--)
            if (_hits[i].Bounds.Contains(p)) { SelectedDevice = _hits[i].Device; return; }
    }
}
