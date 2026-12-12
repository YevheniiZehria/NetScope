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
    /// <summary>Collapsed for null/empty; ConverterParameter "inverse" shows the element only when the value is missing.</summary>
    public object Convert(object? value, Type t, object p, CultureInfo c) =>
        (value is null || (value is string s && s.Length == 0)) != (p as string == "inverse") ? Visibility.Collapsed : Visibility.Visible;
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

public sealed class SeverityToBrushConverter : IValueConverter
{
    private static readonly Dictionary<Severity, Brush> Map = new()
    {
        [Severity.Informational] = F(0x78, 0x90, 0x9C), [Severity.Low] = F(0x42, 0xA5, 0xF5), [Severity.Medium] = F(0xE8, 0xA3, 0x17),
        [Severity.High] = F(0xEF, 0x6C, 0x00), [Severity.Critical] = F(0xE0, 0x3E, 0x3E),
    };
    private static Brush F(byte r, byte g, byte b) { var x = new SolidColorBrush(Color.FromRgb(r, g, b)); x.Freeze(); return x; }
    public object Convert(object value, Type t, object p, CultureInfo c) => value is Severity s ? Map[s] : Map[Severity.Informational];
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

/// <summary>Subtle row tint per protocol (Wireshark-style colouring).</summary>
public sealed class ProtocolToBrushConverter : IValueConverter
{
    private static Brush F(uint argb) { var b = new SolidColorBrush(Color.FromArgb((byte)(argb >> 24), (byte)(argb >> 16), (byte)(argb >> 8), (byte)argb)); b.Freeze(); return b; }
    private static readonly Brush Arp = F(0x30FAF078), Dns = F(0x3042A5F5), Tls = F(0x30AB47BC), Http = F(0x3066BB6A), Icmp = F(0x30FFA726),
        Udp = F(0x2026C6DA), Tcp = F(0x14B0BEC5), Dhcp = F(0x30FFEE58), Bad = F(0x50EF5350), Cleartext = F(0x50FF7043);

    public object Convert(object value, Type t, object p, CultureInfo c)
    {
        if (value is PacketRecord pr)
        {
            if (pr.Details.Malformed) return Bad;
            if (pr.Details.CleartextCredentialProtocol is not null) return Cleartext;
            if (pr.Details.TcpFlags.HasFlag(TcpFlags.Rst)) return Bad;
            value = pr.TopProtocol;
        }
        return value switch
        {
            ProtocolKind.Arp => Arp,
            ProtocolKind.Dns or ProtocolKind.Mdns or ProtocolKind.Llmnr or ProtocolKind.NetBios => Dns,
            ProtocolKind.Tls or ProtocolKind.Quic or ProtocolKind.Ssh => Tls,
            ProtocolKind.Http or ProtocolKind.Ssdp => Http,
            ProtocolKind.Icmp or ProtocolKind.IcmpV6 => Icmp,
            ProtocolKind.Dhcp => Dhcp,
            ProtocolKind.Ftp or ProtocolKind.Telnet => Cleartext,
            ProtocolKind.Udp or ProtocolKind.Ntp => Udp,
            ProtocolKind.Tcp or ProtocolKind.Smb or ProtocolKind.Rdp => Tcp,
            _ => Brushes.Transparent,
        };
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class BytesConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        long l => ByteFormat.Bytes(l), int i => ByteFormat.Bytes(i), double d => ByteFormat.Bytes(d), _ => "—",
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class DeviceTypeToIconConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        DeviceType.Gateway => PackIconKind.Router, DeviceType.LocalHost => PackIconKind.Monitor, DeviceType.Computer => PackIconKind.Laptop,
        DeviceType.Phone => PackIconKind.Cellphone, DeviceType.Printer => PackIconKind.Printer, DeviceType.MediaDevice => PackIconKind.Television,
        DeviceType.IoT => PackIconKind.Lightbulb, DeviceType.Nas => PackIconKind.Nas, DeviceType.NetworkDevice => PackIconKind.AccessPoint,
        _ => PackIconKind.Devices,
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

public sealed class DeviceTypeToTextConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value switch
    {
        DeviceType.Gateway => "Router / gateway", DeviceType.LocalHost => "This computer", DeviceType.Computer => "Computer",
        DeviceType.Phone => "Phone / tablet", DeviceType.Printer => "Printer", DeviceType.MediaDevice => "TV / media",
        DeviceType.IoT => "Smart home / IoT", DeviceType.Nas => "NAS / storage", DeviceType.NetworkDevice => "Network equipment", _ => "Device",
    };
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}

/// <summary>Executable path → small icon, cached. Null or unreadable paths yield null.</summary>
public sealed class ProcessIconConverter : IValueConverter
{
    private static readonly Dictionary<string, ImageSource?> Cache = new(StringComparer.OrdinalIgnoreCase);

    public object? Convert(object? value, Type t, object p, CultureInfo c)
    {
        if (value is not string path || path.Length == 0) return null;
        if (Cache.TryGetValue(path, out var img)) return img;
        img = null;
        var info = new ShFileInfo();
        if (SHGetFileInfo(path, 0, ref info, (uint)System.Runtime.InteropServices.Marshal.SizeOf<ShFileInfo>(), ShgfiIcon | ShgfiSmallIcon) != IntPtr.Zero && info.hIcon != IntPtr.Zero)
        {
            try
            {
                var src = System.Windows.Interop.Imaging.CreateBitmapSourceFromHIcon(info.hIcon, Int32Rect.Empty, System.Windows.Media.Imaging.BitmapSizeOptions.FromEmptyOptions());
                src.Freeze();
                img = src;
            }
            finally { DestroyIcon(info.hIcon); }
        }
        Cache[path] = img;
        return img;
    }
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();

    private const uint ShgfiIcon = 0x100, ShgfiSmallIcon = 0x1;

    [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private struct ShFileInfo
    {
        public IntPtr hIcon;
        public int iIcon;
        public uint dwAttributes;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 260)] public string szDisplayName;
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 80)] public string szTypeName;
    }

    [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern IntPtr SHGetFileInfo(string path, uint attributes, ref ShFileInfo info, uint size, uint flags);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr icon);
}

/// <summary>True when the bound enum equals the converter parameter (for radio buttons).</summary>
public sealed class EnumEqualsConverter : IValueConverter
{
    public object Convert(object value, Type t, object p, CultureInfo c) => value?.ToString() == p?.ToString();
    public object ConvertBack(object value, Type t, object p, CultureInfo c) =>
        value is true && p is string s ? Enum.Parse(t, s) : Binding.DoNothing;
}

public sealed class CountToVisibilityConverter : IValueConverter
{
    /// <summary>Visible when the count is positive; ConverterParameter "inverse" flips it (for empty-state messages).</summary>
    public object Convert(object value, Type t, object p, CultureInfo c) =>
        (value is int n && n > 0) != (p as string == "inverse") ? Visibility.Visible : Visibility.Collapsed;
    public object ConvertBack(object value, Type t, object p, CultureInfo c) => throw new NotSupportedException();
}
