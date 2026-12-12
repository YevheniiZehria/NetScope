using NetScope.Domain;

namespace NetScope.DeviceDiscovery;

/// <summary>Heuristic device-type and OS guess from vendor, open ports, mDNS/SSDP services, hostname and TTL.</summary>
public static class DeviceFingerprinter
{
    private static readonly string[] PrinterVendors = ["Brother", "Canon", "Epson", "Seiko Epson", "Hewlett", "HP Inc", "Xerox", "Lexmark", "Kyocera", "Ricoh", "Konica"];
    private static readonly string[] MediaVendors = ["Roku", "Sonos", "Vizio", "LG Electronics", "Sony", "Nvidia", "TCL", "Hisense", "Bose"];
    private static readonly string[] NasVendors = ["Synology", "QNAP", "Western Digital", "Buffalo", "Asustor", "Drobo"];
    private static readonly string[] IoTVendors = ["Espressif", "Tuya", "Shelly", "Allterco", "Sonoff", "ITEAD", "Signify", "Philips Lighting", "Nest", "Ring", "iRobot", "Amazon", "Ecobee", "Wyze", "Tapo", "Meross", "Xiaomi", "Raspberry"];
    private static readonly string[] NetworkVendors = ["Ubiquiti", "TP-Link", "Netgear", "Cisco", "MikroTik", "Routerboard", "Aruba", "Juniper", "Zyxel", "D-Link", "AVM", "Linksys", "Huawei", "Fortinet", "Ruckus", "Eero", "Arris", "Technicolor", "Sagemcom"];
    private static readonly string[] PhoneHostHints = ["iphone", "ipad", "android", "galaxy", "pixel", "phone", "oneplus", "redmi", "huawei-"];
    private static readonly string[] ComputerHostHints = ["desktop-", "laptop-", "macbook", "imac", "mac-mini", "pc-", "workstation", "thinkpad"];

    public static (DeviceType Type, string? Os) Guess(DiscoveredDevice d)
    {
        string vendor = d.Vendor ?? "";
        string host = (d.Hostname ?? "").ToLowerInvariant();
        bool HasPort(params int[] ports) => ports.Any(d.OpenPorts.Contains);
        bool HasService(params string[] svcs) => d.Services.Any(s => svcs.Any(x => s.Contains(x, StringComparison.OrdinalIgnoreCase)));
        bool Vendor(string[] list) => list.Any(v => vendor.Contains(v, StringComparison.OrdinalIgnoreCase));
        bool isApple = vendor.Contains("Apple", StringComparison.OrdinalIgnoreCase);
        string? ttlOs = OsFromTtl(d.Ttl);

        if (HasPort(9100, 631, 515) || HasService("_ipp", "_printer", "_pdl-datastream") || Vendor(PrinterVendors))
            return (DeviceType.Printer, null);
        if (HasService("_googlecast", "_airplay", "_raop", "_spotify-connect", "MediaRenderer") || HasPort(8008, 8009) || Vendor(MediaVendors))
            return (DeviceType.MediaDevice, isApple ? "tvOS" : HasService("_googlecast") ? "Google Cast" : null);
        if (Vendor(NasVendors) || HasPort(5000, 5001) && HasPort(445))
            return (DeviceType.Nas, "Linux (NAS)");
        if (isApple)
        {
            if (PhoneHostHints.Any(host.Contains) || HasService("_apple-mobdev2", "_companion-link") && !HasPort(22, 445, 548))
                return (DeviceType.Phone, "iOS / iPadOS");
            if (ComputerHostHints.Any(host.Contains) || HasPort(22, 548, 445) || HasService("_afpovertcp", "_ssh", "_smb"))
                return (DeviceType.Computer, "macOS");
            return (DeviceType.Endpoint, "iOS / macOS");
        }
        if (Vendor(IoTVendors)) return (DeviceType.IoT, "Embedded");
        if (Vendor(NetworkVendors) || d.Ttl is > 128) return (DeviceType.NetworkDevice, "Network OS");
        if (PhoneHostHints.Any(host.Contains)) return (DeviceType.Phone, host.Contains("iphone") || host.Contains("ipad") ? "iOS / iPadOS" : "Android");
        if (HasPort(3389, 135, 139) || HasPort(445) && ttlOs == "Windows") return (DeviceType.Computer, "Windows");
        if (ComputerHostHints.Any(host.Contains)) return (DeviceType.Computer, ttlOs);
        if (HasPort(22) && ttlOs is not null && ttlOs.StartsWith("Linux")) return (DeviceType.Computer, ttlOs);
        return (DeviceType.Endpoint, ttlOs);
    }

    /// <summary>Initial TTL is 64 for Linux/Unix/macOS/iOS/Android, 128 for Windows, 255 for most network gear.</summary>
    public static string? OsFromTtl(int? ttl) => ttl switch
    {
        null or <= 0 => null,
        <= 64 => "Linux / Unix / macOS",
        <= 128 => "Windows",
        _ => "Network OS",
    };
}
