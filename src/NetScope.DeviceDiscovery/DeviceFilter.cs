using System.Net;
using NetScope.Domain;

namespace NetScope.DeviceDiscovery;

public static class DeviceFilter
{
    /// <summary>Case-insensitive substring match on IP, names, MAC, vendor, OS and type. Empty filter matches all.</summary>
    public static bool Matches(DiscoveredDevice d, string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return true;
        text = text.Trim();
        return Has(d.IpAddress) || Has(d.Hostname) || Has(d.CustomName) || Has(d.MacAddress) || Has(d.Vendor)
               || Has(d.OsGuess) || Has(d.DeviceType.ToString()) || Has(d.Notes);
        bool Has(string? s) => s?.Contains(text, StringComparison.OrdinalIgnoreCase) == true;
    }

    /// <summary>Gateway first, then this computer, then by numeric IP.</summary>
    public static IEnumerable<DiscoveredDevice> Sort(IEnumerable<DiscoveredDevice> devices) =>
        devices.OrderBy(d => d.DeviceType switch { DeviceType.Gateway => 0, DeviceType.LocalHost => 1, _ => 2 })
               .ThenBy(d => IpKey(d.IpAddress));

    public static uint IpKey(string ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return uint.MaxValue;
        var b = a.GetAddressBytes();
        return b.Length == 4 ? (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]) : uint.MaxValue;
    }
}
