using System.Text;
using NetScope.Domain;

namespace NetScope.DeviceDiscovery;

public static class DeviceClassifier
{
    /// <summary>Formats the first <paramref name="length"/> bytes as AA:BB:..; null when empty or all-zero.</summary>
    public static string? FormatMac(byte[] bytes, int length)
    {
        length = Math.Min(length, bytes.Length);
        if (length <= 0 || bytes.Take(length).All(b => b == 0)) return null;
        return string.Join(":", bytes.Take(length).Select(b => b.ToString("X2")));
    }

    /// <summary>Normalises "aa-bb-cc-dd-ee-ff", "aabb.ccdd.eeff" or "AABBCCDDEEFF" to "AA:BB:CC:DD:EE:FF"; null if invalid.</summary>
    public static string? NormalizeMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = new StringBuilder();
        foreach (var c in mac)
        {
            if (Uri.IsHexDigit(c)) hex.Append(char.ToUpperInvariant(c));
            else if (c is not (':' or '-' or '.' or ' ')) return null;
        }
        if (hex.Length != 12) return null;
        return string.Join(":", Enumerable.Range(0, 6).Select(i => hex.ToString(i * 2, 2)));
    }

    public static DeviceType Classify(string ip, NetworkAdapterInfo adapter)
    {
        if (adapter.IPv4Addresses.Contains(ip)) return DeviceType.LocalHost;
        if (adapter.Gateways.Contains(ip)) return DeviceType.Gateway;
        return DeviceType.Endpoint;
    }
}
