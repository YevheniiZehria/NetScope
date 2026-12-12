namespace NetScope.Domain;

/// <summary>A device seen on the local subnet during discovery. Mutable so rescans can update it in place.</summary>
public sealed class DiscoveredDevice
{
    public required string IpAddress { get; init; }
    public string? MacAddress { get; set; }
    public string? Hostname { get; set; }
    public string Vendor { get; set; } = "Unknown";
    public DeviceType DeviceType { get; set; } = DeviceType.Endpoint;
    public bool IsOnline { get; set; }
    public DateTimeOffset FirstSeen { get; init; } = DateTimeOffset.Now;
    public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.Now;
    public long? ResponseTimeMs { get; set; }
}
