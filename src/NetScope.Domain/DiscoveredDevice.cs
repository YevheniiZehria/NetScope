namespace NetScope.Domain;

/// <summary>A device seen on the local subnet. Mutable so rescans and passive observations can update it in place.</summary>
public sealed class DiscoveredDevice
{
    public required string IpAddress { get; set; }
    public string? MacAddress { get; set; }
    public string? Hostname { get; set; }
    public string Vendor { get; set; } = "Unknown";
    public DeviceType DeviceType { get; set; } = DeviceType.Endpoint;
    public bool IsOnline { get; set; }
    public DateTimeOffset FirstSeen { get; set; } = DateTimeOffset.Now;
    public DateTimeOffset LastSeen { get; set; } = DateTimeOffset.Now;
    public long? ResponseTimeMs { get; set; }

    /// <summary>User-assigned name; shown instead of the hostname when set.</summary>
    public string? CustomName { get; set; }
    public string? Notes { get; set; }
    /// <summary>Heuristic operating system / platform guess, e.g. "Windows", "iOS / macOS".</summary>
    public string? OsGuess { get; set; }
    /// <summary>IP TTL seen in replies (ping or captured traffic).</summary>
    public int? Ttl { get; set; }
    public SortedSet<int> OpenPorts { get; } = [];
    public SortedSet<string> Services { get; } = new(StringComparer.OrdinalIgnoreCase);
    public DiscoverySource Sources { get; set; }

    public long? LatencyMs => ResponseTimeMs;
    public string DisplayName => !string.IsNullOrWhiteSpace(CustomName) ? CustomName! : Hostname ?? IpAddress;
    public string OpenPortsText => string.Join(", ", OpenPorts);
    public string SourcesText => Sources == DiscoverySource.None ? "—" : Sources.ToString();
}
