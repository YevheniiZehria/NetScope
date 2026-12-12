namespace NetScope.Domain;

public sealed class SecurityAlert
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public DateTimeOffset Timestamp { get; init; } = DateTimeOffset.Now;
    public Severity Severity { get; init; }
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required string Description { get; init; }
    public string? SourceIp { get; init; }
    public string? SourceMac { get; init; }
    /// <summary>Numbers of the packets that triggered the alert (may have left the ring buffer).</summary>
    public IReadOnlyList<long> EvidencePackets { get; init; } = [];
    public bool IsAcknowledged { get; set; }

    public string SeverityText => Severity == Severity.Informational ? "Info" : Severity.ToString();
}

public static class SecurityRuleIds
{
    public const string ArpSpoof = "arp-spoof";
    public const string PortScan = "port-scan";
    public const string SynFlood = "syn-flood";
    public const string NewDevice = "new-device";
    public const string Cleartext = "cleartext";
    public const string DnsTunnel = "dns-tunnel";
}
