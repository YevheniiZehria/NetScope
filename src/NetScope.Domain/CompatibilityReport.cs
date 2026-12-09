namespace NetScope.Domain;

/// <summary>Result of a single compatibility check. When not OK, explains why, what is needed, the alternative and what stays invisible.</summary>
public sealed record CompatibilityCheck(
    string Name,
    CheckStatus Status,
    string Detail,
    string? Why = null,
    string? Requirement = null,
    string? Alternative = null,
    string? Inaccessible = null);

public sealed record CompatibilityReport(DateTimeOffset GeneratedAt, IReadOnlyList<CompatibilityCheck> Checks)
{
    public bool CanCaptureLocally =>
        Checks.Any(c => c.Name == CheckNames.Npcap && c.Status == CheckStatus.Ok) &&
        Checks.Any(c => c.Name == CheckNames.NpcapService && c.Status == CheckStatus.Ok);

    public string ToText()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"NetScope compatibility report — {GeneratedAt:yyyy-MM-dd HH:mm:ss zzz}");
        sb.AppendLine(new string('=', 60));
        foreach (var c in Checks)
        {
            sb.AppendLine($"[{c.Status}] {c.Name}: {c.Detail}");
            if (c.Why is not null) sb.AppendLine($"    Why: {c.Why}");
            if (c.Requirement is not null) sb.AppendLine($"    Requires: {c.Requirement}");
            if (c.Alternative is not null) sb.AppendLine($"    Alternative: {c.Alternative}");
            if (c.Inaccessible is not null) sb.AppendLine($"    Not visible: {c.Inaccessible}");
        }
        return sb.ToString();
    }
}

public static class CheckNames
{
    public const string Windows = "Windows version";
    public const string Admin = "Administrator permissions";
    public const string Npcap = "Npcap installation";
    public const string NpcapService = "Npcap service";
    public const string WinPcapCompat = "WinPcap API compatibility";
    public const string Interfaces = "Network interfaces";
    public const string Wifi = "Wi-Fi adapter";
    public const string MonitorMode = "Monitor mode";
    public const string Gateway = "Default gateway";
    public const string LocalAddress = "Local IP / subnet";
    public const string Firewall = "Windows Firewall";
    public const string Hotspot = "Mobile Hotspot / ICS";
}
