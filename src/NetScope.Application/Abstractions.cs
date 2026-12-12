using System.Net;
using NetScope.Domain;

namespace NetScope.Application;

public interface INetworkAdapterService
{
    IReadOnlyList<NetworkAdapterInfo> GetAdapters();
}

public interface ISystemDiagnostics
{
    Task<CompatibilityReport> RunAsync(CancellationToken ct = default);
    /// <summary>The most recent report, or null before the first run.</summary>
    CompatibilityReport? LastReport { get; }
}

public sealed class AppSettings
{
    public UiMode Mode { get; set; } = UiMode.Simple;
    public AppTheme Theme { get; set; } = AppTheme.Dark;
    public bool OnboardingCompleted { get; set; }
    public string? SelectedAdapterId { get; set; }
    public int PacketBufferSize { get; set; } = 50_000;
    public int SnapLength { get; set; } = 256;
    public int RetentionDays { get; set; } = 14;
    public long MaxCaptureFileBytes { get; set; } = 100L * 1024 * 1024;
    public long MaxStorageBytes { get; set; } = 2L * 1024 * 1024 * 1024;

    // Capture
    public bool Promiscuous { get; set; }
    public string DefaultBpfFilter { get; set; } = "";
    public bool AutoStartCapture { get; set; }
    public bool RecordToFile { get; set; }

    // Discovery
    public bool ActiveScanTcpProbe { get; set; } = true;
    public List<int> TcpProbePorts { get; set; } = [22, 80, 443, 445, 3389, 8080];

    // Security rules
    public bool RuleArpSpoof { get; set; } = true;
    public bool RulePortScan { get; set; } = true;
    public bool RuleNewDevice { get; set; } = true;
    public bool RuleCleartext { get; set; } = true;
    public bool RuleDnsTunnel { get; set; } = true;
    public int PortScanThreshold { get; set; } = 20;
    public int PortScanWindowSeconds { get; set; } = 10;
    public int SynFloodThreshold { get; set; } = 200;
    public int DnsLabelMaxLength { get; set; } = 40;
    public double DnsEntropyThreshold { get; set; } = 3.8;
    public int DnsTxtPerMinuteThreshold { get; set; } = 30;
}

public interface ISettingsStore
{
    AppSettings Current { get; }
    void Save();
    event EventHandler? Changed;
}

/// <summary>A single fact about a device, from an active probe or a passively observed packet.</summary>
public sealed record DeviceObservation(string Ip, DiscoverySource Source)
{
    public string? Mac { get; init; }
    public string? Hostname { get; init; }
    public int? Ttl { get; init; }
    public long? LatencyMs { get; init; }
    public IReadOnlyList<int> OpenPorts { get; init; } = [];
    public IReadOnlyList<string> Services { get; init; } = [];
    /// <summary>True when the observation proves the host is up right now.</summary>
    public bool Online { get; init; } = true;
}

public interface IDeviceDiscoveryService
{
    /// <summary>Raised (on a worker thread) each time a device is found or updated.</summary>
    event EventHandler<DiscoveredDevice>? DeviceDiscovered;
    /// <summary>Raised the first time a MAC address that was not previously known appears.</summary>
    event EventHandler<DiscoveredDevice>? NewDeviceDetected;
    IReadOnlyCollection<DiscoveredDevice> Devices { get; }
    Task<IReadOnlyList<DiscoveredDevice>> ScanSubnetAsync(NetworkAdapterInfo adapter, IProgress<double>? progress, CancellationToken ct = default);
    /// <summary>Rescans the last scanned adapter; devices no longer responding are marked offline.</summary>
    Task RefreshAsync(IProgress<double>? progress, CancellationToken ct = default);
    /// <summary>Merges a passive or active observation into the device list.</summary>
    void Observe(DeviceObservation observation);
    /// <summary>Seeds the list with devices loaded from storage (marked offline, never "new").</summary>
    void ImportKnown(IEnumerable<DiscoveredDevice> devices);
    void SetUserInfo(DiscoveredDevice device, string? customName, string? notes);
}

public interface IOuiLookup
{
    /// <summary>Vendor for a MAC, "Randomized (private)" for locally administered addresses, null when unknown.</summary>
    string? Lookup(string? mac);
    int EntryCount { get; }
    string SourceDescription { get; }
    /// <summary>Downloads the current IEEE registry and replaces the in-memory table. Returns the entry count.</summary>
    Task<int> UpdateAsync(CancellationToken ct = default);
}

public interface IProcessResolver
{
    (string Name, string? Path) Resolve(int processId);
}

public interface IConnectionTable
{
    IReadOnlyList<NetworkConnectionInfo> GetConnections();
    /// <summary>Closes an IPv4 TCP connection (requires administrator rights).</summary>
    bool TryClose(NetworkConnectionInfo connection, out string? error);
}

public interface IWhoisClient
{
    /// <summary>RDAP lookup of the network that owns <paramref name="address"/>; returns readable text.</summary>
    Task<string> LookupAsync(IPAddress address, CancellationToken ct = default);
}
