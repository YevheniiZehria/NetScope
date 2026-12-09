using NetScope.Domain;

namespace NetScope.Application;

public interface INetworkAdapterService
{
    IReadOnlyList<NetworkAdapterInfo> GetAdapters();
}

public interface ISystemDiagnostics
{
    Task<CompatibilityReport> RunAsync(CancellationToken ct = default);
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
}

public interface ISettingsStore
{
    AppSettings Current { get; }
    void Save();
    event EventHandler? Changed;
}
