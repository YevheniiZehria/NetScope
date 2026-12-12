using NetScope.Domain;

namespace NetScope.Application;

public interface IDeviceRepository
{
    Task<IReadOnlyList<DiscoveredDevice>> GetAllAsync(CancellationToken ct = default);
    /// <summary>Devices without a MAC address are skipped (MAC is the primary key).</summary>
    Task UpsertAsync(IEnumerable<DiscoveredDevice> devices, CancellationToken ct = default);
    Task DeleteAsync(string mac, CancellationToken ct = default);
}

public interface IAlertRepository
{
    Task<IReadOnlyList<SecurityAlert>> GetRecentAsync(int max, CancellationToken ct = default);
    Task AddAsync(SecurityAlert alert, CancellationToken ct = default);
    Task SetAcknowledgedAsync(Guid id, bool acknowledged, CancellationToken ct = default);
    Task DeleteAsync(Guid id, CancellationToken ct = default);
    Task<int> PruneAsync(DateTimeOffset olderThan, CancellationToken ct = default);
}

public interface ITrafficHistoryRepository
{
    Task AddAsync(TrafficSnapshot rollup, CancellationToken ct = default);
    Task<IReadOnlyList<TrafficSnapshot>> GetRangeAsync(DateTime fromUtc, DateTime toUtc, CancellationToken ct = default);
    Task<int> PruneAsync(DateTime olderThanUtc, CancellationToken ct = default);
}

public interface ICaptureSessionRepository
{
    Task AddOrUpdateAsync(CaptureSession session, CancellationToken ct = default);
    Task<IReadOnlyList<CaptureSession>> GetRecentAsync(int max, CancellationToken ct = default);
}

public sealed record ExportColumn<T>(string Header, Func<T, object?> Value);

public interface IExportService
{
    Task ExportCsvAsync<T>(string path, IEnumerable<T> rows, IReadOnlyList<ExportColumn<T>> columns, CancellationToken ct = default);
    Task ExportJsonAsync<T>(string path, IEnumerable<T> rows, CancellationToken ct = default);
}
