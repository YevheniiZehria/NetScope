using Microsoft.Extensions.Logging;
using NetScope.Application;
using NetScope.DeviceDiscovery;
using NetScope.Domain;

namespace NetScope.Desktop.Services;

/// <summary>
/// Wires the engines together at startup (pipeline observers, new-device alerts), restores devices and alerts from SQLite,
/// prunes old history and persists device changes (debounced). Database problems are logged and never stop the app.
/// </summary>
public sealed class StartupCoordinator : IDisposable
{
    private static readonly TimeSpan SaveDelay = TimeSpan.FromSeconds(2);
    private readonly IPacketPipeline _pipeline;
    private readonly ITrafficAnalytics _analytics;
    private readonly ISecurityEngine _security;
    private readonly PassiveDiscoveryObserver _passive;
    private readonly IDeviceDiscoveryService _discovery;
    private readonly IDeviceRepository _devices;
    private readonly IAlertRepository _alerts;
    private readonly ITrafficHistoryRepository _history;
    private readonly ISettingsStore _settings;
    private readonly ILogger<StartupCoordinator> _log;
    private readonly Timer _saveTimer;
    private int _wired;

    public StartupCoordinator(IPacketPipeline pipeline, ITrafficAnalytics analytics, ISecurityEngine security, PassiveDiscoveryObserver passive,
        IDeviceDiscoveryService discovery, IDeviceRepository devices, IAlertRepository alerts, ITrafficHistoryRepository history,
        ISettingsStore settings, ILogger<StartupCoordinator> log)
    {
        _pipeline = pipeline;
        _analytics = analytics;
        _security = security;
        _passive = passive;
        _discovery = discovery;
        _devices = devices;
        _alerts = alerts;
        _history = history;
        _settings = settings;
        _log = log;
        _saveTimer = new Timer(_ => _ = SaveDevicesAsync(), null, Timeout.Infinite, Timeout.Infinite);
    }

    /// <summary>Set when the database could not be opened; persistence is then disabled for this session.</summary>
    public string? DatabaseError { get; private set; }

    public async Task InitializeAsync()
    {
        if (Interlocked.Exchange(ref _wired, 1) == 0)
        {
            _pipeline.AddObserver(_analytics);
            _pipeline.AddObserver(_security);
            _pipeline.AddObserver(_passive);
            _discovery.NewDeviceDetected += (_, d) => _security.OnNewDevice(d);
            _discovery.DeviceDiscovered += (_, _) => _saveTimer.Change(SaveDelay, Timeout.InfiniteTimeSpan);
        }
        try
        {
            var known = await _devices.GetAllAsync().ConfigureAwait(false);
            _discovery.ImportKnown(known);
            _security.Load(await _alerts.GetRecentAsync(1000).ConfigureAwait(false));
            int days = Math.Max(1, _settings.Current.RetentionDays);
            await _history.PruneAsync(DateTime.UtcNow.AddDays(-days)).ConfigureAwait(false);
            await _alerts.PruneAsync(DateTimeOffset.Now.AddDays(-Math.Max(days, 90))).ConfigureAwait(false);
            _log.LogInformation("Restored {Devices} devices from the database", known.Count);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            DatabaseError = ex.Message;
            _log.LogError(ex, "Database unavailable; continuing without stored history");
        }
    }

    public async Task SaveDevicesAsync()
    {
        if (DatabaseError is not null) return;
        try { await _devices.UpsertAsync(_discovery.Devices.ToList()).ConfigureAwait(false); }
        catch (InvalidOperationException ex) { _log.LogDebug(ex, "Device list changed during save; will retry"); _saveTimer.Change(SaveDelay, Timeout.InfiniteTimeSpan); }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException) { _log.LogWarning(ex, "Could not save devices"); }
    }

    public void Dispose()
    {
        _saveTimer.Dispose();
        SaveDevicesAsync().Wait(TimeSpan.FromSeconds(3));
    }
}
