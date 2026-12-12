using Dapper;
using Microsoft.Data.Sqlite;

namespace NetScope.Persistence;

/// <summary>Opens pooled connections to the NetScope SQLite database and creates the schema on first use.</summary>
public sealed class SqliteDb
{
    private const int SchemaVersion = 1;
    private readonly string _connectionString;
    private readonly SemaphoreSlim _init = new(1, 1);
    private volatile bool _initialized;

    public SqliteDb(string path)
    {
        Path = path;
        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(path))!);
        _connectionString = new SqliteConnectionStringBuilder { DataSource = path, Pooling = true, Cache = SqliteCacheMode.Private }.ToString();
    }

    public string Path { get; }

    public async Task<SqliteConnection> OpenAsync(CancellationToken ct = default)
    {
        var c = new SqliteConnection(_connectionString);
        await c.OpenAsync(ct).ConfigureAwait(false);
        if (!_initialized) await InitializeAsync(c, ct).ConfigureAwait(false);
        return c;
    }

    private async Task InitializeAsync(SqliteConnection c, CancellationToken ct)
    {
        await _init.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_initialized) return;
            await c.ExecuteAsync(Schema).ConfigureAwait(false);
            await c.ExecuteAsync("INSERT OR IGNORE INTO SchemaInfo(Version) VALUES (@v)", new { v = SchemaVersion }).ConfigureAwait(false);
            _initialized = true;
        }
        finally { _init.Release(); }
    }

    private const string Schema = """
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        CREATE TABLE IF NOT EXISTS SchemaInfo (Version INTEGER PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS Devices (
            Mac TEXT PRIMARY KEY, Ip TEXT NOT NULL, Hostname TEXT, Vendor TEXT, CustomName TEXT, Notes TEXT,
            DeviceType INTEGER NOT NULL, OsGuess TEXT, Ttl INTEGER, OpenPorts TEXT, Services TEXT, Sources INTEGER NOT NULL,
            FirstSeen INTEGER NOT NULL, LastSeen INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS SecurityAlerts (
            Id TEXT PRIMARY KEY, Timestamp INTEGER NOT NULL, Severity INTEGER NOT NULL, RuleId TEXT NOT NULL, Title TEXT NOT NULL,
            Description TEXT NOT NULL, SourceIp TEXT, SourceMac TEXT, Evidence TEXT, Acknowledged INTEGER NOT NULL);
        CREATE INDEX IF NOT EXISTS IX_SecurityAlerts_Timestamp ON SecurityAlerts(Timestamp);
        CREATE TABLE IF NOT EXISTS TrafficRollups (
            Timestamp INTEGER PRIMARY KEY, SpanSeconds REAL NOT NULL, BytesIn INTEGER NOT NULL, BytesOut INTEGER NOT NULL,
            BytesOther INTEGER NOT NULL, PacketsIn INTEGER NOT NULL, PacketsOut INTEGER NOT NULL, PacketsOther INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS CaptureSessions (
            Id TEXT PRIMARY KEY, Started INTEGER NOT NULL, Ended INTEGER, Provider TEXT NOT NULL, Source TEXT NOT NULL,
            FilePath TEXT, Packets INTEGER NOT NULL, Bytes INTEGER NOT NULL);
        """;

    internal static long ToUnixMs(DateTimeOffset t) => t.ToUnixTimeMilliseconds();
    internal static DateTimeOffset FromUnixMs(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime();
}
