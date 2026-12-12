using Dapper;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Persistence;

public sealed class SqliteDeviceRepository(SqliteDb db) : IDeviceRepository
{
    private sealed class Row
    {
        public string Mac { get; set; } = "";
        public string Ip { get; set; } = "";
        public string? Hostname { get; set; }
        public string? Vendor { get; set; }
        public string? CustomName { get; set; }
        public string? Notes { get; set; }
        public long DeviceType { get; set; }
        public string? OsGuess { get; set; }
        public long? Ttl { get; set; }
        public string? OpenPorts { get; set; }
        public string? Services { get; set; }
        public long Sources { get; set; }
        public long FirstSeen { get; set; }
        public long LastSeen { get; set; }
    }

    public async Task<IReadOnlyList<DiscoveredDevice>> GetAllAsync(CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        var rows = await c.QueryAsync<Row>(new CommandDefinition("SELECT * FROM Devices", cancellationToken: ct)).ConfigureAwait(false);
        return rows.Select(r =>
        {
            var d = new DiscoveredDevice
            {
                IpAddress = r.Ip, MacAddress = r.Mac, Hostname = r.Hostname, Vendor = r.Vendor ?? "Unknown",
                CustomName = r.CustomName, Notes = r.Notes, DeviceType = (DeviceType)r.DeviceType, OsGuess = r.OsGuess,
                Ttl = (int?)r.Ttl, Sources = (DiscoverySource)r.Sources,
                FirstSeen = SqliteDb.FromUnixMs(r.FirstSeen), LastSeen = SqliteDb.FromUnixMs(r.LastSeen),
            };
            foreach (var p in (r.OpenPorts ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries))
                if (int.TryParse(p, out int port)) d.OpenPorts.Add(port);
            foreach (var s in (r.Services ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries)) d.Services.Add(s);
            return d;
        }).ToList();
    }

    public async Task UpsertAsync(IEnumerable<DiscoveredDevice> devices, CancellationToken ct = default)
    {
        var rows = devices.Where(d => d.MacAddress is not null).Select(d => new Row
        {
            Mac = d.MacAddress!, Ip = d.IpAddress, Hostname = d.Hostname, Vendor = d.Vendor, CustomName = d.CustomName, Notes = d.Notes,
            DeviceType = (long)d.DeviceType, OsGuess = d.OsGuess, Ttl = d.Ttl, OpenPorts = string.Join(',', d.OpenPorts),
            Services = string.Join('\n', d.Services), Sources = (long)(d.Sources & ~DiscoverySource.Stored),
            FirstSeen = SqliteDb.ToUnixMs(d.FirstSeen), LastSeen = SqliteDb.ToUnixMs(d.LastSeen),
        }).ToList();
        if (rows.Count == 0) return;
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await c.BeginTransactionAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO Devices (Mac, Ip, Hostname, Vendor, CustomName, Notes, DeviceType, OsGuess, Ttl, OpenPorts, Services, Sources, FirstSeen, LastSeen)
            VALUES (@Mac, @Ip, @Hostname, @Vendor, @CustomName, @Notes, @DeviceType, @OsGuess, @Ttl, @OpenPorts, @Services, @Sources, @FirstSeen, @LastSeen)
            ON CONFLICT(Mac) DO UPDATE SET Ip = excluded.Ip, Hostname = COALESCE(excluded.Hostname, Hostname), Vendor = excluded.Vendor,
                CustomName = excluded.CustomName, Notes = excluded.Notes, DeviceType = excluded.DeviceType,
                OsGuess = COALESCE(excluded.OsGuess, OsGuess), Ttl = COALESCE(excluded.Ttl, Ttl), OpenPorts = excluded.OpenPorts,
                Services = excluded.Services, Sources = Sources | excluded.Sources, FirstSeen = MIN(FirstSeen, excluded.FirstSeen),
                LastSeen = MAX(LastSeen, excluded.LastSeen)
            """, rows, tx, cancellationToken: ct)).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task DeleteAsync(string mac, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("DELETE FROM Devices WHERE Mac = @mac", new { mac }, cancellationToken: ct)).ConfigureAwait(false);
    }
}

public sealed class SqliteAlertRepository(SqliteDb db) : IAlertRepository
{
    private sealed class Row
    {
        public string Id { get; set; } = "";
        public long Timestamp { get; set; }
        public long Severity { get; set; }
        public string RuleId { get; set; } = "";
        public string Title { get; set; } = "";
        public string Description { get; set; } = "";
        public string? SourceIp { get; set; }
        public string? SourceMac { get; set; }
        public string? Evidence { get; set; }
        public long Acknowledged { get; set; }
    }

    public async Task<IReadOnlyList<SecurityAlert>> GetRecentAsync(int max, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        var rows = await c.QueryAsync<Row>(new CommandDefinition("SELECT * FROM SecurityAlerts ORDER BY Timestamp DESC LIMIT @max", new { max }, cancellationToken: ct)).ConfigureAwait(false);
        return rows.Select(r => new SecurityAlert
        {
            Id = Guid.Parse(r.Id), Timestamp = SqliteDb.FromUnixMs(r.Timestamp), Severity = (Severity)r.Severity, RuleId = r.RuleId,
            Title = r.Title, Description = r.Description, SourceIp = r.SourceIp, SourceMac = r.SourceMac, IsAcknowledged = r.Acknowledged != 0,
            EvidencePackets = (r.Evidence ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).Select(long.Parse).ToList(),
        }).ToList();
    }

    public async Task AddAsync(SecurityAlert a, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT OR REPLACE INTO SecurityAlerts (Id, Timestamp, Severity, RuleId, Title, Description, SourceIp, SourceMac, Evidence, Acknowledged)
            VALUES (@Id, @Timestamp, @Severity, @RuleId, @Title, @Description, @SourceIp, @SourceMac, @Evidence, @Acknowledged)
            """, new Row
        {
            Id = a.Id.ToString(), Timestamp = SqliteDb.ToUnixMs(a.Timestamp), Severity = (long)a.Severity, RuleId = a.RuleId, Title = a.Title,
            Description = a.Description, SourceIp = a.SourceIp, SourceMac = a.SourceMac, Evidence = string.Join(',', a.EvidencePackets),
            Acknowledged = a.IsAcknowledged ? 1 : 0,
        }, cancellationToken: ct)).ConfigureAwait(false);
    }

    public async Task SetAcknowledgedAsync(Guid id, bool acknowledged, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("UPDATE SecurityAlerts SET Acknowledged = @a WHERE Id = @id",
            new { a = acknowledged ? 1 : 0, id = id.ToString() }, cancellationToken: ct)).ConfigureAwait(false);
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("DELETE FROM SecurityAlerts WHERE Id = @id", new { id = id.ToString() }, cancellationToken: ct)).ConfigureAwait(false);
    }

    public async Task<int> PruneAsync(DateTimeOffset olderThan, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        return await c.ExecuteAsync(new CommandDefinition("DELETE FROM SecurityAlerts WHERE Timestamp < @t",
            new { t = SqliteDb.ToUnixMs(olderThan) }, cancellationToken: ct)).ConfigureAwait(false);
    }
}

public sealed class SqliteTrafficHistoryRepository(SqliteDb db) : ITrafficHistoryRepository
{
    private sealed class Row
    {
        public long Timestamp { get; set; }
        public double SpanSeconds { get; set; }
        public long BytesIn { get; set; }
        public long BytesOut { get; set; }
        public long BytesOther { get; set; }
        public long PacketsIn { get; set; }
        public long PacketsOut { get; set; }
        public long PacketsOther { get; set; }
    }

    private static long Ms(DateTime utc) => new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToUnixTimeMilliseconds();

    public async Task AddAsync(TrafficSnapshot s, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("""
            INSERT INTO TrafficRollups VALUES (@Timestamp, @SpanSeconds, @BytesIn, @BytesOut, @BytesOther, @PacketsIn, @PacketsOut, @PacketsOther)
            ON CONFLICT(Timestamp) DO UPDATE SET BytesIn = BytesIn + excluded.BytesIn, BytesOut = BytesOut + excluded.BytesOut,
                BytesOther = BytesOther + excluded.BytesOther, PacketsIn = PacketsIn + excluded.PacketsIn,
                PacketsOut = PacketsOut + excluded.PacketsOut, PacketsOther = PacketsOther + excluded.PacketsOther
            """, new Row
        {
            Timestamp = Ms(s.TimestampUtc), SpanSeconds = s.Span.TotalSeconds, BytesIn = s.BytesIn, BytesOut = s.BytesOut, BytesOther = s.BytesOther,
            PacketsIn = s.PacketsIn, PacketsOut = s.PacketsOut, PacketsOther = s.PacketsOther,
        }, cancellationToken: ct)).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<TrafficSnapshot>> GetRangeAsync(DateTime fromUtc, DateTime toUtc, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        var rows = await c.QueryAsync<Row>(new CommandDefinition("SELECT * FROM TrafficRollups WHERE Timestamp >= @f AND Timestamp < @t ORDER BY Timestamp",
            new { f = Ms(fromUtc), t = Ms(toUtc) }, cancellationToken: ct)).ConfigureAwait(false);
        return rows.Select(r => new TrafficSnapshot(DateTimeOffset.FromUnixTimeMilliseconds(r.Timestamp).UtcDateTime, TimeSpan.FromSeconds(r.SpanSeconds),
            r.BytesIn, r.BytesOut, r.BytesOther, r.PacketsIn, r.PacketsOut, r.PacketsOther)).ToList();
    }

    public async Task<int> PruneAsync(DateTime olderThanUtc, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        return await c.ExecuteAsync(new CommandDefinition("DELETE FROM TrafficRollups WHERE Timestamp < @t", new { t = Ms(olderThanUtc) }, cancellationToken: ct)).ConfigureAwait(false);
    }
}

public sealed class SqliteCaptureSessionRepository(SqliteDb db) : ICaptureSessionRepository
{
    private sealed class Row
    {
        public string Id { get; set; } = "";
        public long Started { get; set; }
        public long? Ended { get; set; }
        public string Provider { get; set; } = "";
        public string Source { get; set; } = "";
        public string? FilePath { get; set; }
        public long Packets { get; set; }
        public long Bytes { get; set; }
    }

    public async Task AddOrUpdateAsync(CaptureSession s, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        await c.ExecuteAsync(new CommandDefinition("INSERT OR REPLACE INTO CaptureSessions VALUES (@Id, @Started, @Ended, @Provider, @Source, @FilePath, @Packets, @Bytes)",
            new Row
            {
                Id = s.Id.ToString(), Started = SqliteDb.ToUnixMs(s.Started), Ended = s.Ended is { } e ? SqliteDb.ToUnixMs(e) : null,
                Provider = s.Provider, Source = s.Source, FilePath = s.FilePath, Packets = s.Packets, Bytes = s.Bytes,
            }, cancellationToken: ct)).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<CaptureSession>> GetRecentAsync(int max, CancellationToken ct = default)
    {
        await using var c = await db.OpenAsync(ct).ConfigureAwait(false);
        var rows = await c.QueryAsync<Row>(new CommandDefinition("SELECT * FROM CaptureSessions ORDER BY Started DESC LIMIT @max", new { max }, cancellationToken: ct)).ConfigureAwait(false);
        return rows.Select(r => new CaptureSession(Guid.Parse(r.Id), SqliteDb.FromUnixMs(r.Started), r.Ended is { } e ? SqliteDb.FromUnixMs(e) : null,
            r.Provider, r.Source, r.FilePath, r.Packets, r.Bytes)).ToList();
    }
}
