using NetScope.Application;
using NetScope.Domain;
using NetScope.Persistence;

namespace NetScope.Tests;

public class PersistenceTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("netscope-db").FullName;
    private readonly SqliteDb _db;

    public PersistenceTests() => _db = new SqliteDb(Path.Combine(_dir, "test.db"));

    public void Dispose()
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        Directory.Delete(_dir, true);
    }

    [Fact]
    public async Task Devices_upsert_and_reload_preserve_user_fields()
    {
        var repo = new SqliteDeviceRepository(_db);
        var d = new DiscoveredDevice { IpAddress = "192.168.1.5", MacAddress = "AA:BB:CC:00:11:22", Vendor = "Acme", CustomName = "Printer upstairs", DeviceType = DeviceType.Printer };
        d.OpenPorts.Add(9100);
        d.Services.Add("_ipp._tcp");
        await repo.UpsertAsync([d, new DiscoveredDevice { IpAddress = "192.168.1.6" }]); // no MAC → skipped

        d.IpAddress = "192.168.1.7";
        d.Hostname = null; // must not wipe a stored hostname
        await repo.UpsertAsync([d]);

        var all = await repo.GetAllAsync();
        var r = Assert.Single(all);
        Assert.Equal("192.168.1.7", r.IpAddress);
        Assert.Equal("Printer upstairs", r.CustomName);
        Assert.Equal(DeviceType.Printer, r.DeviceType);
        Assert.Contains(9100, r.OpenPorts);
        Assert.Contains("_ipp._tcp", r.Services);

        await repo.DeleteAsync(d.MacAddress!);
        Assert.Empty(await repo.GetAllAsync());
    }

    [Fact]
    public async Task Alerts_roundtrip_acknowledge_and_prune()
    {
        var repo = new SqliteAlertRepository(_db);
        var old = new SecurityAlert { RuleId = "r", Title = "old", Description = "d", Timestamp = DateTimeOffset.Now.AddDays(-30), Severity = Severity.Low };
        var a = new SecurityAlert { RuleId = SecurityRuleIds.ArpSpoof, Title = "t", Description = "d", Severity = Severity.Critical, EvidencePackets = [3, 9], SourceIp = "10.0.0.1" };
        await repo.AddAsync(old);
        await repo.AddAsync(a);
        await repo.SetAcknowledgedAsync(a.Id, true);

        Assert.Equal(1, await repo.PruneAsync(DateTimeOffset.Now.AddDays(-1)));
        var r = Assert.Single(await repo.GetRecentAsync(10));
        Assert.Equal(a.Id, r.Id);
        Assert.True(r.IsAcknowledged);
        Assert.Equal(Severity.Critical, r.Severity);
        Assert.Equal(new long[] { 3, 9 }, r.EvidencePackets);
    }

    [Fact]
    public async Task Traffic_rollups_accumulate_per_minute()
    {
        var repo = new SqliteTrafficHistoryRepository(_db);
        var t = new DateTime(2026, 5, 1, 12, 0, 0, DateTimeKind.Utc);
        await repo.AddAsync(new TrafficSnapshot(t, TimeSpan.FromMinutes(1), 100, 50, 1, 2, 3, 4));
        await repo.AddAsync(new TrafficSnapshot(t, TimeSpan.FromMinutes(1), 10, 5, 0, 1, 1, 1));
        await repo.AddAsync(new TrafficSnapshot(t.AddMinutes(1), TimeSpan.FromMinutes(1), 1, 1, 1, 1, 1, 1));

        var rows = await repo.GetRangeAsync(t, t.AddMinutes(1));
        var r = Assert.Single(rows);
        Assert.Equal(110, r.BytesIn);
        Assert.Equal(t, r.TimestampUtc);
        Assert.Equal(2, await repo.PruneAsync(t.AddHours(1)));
    }

    [Fact]
    public async Task Capture_sessions_roundtrip()
    {
        var repo = new SqliteCaptureSessionRepository(_db);
        var s = new CaptureSession(Guid.NewGuid(), DateTimeOffset.Now, null, "Npcap", "Wi-Fi", @"C:\x.pcap", 0, 0);
        await repo.AddOrUpdateAsync(s);
        await repo.AddOrUpdateAsync(s with { Ended = DateTimeOffset.Now, Packets = 42 });
        var r = Assert.Single(await repo.GetRecentAsync(5));
        Assert.Equal(42, r.Packets);
        Assert.NotNull(r.Ended);
    }

    [Fact]
    public async Task Csv_export_escapes_fields_and_json_export_writes_array()
    {
        var svc = new ExportService();
        var csv = Path.Combine(_dir, "x.csv");
        var rows = new[] { ("a,b", 1), ("say \"hi\"", 2) };
        await svc.ExportCsvAsync(csv, rows, [new ExportColumn<(string, int)>("Name", r => r.Item1), new("N", r => r.Item2)]);
        var lines = File.ReadAllLines(csv);
        Assert.Equal(["Name,N", "\"a,b\",1", "\"say \"\"hi\"\"\",2"], lines);

        var json = Path.Combine(_dir, "x.json");
        await svc.ExportJsonAsync(json, new[] { new SecurityAlert { RuleId = "r", Title = "t", Description = "d", Severity = Severity.High } });
        var text = File.ReadAllText(json);
        Assert.StartsWith("[", text.TrimStart());
        Assert.Contains("\"High\"", text);
    }
}
