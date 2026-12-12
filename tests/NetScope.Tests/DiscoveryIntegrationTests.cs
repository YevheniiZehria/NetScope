using System.Diagnostics;
using NetScope.DeviceDiscovery;
using NetScope.Domain;
using NetScope.Infrastructure;
using Xunit.Abstractions;

namespace NetScope.Tests;

/// <summary>Runs a real scan on this machine's connected adapter. Passes trivially when offline.</summary>
public class DiscoveryIntegrationTests(ITestOutputHelper output)
{
    private static NetworkAdapterInfo? Connected() =>
        new NetworkAdapterService().GetAdapters().FirstOrDefault(a => a.IsUp && a.Gateways.Count > 0 && a.IPv4Addresses.Count > 0);

    [Fact]
    public async Task RealScan_FindsLocalHostAndGateway()
    {
        var adapter = Connected();
        if (adapter is null) { output.WriteLine("No connected adapter; skipped."); return; }

        var svc = new LocalNetworkDiscoveryService(new NetworkAdapterService());
        int events = 0;
        svc.DeviceDiscovered += (_, _) => Interlocked.Increment(ref events);
        double last = 0;
        var result = await svc.ScanSubnetAsync(adapter, new SyncProgress(p => last = p));

        foreach (var d in result) output.WriteLine($"{d.DeviceType,-9} {d.IpAddress,-15} {d.MacAddress ?? "-",-17} {d.ResponseTimeMs?.ToString() ?? "-",4}ms {d.Hostname}");
        Assert.Contains(result, d => d.DeviceType == DeviceType.LocalHost && d.IpAddress == adapter.IPv4Addresses[0]);
        var gw = Assert.Single(result, d => d.DeviceType == DeviceType.Gateway);
        Assert.NotNull(gw.MacAddress);
        Assert.True(events >= result.Count);
        Assert.Equal(100, last, 3);
    }

    [Fact]
    public async Task Scan_CanBeCancelledQuickly()
    {
        var adapter = Connected();
        if (adapter is null) return;
        var svc = new LocalNetworkDiscoveryService(new NetworkAdapterService());
        using var cts = new CancellationTokenSource(200);
        var sw = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => svc.ScanSubnetAsync(adapter, null, cts.Token));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), $"Cancellation took {sw.Elapsed}");
    }

    private sealed class SyncProgress(Action<double> a) : IProgress<double> { public void Report(double v) => a(v); }
}
