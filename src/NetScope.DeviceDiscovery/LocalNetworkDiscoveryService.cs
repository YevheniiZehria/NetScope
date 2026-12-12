using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using NetScope.Application;
using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.DeviceDiscovery;

/// <summary>Discovers IPv4 devices on the adapter's subnet using ping, ARP (SendARP) and reverse DNS.</summary>
public sealed class LocalNetworkDiscoveryService : IDeviceDiscoveryService
{
    private const int MaxParallel = 128;
    private const int MinPrefix = 22; // cap scans at 1022 hosts
    private const int PingTimeoutMs = 500;
    private static readonly TimeSpan DnsTimeout = TimeSpan.FromSeconds(1);

    private readonly INetworkAdapterService _adapters;
    private readonly ConcurrentDictionary<string, DiscoveredDevice> _devices = new();
    private NetworkAdapterInfo? _lastAdapter;

    public LocalNetworkDiscoveryService(INetworkAdapterService adapters) => _adapters = adapters;

    public event EventHandler<DiscoveredDevice>? DeviceDiscovered;
    public IReadOnlyCollection<DiscoveredDevice> Devices => _devices.Values.ToList();

    public Task RefreshAsync(IProgress<double>? progress, CancellationToken ct = default)
    {
        var adapter = _lastAdapter is null ? null : _adapters.GetAdapters().FirstOrDefault(a => a.Id == _lastAdapter.Id) ?? _lastAdapter;
        return adapter is null ? Task.CompletedTask : ScanSubnetAsync(adapter, progress, ct);
    }

    public async Task<IReadOnlyList<DiscoveredDevice>> ScanSubnetAsync(NetworkAdapterInfo adapter, IProgress<double>? progress, CancellationToken ct = default)
    {
        if (adapter.IPv4Addresses.Count == 0) throw new InvalidOperationException("The selected adapter has no IPv4 address.");
        if (_lastAdapter?.Id != adapter.Id) _devices.Clear();
        _lastAdapter = adapter;

        var localIp = IPAddress.Parse(adapter.IPv4Addresses[0]);
        int prefix = adapter.IPv4PrefixLengths.Count > 0 ? adapter.IPv4PrefixLengths[0] : 24;
        var subnet = SubnetCalculator.Calculate(localIp, Math.Max(prefix, MinPrefix));
        var hosts = subnet.EnumerateHosts().ToList();
        uint srcIp = BitConverter.ToUInt32(localIp.GetAddressBytes(), 0);

        var scanStart = DateTimeOffset.Now;
        progress?.Report(0);
        using var gate = new SemaphoreSlim(MaxParallel);

        // Phase 1 (0-60%): ping every host. Each ping also makes Windows ARP for the target,
        // so hosts that drop ICMP still end up in the neighbour table.
        var rtts = new ConcurrentDictionary<IPAddress, long>();
        int done = 0;
        await Task.WhenAll(hosts.Select(async ip =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try { if (await PingAsync(ip).ConfigureAwait(false) is long rtt) rtts[ip] = rtt; }
            finally
            {
                gate.Release();
                progress?.Report(Interlocked.Increment(ref done) * 60.0 / hosts.Count);
            }
        })).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        // Phase 2: one bulk read of the ARP table instead of a blocking SendARP per address.
        var arp = ArpTable.Read();
        var live = hosts.Where(ip => rtts.ContainsKey(ip) || arp.ContainsKey(ip.ToString())
                                     || DeviceClassifier.Classify(ip.ToString(), adapter) == DeviceType.LocalHost).ToList();

        // Phase 3 (60-100%): resolve names (and MAC fallback) only for hosts that answered.
        done = 0;
        await Task.WhenAll(live.Select(async ip =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                long? rtt = rtts.TryGetValue(ip, out var r) ? r : null;
                await ResolveAsync(ip, rtt, arp.GetValueOrDefault(ip.ToString()), srcIp, adapter, ct).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
                progress?.Report(60 + Interlocked.Increment(ref done) * 40.0 / live.Count);
            }
        })).ConfigureAwait(false);
        progress?.Report(100);

        foreach (var d in _devices.Values.Where(d => d.LastSeen < scanStart && d.IsOnline))
        {
            d.IsOnline = false;
            d.ResponseTimeMs = null;
            DeviceDiscovered?.Invoke(this, d);
        }
        return DeviceFilter.Sort(_devices.Values).ToList();
    }

    private static async Task<long?> PingAsync(IPAddress ip)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(ip, PingTimeoutMs).ConfigureAwait(false);
            return reply.Status == IPStatus.Success ? reply.RoundtripTime : null;
        }
        catch (PingException) { return null; }
    }

    private async Task ResolveAsync(IPAddress ip, long? rtt, string? mac, uint srcIp, NetworkAdapterInfo adapter, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        string ipText = ip.ToString();
        var type = DeviceClassifier.Classify(ipText, adapter);

        string? host;
        if (type == DeviceType.LocalHost)
        {
            rtt = 0;
            mac = DeviceClassifier.NormalizeMac(adapter.MacAddress);
            host = Dns.GetHostName();
        }
        else
        {
            mac ??= await Task.Run(() => ResolveMac(ip, srcIp), ct).ConfigureAwait(false);
            host = await ReverseDnsAsync(ip, ct).ConfigureAwait(false);
        }

        var now = DateTimeOffset.Now;
        var device = _devices.GetOrAdd(ipText, _ => new DiscoveredDevice { IpAddress = ipText, FirstSeen = now });
        device.DeviceType = type;
        device.IsOnline = true;
        device.LastSeen = now;
        device.ResponseTimeMs = rtt;
        if (mac is not null) device.MacAddress = mac;
        if (host is not null) device.Hostname = host;
        DeviceDiscovered?.Invoke(this, device);
    }

    private static string? ResolveMac(IPAddress ip, uint srcIp)
    {
        var buf = new byte[8];
        int len = buf.Length;
        uint dest = BitConverter.ToUInt32(ip.GetAddressBytes(), 0);
        try { return NativeMethods.SendARP(dest, srcIp, buf, ref len) == 0 ? DeviceClassifier.FormatMac(buf, len) : null; }
        catch (DllNotFoundException) { return null; }
        catch (EntryPointNotFoundException) { return null; }
    }

    private static async Task<string?> ReverseDnsAsync(IPAddress ip, CancellationToken ct)
    {
        try
        {
            var entry = await Dns.GetHostEntryAsync(ip.ToString(), ct).WaitAsync(DnsTimeout, ct).ConfigureAwait(false);
            return string.IsNullOrWhiteSpace(entry.HostName) || entry.HostName == ip.ToString() ? null : entry.HostName;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }
}
