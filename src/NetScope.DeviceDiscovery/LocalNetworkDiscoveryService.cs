using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetScope.Application;
using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.DeviceDiscovery;

/// <summary>
/// Discovers IPv4 devices on the adapter's subnet: ICMP ping, the ARP table / SendARP (finds hosts that drop ICMP),
/// TCP connect probes on common ports (open ports feed fingerprinting) and reverse DNS. Passive observations from
/// captured traffic are merged through <see cref="Observe"/>.
/// </summary>
public sealed class LocalNetworkDiscoveryService : IDeviceDiscoveryService, IDisposable
{
    private const int MaxParallel = 128;
    private const int MinPrefix = 22; // cap scans at 1022 hosts
    private const int PingTimeoutMs = 500;
    private const int TcpProbeTimeoutMs = 300;
    private static readonly TimeSpan DnsTimeout = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan PassiveOfflineAfter = TimeSpan.FromMinutes(10);

    private readonly INetworkAdapterService _adapters;
    private readonly ISettingsStore? _settings;
    private readonly DeviceRegistry _registry;
    private readonly Timer _staleTimer;
    private NetworkAdapterInfo? _lastAdapter;

    public LocalNetworkDiscoveryService(INetworkAdapterService adapters) : this(adapters, null, null) { }

    public LocalNetworkDiscoveryService(INetworkAdapterService adapters, IOuiLookup? oui, ISettingsStore? settings)
    {
        _adapters = adapters;
        _settings = settings;
        _registry = new DeviceRegistry(oui is null ? null : oui.Lookup);
        _staleTimer = new Timer(_ => ExpireStale(), null, TimeSpan.FromMinutes(1), TimeSpan.FromMinutes(1));
    }

    public event EventHandler<DiscoveredDevice>? DeviceDiscovered;
    public event EventHandler<DiscoveredDevice>? NewDeviceDetected;
    public IReadOnlyCollection<DiscoveredDevice> Devices => _registry.Snapshot();

    public Task RefreshAsync(IProgress<double>? progress, CancellationToken ct = default)
    {
        var adapter = _lastAdapter is null ? null : _adapters.GetAdapters().FirstOrDefault(a => a.Id == _lastAdapter.Id) ?? _lastAdapter;
        return adapter is null ? Task.CompletedTask : ScanSubnetAsync(adapter, progress, ct);
    }

    public void ImportKnown(IEnumerable<DiscoveredDevice> devices)
    {
        _registry.Import(devices);
        foreach (var d in _registry.Snapshot()) DeviceDiscovered?.Invoke(this, d);
    }

    public void SetUserInfo(DiscoveredDevice device, string? customName, string? notes)
    {
        _registry.SetUserInfo(device, customName, notes);
        DeviceDiscovered?.Invoke(this, device);
    }

    public void Observe(DeviceObservation observation)
    {
        if (!IPAddress.TryParse(observation.Ip, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return;
        if (_registry.Adapter is null) _registry.Adapter = PrimaryAdapter();
        var r = _registry.Merge(observation, DateTimeOffset.Now);
        DeviceDiscovered?.Invoke(this, r.Device);
        if (r.IsNewDevice) NewDeviceDetected?.Invoke(this, r.Device);
    }

    public async Task<IReadOnlyList<DiscoveredDevice>> ScanSubnetAsync(NetworkAdapterInfo adapter, IProgress<double>? progress, CancellationToken ct = default)
    {
        if (adapter.IPv4Addresses.Count == 0) throw new InvalidOperationException("The selected adapter has no IPv4 address.");
        _lastAdapter = adapter;
        _registry.Adapter = adapter;

        var localIp = IPAddress.Parse(adapter.IPv4Addresses[0]);
        int prefix = adapter.IPv4PrefixLengths.Count > 0 ? adapter.IPv4PrefixLengths[0] : 24;
        var subnet = SubnetCalculator.Calculate(localIp, Math.Max(prefix, MinPrefix));
        var hosts = subnet.EnumerateHosts().ToList();
        uint srcIp = BitConverter.ToUInt32(localIp.GetAddressBytes(), 0);
        bool probe = _settings?.Current.ActiveScanTcpProbe ?? false;
        int[] probePorts = (_settings?.Current.TcpProbePorts ?? []).Where(p => p is > 0 and < 65536).Distinct().ToArray();

        var scanStart = DateTimeOffset.Now;
        progress?.Report(0);
        using var gate = new SemaphoreSlim(MaxParallel);

        // Phase 1 (0-50%): ping every host. Each ping also makes Windows ARP for the target,
        // so hosts that drop ICMP still end up in the neighbour table.
        var replies = new ConcurrentDictionary<IPAddress, (long Rtt, int Ttl)>();
        int done = 0;
        await Task.WhenAll(hosts.Select(async ip =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try { if (await PingAsync(ip).ConfigureAwait(false) is { } r) replies[ip] = r; }
            finally
            {
                gate.Release();
                progress?.Report(Interlocked.Increment(ref done) * 50.0 / hosts.Count);
            }
        })).ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();

        // Phase 2: one bulk read of the ARP table instead of a blocking SendARP per address.
        var arp = ArpTable.Read();
        var live = hosts.Where(ip => replies.ContainsKey(ip) || arp.ContainsKey(ip.ToString())
                                     || DeviceClassifier.Classify(ip.ToString(), adapter) == DeviceType.LocalHost).ToList();

        // Phase 3 (50-100%): MAC fallback, open-port probe and names, only for hosts that answered.
        done = 0;
        await Task.WhenAll(live.Select(async ip =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                (long Rtt, int Ttl)? reply = replies.TryGetValue(ip, out var r) ? r : null;
                await ResolveAsync(ip, reply, arp.GetValueOrDefault(ip.ToString()), srcIp, adapter, probe ? probePorts : [], ct).ConfigureAwait(false);
            }
            finally
            {
                gate.Release();
                progress?.Report(50 + Interlocked.Increment(ref done) * 50.0 / Math.Max(live.Count, 1));
            }
        })).ConfigureAwait(false);
        progress?.Report(100);

        foreach (var d in _registry.MarkOfflineBefore(scanStart)) DeviceDiscovered?.Invoke(this, d);
        _registry.CompleteBaseline();
        return DeviceFilter.Sort(_registry.Snapshot().Where(d => subnet.Contains(IPAddress.Parse(d.IpAddress)))).ToList();
    }

    private NetworkAdapterInfo? PrimaryAdapter()
    {
        var list = _adapters.GetAdapters();
        var id = _settings?.Current.SelectedAdapterId;
        return list.FirstOrDefault(a => a.Id == id && a.IPv4Addresses.Count > 0)
               ?? list.FirstOrDefault(a => a.IsUp && a.Gateways.Count > 0 && a.IPv4Addresses.Count > 0);
    }

    private void ExpireStale()
    {
        foreach (var d in _registry.MarkOfflineBefore(DateTimeOffset.Now - PassiveOfflineAfter)) DeviceDiscovered?.Invoke(this, d);
    }

    private static async Task<(long, int)?> PingAsync(IPAddress ip)
    {
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(ip, PingTimeoutMs).ConfigureAwait(false);
            return reply.Status == IPStatus.Success ? (reply.RoundtripTime, reply.Options?.Ttl ?? 0) : null;
        }
        catch (PingException) { return null; }
    }

    private async Task ResolveAsync(IPAddress ip, (long Rtt, int Ttl)? reply, string? mac, uint srcIp, NetworkAdapterInfo adapter, int[] probePorts, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        string ipText = ip.ToString();
        var type = DeviceClassifier.Classify(ipText, adapter);

        string? host;
        long? rtt = reply?.Rtt;
        IReadOnlyList<int> open = [];
        if (type == DeviceType.LocalHost)
        {
            rtt = 0;
            mac = DeviceClassifier.NormalizeMac(adapter.MacAddress);
            host = Dns.GetHostName();
        }
        else
        {
            mac ??= await Task.Run(() => ResolveMac(ip, srcIp), ct).ConfigureAwait(false);
            var dnsTask = ReverseDnsAsync(ip, ct);
            if (probePorts.Length > 0) open = await ProbePortsAsync(ip, probePorts, ct).ConfigureAwait(false);
            host = await dnsTask.ConfigureAwait(false);
        }

        Observe(new DeviceObservation(ipText, DiscoverySource.ActiveScan)
        {
            Mac = mac, Hostname = host, LatencyMs = rtt, Ttl = reply?.Ttl, OpenPorts = open,
        });
    }

    /// <summary>TCP connect probe; a completed handshake means the port is open.</summary>
    public static async Task<IReadOnlyList<int>> ProbePortsAsync(IPAddress ip, IReadOnlyList<int> ports, CancellationToken ct)
    {
        var results = await Task.WhenAll(ports.Select(async port =>
        {
            using var client = new TcpClient(ip.AddressFamily);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TcpProbeTimeoutMs);
            try
            {
                await client.ConnectAsync(ip, port, timeout.Token).ConfigureAwait(false);
                return port;
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return -1; }
            catch (SocketException) { return -1; }
        })).ConfigureAwait(false);
        return results.Where(p => p > 0).ToList();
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
        catch (Exception ex) when (ex is SocketException or TimeoutException or OperationCanceledException or ArgumentException) { return null; }
    }

    public void Dispose() => _staleTimer.Dispose();
}
