using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Analytics;

/// <summary>
/// Real-time aggregation on the pipeline thread: per-second buckets (5-minute ring), protocol hierarchy, top talkers by
/// IP / MAC / domain (DNS answers, TLS SNI, HTTP Host) / process (socket table), and per-flow byte counters.
/// </summary>
public sealed class TrafficAnalyticsEngine : ITrafficAnalytics, IDisposable
{
    public const int RingSeconds = 300;
    private const int MaxMapEntries = 100_000;

    private readonly object _lock = new();
    private readonly INetworkAdapterService? _adapters;
    private readonly IConnectionTable? _connections;
    private readonly ITrafficHistoryRepository? _history;
    private readonly ILogger _log;
    private readonly Timer? _timer;

    private readonly Bucket[] _ring = new Bucket[RingSeconds];
    private long _latestSecond = long.MinValue;
    private readonly Dictionary<string, Counter>[] _protocols = [new(), new(), new()];
    private readonly Dictionary<string, Counter> _byIp = [], _byMac = [], _byDomain = new(StringComparer.OrdinalIgnoreCase), _byProcess = [];
    private readonly Dictionary<FlowKey, (long In, long Out)> _flows = [];
    private readonly Dictionary<IPAddress, string> _names = [];
    private readonly Dictionary<FlowKey, string> _flowNames = [];
    private Dictionary<(TransportProtocol, string, int), string> _processByEndpoint = [];
    private HashSet<IPAddress> _localIps = [];
    private HashSet<string> _localMacs = new(StringComparer.OrdinalIgnoreCase);
    private long _totalPackets, _totalBytes;
    private long _rollupMinute = long.MinValue;
    private Bucket _rollup;
    private long _lastPublished = long.MinValue;

    public TrafficAnalyticsEngine(INetworkAdapterService? adapters = null, IConnectionTable? connections = null,
        ITrafficHistoryRepository? history = null, ILogger<TrafficAnalyticsEngine>? log = null, bool startTimer = true)
    {
        _adapters = adapters;
        _connections = connections;
        _history = history;
        _log = log ?? (ILogger)NullLogger.Instance;
        RefreshLocalIdentity();
        if (startTimer) _timer = new Timer(_ => Tick(), null, TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1));
    }

    public event EventHandler<TrafficSnapshot>? SnapshotReady;

    public long TotalPackets { get { lock (_lock) return _totalPackets; } }
    public long TotalBytes { get { lock (_lock) return _totalBytes; } }

    /// <summary>Overrides the local addresses used to decide upload vs download (tests, file replay).</summary>
    public void SetLocalIdentity(IEnumerable<IPAddress> ips, IEnumerable<string> macs)
    {
        lock (_lock)
        {
            _localIps = [.. ips];
            _localMacs = new HashSet<string>(macs, StringComparer.OrdinalIgnoreCase);
        }
    }

    public void Reset()
    {
        lock (_lock)
        {
            Array.Clear(_ring);
            _latestSecond = long.MinValue;
            foreach (var p in _protocols) p.Clear();
            _byIp.Clear(); _byMac.Clear(); _byDomain.Clear(); _byProcess.Clear();
            _flows.Clear(); _flowNames.Clear();
            _totalPackets = _totalBytes = 0;
            _rollupMinute = long.MinValue;
            _rollup = default;
        }
        RefreshLocalIdentity();
        RefreshProcesses();
    }

    public void OnPacket(PacketRecord p)
    {
        var d = p.Details;
        long bytes = p.OriginalLength;
        long second = new DateTimeOffset(DateTime.SpecifyKind(p.TimestampUtc, DateTimeKind.Utc)).ToUnixTimeSeconds();
        lock (_lock)
        {
            _totalPackets++;
            _totalBytes += bytes;
            var dir = Direction(d);
            AddToBucket(second, dir, bytes);
            AddToRollup(second, dir, bytes);

            Add(_protocols[0], NetworkName(p), bytes);
            Add(_protocols[1], TransportName(p), bytes);
            Add(_protocols[2], ApplicationName(p), bytes);

            if (d.SrcIp is not null) Add(_byIp, d.SrcIp.ToString(), bytes);
            if (d.DstIp is not null && !IsBroadcastOrMulticast(d.DstIp)) Add(_byIp, d.DstIp.ToString(), bytes);
            if (d.SrcMac is not null) Add(_byMac, d.SrcMac, bytes);
            if (d.DstMac is not null && (Convert.ToByte(d.DstMac[..2], 16) & 1) == 0) Add(_byMac, d.DstMac, bytes);

            LearnNames(p);
            if (d.Flow is { } flow)
            {
                var (fi, fo) = _flows.GetValueOrDefault(flow);
                bool outbound = dir == Dir.Out || dir == Dir.Other && flow.AddressA.Equals(d.SrcIp) && flow.PortA == d.SrcPort;
                _flows[flow] = outbound ? (fi, fo + bytes) : (fi + bytes, fo);
                if (_flows.Count > MaxMapEntries) _flows.Clear();

                var remote = _localIps.Contains(d.SrcIp!) ? d.DstIp! : d.SrcIp!;
                var name = _flowNames.GetValueOrDefault(flow) ?? _names.GetValueOrDefault(remote);
                if (name is not null) Add(_byDomain, name, bytes);

                var proto = d.IsTcp ? TransportProtocol.Tcp : TransportProtocol.Udp;
                var (lip, lport) = _localIps.Contains(d.SrcIp!) ? (d.SrcIp!, d.SrcPort) : (d.DstIp!, d.DstPort);
                if (_processByEndpoint.TryGetValue((proto, lip.ToString(), lport), out var proc) || _processByEndpoint.TryGetValue((proto, "*", lport), out proc))
                    Add(_byProcess, proc, bytes);
            }
        }
    }

    public IReadOnlyList<TrafficSnapshot> GetSeries(TimeSpan window)
    {
        int n = (int)Math.Clamp(window.TotalSeconds, 1, RingSeconds);
        lock (_lock)
        {
            long end = Anchor();
            var list = new List<TrafficSnapshot>(n);
            for (long s = end - n + 1; s <= end; s++) list.Add(BucketSnapshot(s));
            return list;
        }
    }

    public TrafficSnapshot GetTotals(TimeSpan window)
    {
        var series = GetSeries(window);
        return new TrafficSnapshot(series[0].TimestampUtc, TimeSpan.FromSeconds(series.Count),
            series.Sum(s => s.BytesIn), series.Sum(s => s.BytesOut), series.Sum(s => s.BytesOther),
            series.Sum(s => s.PacketsIn), series.Sum(s => s.PacketsOut), series.Sum(s => s.PacketsOther));
    }

    public IReadOnlyList<ProtocolStat> GetProtocolStats(ProtocolLayer layer)
    {
        lock (_lock)
        {
            var dict = _protocols[(int)layer];
            double total = Math.Max(1, dict.Values.Sum(c => c.Bytes));
            return dict.OrderByDescending(kv => kv.Value.Bytes).Select(kv => new ProtocolStat(kv.Key, kv.Value.Bytes, kv.Value.Packets, kv.Value.Bytes * 100.0 / total)).ToList();
        }
    }

    public IReadOnlyList<TopTalker> GetTopTalkers(TalkerKind kind, int count)
    {
        lock (_lock)
        {
            var dict = kind switch { TalkerKind.Ip => _byIp, TalkerKind.Mac => _byMac, TalkerKind.Domain => _byDomain, _ => _byProcess };
            return dict.OrderByDescending(kv => kv.Value.Bytes).Take(count).Select(kv => new TopTalker(kv.Key, Label(kind, kv.Key), kv.Value.Bytes, kv.Value.Packets)).ToList();
        }
    }

    public (long BytesIn, long BytesOut) GetFlowBytes(FlowKey flow)
    {
        lock (_lock) return _flows.GetValueOrDefault(flow);
    }

    public string? ResolveName(IPAddress address)
    {
        lock (_lock) return _names.GetValueOrDefault(address);
    }

    private string Label(TalkerKind kind, string key)
    {
        if (kind == TalkerKind.Ip && IPAddress.TryParse(key, out var ip) && _names.TryGetValue(ip, out var n)) return $"{key} ({n})";
        return key;
    }

    private void LearnNames(PacketRecord p)
    {
        var d = p.Details;
        if (d.Dns is { IsResponse: true } dns)
        {
            string? qname = dns.Questions.FirstOrDefault()?.Name;
            foreach (var a in dns.Answers)
                if (a.Type is DnsTypes.A or DnsTypes.AAAA && IPAddress.TryParse(a.Data, out var ip))
                    _names[ip] = dns.IsMulticast ? a.Name : qname ?? a.Name;
            if (_names.Count > MaxMapEntries) _names.Clear();
        }
        if (d.Flow is { } flow)
        {
            string? n = d.Tls?.ServerName ?? d.Http?.Host;
            if (n is not null)
            {
                int colon = n.LastIndexOf(':');
                if (colon > 0 && !n.Contains(']')) n = n[..colon];
                _flowNames[flow] = n;
                var server = d.Tls?.ServerName is not null || d.Http?.IsRequest == true ? d.DstIp : d.SrcIp;
                if (server is not null) _names.TryAdd(server, n);
                if (_flowNames.Count > MaxMapEntries) _flowNames.Clear();
            }
        }
    }

    private enum Dir { In, Out, Other }

    private Dir Direction(PacketDetails d)
    {
        if (d.SrcIp is not null && _localIps.Contains(d.SrcIp)) return Dir.Out;
        if (d.DstIp is not null && _localIps.Contains(d.DstIp)) return Dir.In;
        if (d.SrcMac is not null && _localMacs.Contains(d.SrcMac)) return Dir.Out;
        if (d.DstMac is not null && _localMacs.Contains(d.DstMac)) return Dir.In;
        return Dir.Other;
    }

    private struct Bucket
    {
        public long Second, BytesIn, BytesOut, BytesOther, PacketsIn, PacketsOut, PacketsOther;

        public void Add(Dir dir, long bytes)
        {
            switch (dir)
            {
                case Dir.In: BytesIn += bytes; PacketsIn++; break;
                case Dir.Out: BytesOut += bytes; PacketsOut++; break;
                default: BytesOther += bytes; PacketsOther++; break;
            }
        }
    }

    private sealed class Counter
    {
        public long Bytes, Packets;
    }

    private static void Add(Dictionary<string, Counter> dict, string key, long bytes)
    {
        if (!dict.TryGetValue(key, out var c))
        {
            if (dict.Count >= MaxMapEntries) return;
            dict[key] = c = new Counter();
        }
        c.Bytes += bytes;
        c.Packets++;
    }

    private void AddToBucket(long second, Dir dir, long bytes)
    {
        if (second > _latestSecond) _latestSecond = second;
        if (second <= _latestSecond - RingSeconds) return; // too old for the ring
        ref var b = ref _ring[Mod(second)];
        if (b.Second != second) b = new Bucket { Second = second };
        b.Add(dir, bytes);
    }

    private void AddToRollup(long second, Dir dir, long bytes)
    {
        long minute = second / 60;
        if (minute != _rollupMinute)
        {
            if (_rollupMinute != long.MinValue && minute > _rollupMinute) PersistRollup(_rollupMinute, _rollup);
            if (minute < _rollupMinute) return;
            _rollupMinute = minute;
            _rollup = new Bucket { Second = minute * 60 };
        }
        _rollup.Add(dir, bytes);
    }

    private void PersistRollup(long minute, Bucket b)
    {
        if (_history is null) return;
        var snap = new TrafficSnapshot(DateTimeOffset.FromUnixTimeSeconds(minute * 60).UtcDateTime, TimeSpan.FromMinutes(1),
            b.BytesIn, b.BytesOut, b.BytesOther, b.PacketsIn, b.PacketsOut, b.PacketsOther);
        _ = Task.Run(async () =>
        {
            try { await _history.AddAsync(snap).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogWarning(ex, "Could not store traffic rollup"); }
        });
    }

    private static int Mod(long s) => (int)(((s % RingSeconds) + RingSeconds) % RingSeconds);

    /// <summary>Wall clock while capturing live; the newest packet's second when viewing older data (file replay).</summary>
    private long Anchor()
    {
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (_latestSecond == long.MinValue) return now;
        return Math.Abs(now - _latestSecond) < 60 ? Math.Max(now, _latestSecond) : _latestSecond;
    }

    private TrafficSnapshot BucketSnapshot(long s)
    {
        var ts = DateTimeOffset.FromUnixTimeSeconds(s).UtcDateTime;
        var b = _ring[Mod(s)];
        return b.Second == s && s > _latestSecond - RingSeconds
            ? new TrafficSnapshot(ts, TimeSpan.FromSeconds(1), b.BytesIn, b.BytesOut, b.BytesOther, b.PacketsIn, b.PacketsOut, b.PacketsOther)
            : TrafficSnapshot.Empty(ts, TimeSpan.FromSeconds(1));
    }

    private int _ticks;

    private void Tick()
    {
        TrafficSnapshot snap;
        lock (_lock)
        {
            long s = Anchor() - 1;
            if (s == _lastPublished) return;
            _lastPublished = s;
            snap = BucketSnapshot(s);
        }
        if (++_ticks % 2 == 0) RefreshProcesses();
        if (_ticks % 60 == 0) RefreshLocalIdentity();
        SnapshotReady?.Invoke(this, snap);
    }

    private void RefreshProcesses()
    {
        if (_connections is null) return;
        try
        {
            var map = new Dictionary<(TransportProtocol, string, int), string>();
            foreach (var c in _connections.GetConnections())
            {
                bool any = c.LocalAddress.Equals(IPAddress.Any) || c.LocalAddress.Equals(IPAddress.IPv6Any);
                map[(c.Protocol, any ? "*" : c.LocalAddress.ToString(), c.LocalPort)] = c.ProcessName;
            }
            lock (_lock) _processByEndpoint = map;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { _log.LogWarning(ex, "Connection table refresh failed"); }
    }

    private void RefreshLocalIdentity()
    {
        if (_adapters is null) return;
        var ips = new HashSet<IPAddress>();
        var macs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in _adapters.GetAdapters())
        {
            foreach (var s in a.IPv4Addresses.Concat(a.IPv6Addresses))
                if (IPAddress.TryParse(s.Split('%')[0], out var ip)) ips.Add(ip);
            if (a.MacAddress.Length == 17) macs.Add(a.MacAddress);
        }
        lock (_lock)
        {
            _localIps = ips;
            _localMacs = macs;
        }
    }

    private static bool IsBroadcastOrMulticast(IPAddress ip)
    {
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6) return ip.IsIPv6Multicast;
        var b = ip.GetAddressBytes();
        return b[0] >= 224 || b[3] == 255;
    }

    public static string NetworkName(PacketRecord p) => p.Details switch
    {
        { Arp: not null } => "ARP",
        { SrcIp.AddressFamily: System.Net.Sockets.AddressFamily.InterNetwork } => "IPv4",
        { SrcIp.AddressFamily: System.Net.Sockets.AddressFamily.InterNetworkV6 } => "IPv6",
        _ => "Other L2",
    };

    public static string TransportName(PacketRecord p) => p.Details.IpProtocol switch
    {
        6 => "TCP", 17 => "UDP", 1 => "ICMP", 58 => "ICMPv6", 2 => "IGMP", 47 => "GRE", 50 => "ESP", 0 when p.Details.Arp is not null => "ARP (no transport)", 0 => "None", var x => $"IP proto {x}",
    };

    public static string ApplicationName(PacketRecord p) => p.TopProtocol switch
    {
        ProtocolKind.Dns or ProtocolKind.Mdns or ProtocolKind.Llmnr or ProtocolKind.Http or ProtocolKind.Tls or ProtocolKind.Dhcp
            or ProtocolKind.Ssdp or ProtocolKind.NetBios or ProtocolKind.Ftp or ProtocolKind.Telnet or ProtocolKind.Ssh
            or ProtocolKind.Smb or ProtocolKind.Rdp or ProtocolKind.Ntp or ProtocolKind.Quic => p.TopProtocol switch
            {
                ProtocolKind.Tls => "TLS", ProtocolKind.Mdns => "mDNS", _ => p.TopProtocol.ToString().ToUpperInvariant(),
            },
        _ => WellKnownPort(p.Details.SrcPort, p.Details.DstPort) ?? "Other",
    };

    private static string? WellKnownPort(int src, int dst)
    {
        foreach (int port in (ReadOnlySpan<int>)[Math.Min(src, dst), Math.Max(src, dst)])
        {
            string? name = port switch
            {
                500 or 4500 => "IPsec", 1194 => "OpenVPN", 51820 => "WireGuard", 3478 or 3479 or 19302 => "STUN", 5060 or 5061 => "SIP",
                993 or 143 => "IMAP", 995 or 110 => "POP3", 587 or 465 or 25 => "SMTP", 389 or 636 => "LDAP", 88 => "Kerberos", 1900 => "SSDP",
                _ => null,
            };
            if (name is not null) return name;
        }
        return null;
    }

    public void Dispose() => _timer?.Dispose();
}
