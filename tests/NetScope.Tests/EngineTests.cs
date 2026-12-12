using System.Net;
using System.Text;
using NetScope.Analytics;
using NetScope.Application;
using NetScope.DeviceDiscovery;
using NetScope.Domain;
using NetScope.Infrastructure;
using NetScope.PacketCapture;
using NetScope.Protocols;
using NetScope.Security;
using NetScope.Security.Rules;
using static NetScope.Tests.PacketBuilder;

namespace NetScope.Tests;

internal sealed class MemorySettings : ISettingsStore
{
    public AppSettings Current { get; } = new();
    public event EventHandler? Changed;
    public void Save() => Changed?.Invoke(this, EventArgs.Empty);
}

internal sealed class FakeAdapters(params NetworkAdapterInfo[] list) : INetworkAdapterService
{
    public IReadOnlyList<NetworkAdapterInfo> GetAdapters() => list;
}

public class SecurityRuleTests
{
    private static readonly PacketDecoder Decoder = new();
    private static long _n;
    private static PacketRecord P(byte[] data, DateTime? at = null) => Decoder.Decode(Frame(data, at), Interlocked.Increment(ref _n));

    private static (SecurityEngine Engine, List<SecurityAlert> Raised, MemorySettings Settings) Engine()
    {
        var s = new MemorySettings();
        var e = new SecurityEngine(s);
        e.SetNetwork(["192.168.1.10"], ["192.168.1.1"]);
        var raised = new List<SecurityAlert>();
        e.AlertRaised += (_, a) => raised.Add(a);
        return (e, raised, s);
    }

    [Fact]
    public void Arp_spoof_of_gateway_is_critical()
    {
        var (e, raised, _) = Engine();
        e.OnPacket(P(Arp(2, MacB, "192.168.1.1", MacA, "192.168.1.10")));
        Assert.Empty(raised);
        e.OnPacket(P(Arp(1, "DE:AD:BE:EF:00:01", "192.168.1.1", Broadcast, "192.168.1.1")));
        var a = Assert.Single(raised);
        Assert.Equal(Severity.Critical, a.Severity);
        Assert.Equal(SecurityRuleIds.ArpSpoof, a.RuleId);
        Assert.Contains("DE:AD:BE:EF:00:01", a.Description);
        Assert.NotEmpty(a.EvidencePackets);
    }

    [Fact]
    public void Mac_claiming_gateway_and_other_ip_raises_mitm()
    {
        var (e, raised, _) = Engine();
        e.OnPacket(P(Arp(2, MacB, "192.168.1.66", MacA, "192.168.1.10")));
        e.OnPacket(P(Arp(2, MacB, "192.168.1.1", MacA, "192.168.1.10")));
        Assert.Contains(raised, a => a.Title.Contains("answers for the router"));
    }

    [Fact]
    public void Port_scan_detected_above_threshold_and_cooldown_suppresses_repeats()
    {
        var (e, raised, s) = Engine();
        s.Current.PortScanThreshold = 10;
        var t = DateTime.UtcNow;
        for (int port = 1; port <= 30; port++)
            e.OnPacket(P(Ethernet(MacB, MacA, 0x0800, Ipv4("203.0.113.5", "192.168.1.10", 6, Tcp(40000, (ushort)port, 0x02))), t.AddMilliseconds(port)));
        var a = Assert.Single(raised.Where(x => x.RuleId == SecurityRuleIds.PortScan));
        Assert.Equal(Severity.High, a.Severity);
        Assert.Equal("203.0.113.5", a.SourceIp);
    }

    [Fact]
    public void Normal_browsing_does_not_trigger_port_scan()
    {
        var (e, raised, _) = Engine();
        for (int i = 0; i < 50; i++)
            e.OnPacket(P(Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "93.184.216.34", 6, Tcp((ushort)(50000 + i), 443, 0x02)))));
        Assert.DoesNotContain(raised, a => a.RuleId == SecurityRuleIds.PortScan);
    }

    [Fact]
    public void Disabled_rule_is_skipped()
    {
        var (e, raised, s) = Engine();
        s.Current.RuleCleartext = false;
        e.OnPacket(P(Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "192.168.1.5", 6, Tcp(5000, 21, 0x18, Encoding.ASCII.GetBytes("USER bob\r\n"))))));
        Assert.Empty(raised);
        s.Current.RuleCleartext = true;
        e.OnPacket(P(Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "192.168.1.5", 6, Tcp(5000, 21, 0x18, Encoding.ASCII.GetBytes("USER bob\r\n"))))));
        Assert.Equal("Unencrypted login: FTP", Assert.Single(raised).Title);
    }

    [Theory]
    [InlineData("www.google.com", false)]
    [InlineData("x7f9qk2zt8vbn3mw4lpr.example.com", true)]
    [InlineData("aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldCBtZXNzYWdlIGV4ZmlsdHJh.tunnel.example.org", true)]
    public void Dns_tunnel_and_dga_heuristics(string name, bool expected)
    {
        var (e, raised, _) = Engine();
        e.OnPacket(P(Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "1.1.1.1", 17, Udp(5000, 53, Dns(1, false, name, DnsTypes.A))))));
        Assert.Equal(expected, raised.Any(a => a.RuleId == SecurityRuleIds.DnsTunnel));
    }

    [Fact]
    public void Entropy_is_computed_in_bits() => Assert.Equal(2.0, DnsTunnelRule.Entropy("abcd"), 6);

    [Fact]
    public void New_device_alert_and_acknowledge_dismiss()
    {
        var (e, raised, _) = Engine();
        e.OnNewDevice(new DiscoveredDevice { IpAddress = "192.168.1.99", MacAddress = MacB, Vendor = "Espressif" });
        var a = Assert.Single(raised);
        e.Acknowledge(a.Id);
        Assert.True(e.Alerts.Single().IsAcknowledged);
        e.Dismiss(a.Id);
        Assert.Empty(e.Alerts);
    }
}

public class DiscoveryEngineTests
{
    private static NetworkAdapterInfo Adapter() => new("id", "Ethernet", "NIC", "AA:BB:CC:DD:EE:FF", "Ethernet", true, false, 1_000_000_000,
        ["192.168.1.10"], [], [24], ["192.168.1.1"], ["192.168.1.1"]);

    [Fact]
    public void Registry_merges_ip_only_then_mac_and_follows_dhcp_renumbering()
    {
        var r = new DeviceRegistry(m => m?.StartsWith("24:0A:C4") == true ? "Espressif Inc." : null) { Adapter = Adapter() };
        var now = DateTimeOffset.Now;
        var a = r.Merge(new DeviceObservation("192.168.1.50", DiscoverySource.Traffic), now);
        Assert.True(a.Created);
        var b = r.Merge(new DeviceObservation("192.168.1.50", DiscoverySource.Arp) { Mac = "24:0a:c4:11:22:33" }, now);
        Assert.Same(a.Device, b.Device);
        Assert.Equal("24:0A:C4:11:22:33", b.Device.MacAddress);
        Assert.Equal("Espressif Inc.", b.Device.Vendor);
        Assert.Equal(DeviceType.IoT, b.Device.DeviceType);

        var c = r.Merge(new DeviceObservation("192.168.1.77", DiscoverySource.Dhcp) { Mac = "24:0A:C4:11:22:33", Hostname = "plug" }, now);
        Assert.Same(a.Device, c.Device);
        Assert.Equal("192.168.1.77", c.Device.IpAddress);
        Assert.Null(r.FindByIp("192.168.1.50"));
        Assert.Equal(DiscoverySource.Traffic | DiscoverySource.Arp | DiscoverySource.Dhcp, c.Device.Sources);
        Assert.Single(r.Snapshot());
    }

    [Fact]
    public void New_device_flag_only_after_baseline()
    {
        var r = new DeviceRegistry { Adapter = Adapter() };
        Assert.False(r.Merge(new DeviceObservation("192.168.1.2", DiscoverySource.Arp) { Mac = "00:11:22:33:44:01" }, DateTimeOffset.Now).IsNewDevice);
        r.CompleteBaseline();
        Assert.False(r.Merge(new DeviceObservation("192.168.1.2", DiscoverySource.Arp) { Mac = "00:11:22:33:44:01" }, DateTimeOffset.Now).IsNewDevice);
        Assert.True(r.Merge(new DeviceObservation("192.168.1.3", DiscoverySource.Arp) { Mac = "00:11:22:33:44:02" }, DateTimeOffset.Now).IsNewDevice);
    }

    [Fact]
    public void Import_marks_offline_and_establishes_baseline()
    {
        var r = new DeviceRegistry();
        r.Import([new DiscoveredDevice { IpAddress = "192.168.1.5", MacAddress = "00:11:22:33:44:55", IsOnline = true }]);
        Assert.True(r.BaselineComplete);
        var d = Assert.Single(r.Snapshot());
        Assert.False(d.IsOnline);
        Assert.True(d.Sources.HasFlag(DiscoverySource.Stored));
    }

    [Theory]
    [InlineData(null, "00:00:00:00:00:00")]
    [InlineData(null, "FF:FF:FF:FF:FF:FF")]
    [InlineData(null, "01:00:5E:00:00:FB")]
    [InlineData("00:11:22:33:44:55", "00-11-22-33-44-55")]
    public void Usable_mac_filters_non_unicast(string? expected, string mac) => Assert.Equal(expected, DeviceRegistry.UsableMac(mac));

    [Fact]
    public void Gateway_and_localhost_are_classified()
    {
        var r = new DeviceRegistry { Adapter = Adapter() };
        Assert.Equal(DeviceType.Gateway, r.Merge(new DeviceObservation("192.168.1.1", DiscoverySource.Arp) { Mac = "00:11:22:33:44:01" }, DateTimeOffset.Now).Device.DeviceType);
        Assert.Equal(DeviceType.LocalHost, r.Merge(new DeviceObservation("192.168.1.10", DiscoverySource.ActiveScan), DateTimeOffset.Now).Device.DeviceType);
    }

    [Fact]
    public void Fingerprinter_heuristics()
    {
        DiscoveredDevice D(string vendor = "Unknown", int? ttl = null, string? host = null, int[]? ports = null, string[]? svcs = null)
        {
            var d = new DiscoveredDevice { IpAddress = "1.1.1.1", Vendor = vendor, Ttl = ttl, Hostname = host };
            foreach (var p in ports ?? []) d.OpenPorts.Add(p);
            foreach (var s in svcs ?? []) d.Services.Add(s);
            return d;
        }
        Assert.Equal(DeviceType.Printer, DeviceFingerprinter.Guess(D(ports: [9100])).Type);
        Assert.Equal(DeviceType.MediaDevice, DeviceFingerprinter.Guess(D(svcs: ["_googlecast._tcp"])).Type);
        Assert.Equal((DeviceType.Computer, "Windows"), DeviceFingerprinter.Guess(D(ttl: 128, ports: [3389])));
        Assert.Equal(DeviceType.Phone, DeviceFingerprinter.Guess(D("Apple, Inc.", host: "Johns-iPhone")).Type);
        Assert.Equal(DeviceType.NetworkDevice, DeviceFingerprinter.Guess(D("Ubiquiti Inc")).Type);
        Assert.Equal("Linux / Unix / macOS", DeviceFingerprinter.Guess(D(ttl: 63)).Os);
    }

    [Fact]
    public void Passive_observer_learns_from_arp_dhcp_and_mdns_but_ignores_remote_hosts()
    {
        var svc = new LocalNetworkDiscoveryService(new FakeAdapters(Adapter()));
        var obs = new PassiveDiscoveryObserver(svc, new FakeAdapters(Adapter()));
        var dec = new PacketDecoder();
        long n = 0;
        void Feed(byte[] f) => obs.OnPacket(dec.Decode(Frame(f), ++n));

        Feed(Arp(1, "00:11:22:33:44:01", "192.168.1.20", "00:00:00:00:00:00", "192.168.1.1"));
        Feed(Ethernet(Broadcast, "00:11:22:33:44:02", 0x0800, Ipv4("0.0.0.0", "255.255.255.255", 17, Udp(68, 67, Dhcp(3, "00:11:22:33:44:02", "kitchen-pi", "192.168.1.21")))));
        Feed(Ethernet("01:00:5E:00:00:FB", "00:11:22:33:44:03", 0x0800, Ipv4("192.168.1.22", "224.0.0.251", 17,
            Udp(5353, 5353, Dns(0, true, "tv.local", DnsTypes.A, 0, (DnsTypes.A, Ip("192.168.1.22")))))));
        Feed(Ethernet(MacA, "00:11:22:33:44:01", 0x0800, Ipv4("8.8.8.8", "192.168.1.10", 17, Udp(53, 5000, [0]))));

        var devices = svc.Devices.ToDictionary(d => d.IpAddress);
        Assert.Equal(3, devices.Count);
        Assert.Equal("00:11:22:33:44:01", devices["192.168.1.20"].MacAddress);
        Assert.Equal("kitchen-pi", devices["192.168.1.21"].Hostname);
        Assert.Equal("tv", devices["192.168.1.22"].Hostname);
        Assert.False(devices.ContainsKey("8.8.8.8"));
        svc.Dispose();
    }
}

public class AnalyticsTests
{
    private static readonly PacketDecoder Decoder = new();

    [Fact]
    public void Names_ipsec_and_igmp()
    {
        var esp = Decoder.Decode(Frame(Ethernet(MacA, MacB, 0x0800, Ipv4("192.168.1.10", "80.96.122.118", 17, Udp(4500, 4500, new byte[64]))), DateTime.UtcNow), 1);
        Assert.Equal("IPsec", TrafficAnalyticsEngine.ApplicationName(esp));
        var igmp = Decoder.Decode(Frame(Ethernet(MacA, MacB, 0x0800, Ipv4("192.168.1.10", "224.0.0.22", 2, new byte[8])), DateTime.UtcNow), 2);
        Assert.Equal("IGMP", TrafficAnalyticsEngine.TransportName(igmp));
        var unknown = Decoder.Decode(Frame(Ethernet(MacA, MacB, 0x0800, Ipv4("192.168.1.10", "10.0.0.1", 17, Udp(40000, 40001, new byte[8]))), DateTime.UtcNow), 3);
        Assert.Equal("Other", TrafficAnalyticsEngine.ApplicationName(unknown));
    }

    [Fact]
    public void Buckets_direction_protocols_and_talkers()
    {
        using var a = new TrafficAnalyticsEngine(startTimer: false);
        a.SetLocalIdentity([IPAddress.Parse("192.168.1.10")], [MacA]);
        var t = DateTime.UtcNow.AddSeconds(-2);
        long n = 0;
        void Feed(byte[] f, DateTime at) => a.OnPacket(Decoder.Decode(Frame(f, at), ++n));

        // DNS answer teaches example.com = 93.184.216.34
        Feed(Ethernet(MacA, MacB, 0x0800, Ipv4("1.1.1.1", "192.168.1.10", 17, Udp(53, 5000, Dns(1, true, "example.com", DnsTypes.A, 0, (DnsTypes.A, Ip("93.184.216.34")))))), t);
        for (int i = 0; i < 5; i++)
            Feed(Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "93.184.216.34", 6, Tcp(50000, 443, 0x18, new byte[100]))), t.AddMilliseconds(i));
        Feed(Ethernet(MacA, MacB, 0x0800, Ipv4("93.184.216.34", "192.168.1.10", 6, Tcp(443, 50000, 0x18, new byte[1000]))), t.AddSeconds(1));

        var totals = a.GetTotals(TimeSpan.FromSeconds(10));
        Assert.Equal(7, totals.TotalPackets);
        Assert.Equal(5, totals.PacketsOut);
        Assert.Equal(2, totals.PacketsIn);
        Assert.Equal(10, a.GetSeries(TimeSpan.FromSeconds(10)).Count);

        Assert.Contains(a.GetProtocolStats(ProtocolLayer.Transport), s => s.Name == "TCP" && s.Packets == 6);
        Assert.Equal("example.com", a.GetTopTalkers(TalkerKind.Domain, 5).First().Key);
        Assert.Equal("example.com", a.ResolveName(IPAddress.Parse("93.184.216.34")));
        Assert.Contains("example.com", a.GetTopTalkers(TalkerKind.Ip, 5).First(x => x.Key == "93.184.216.34").Label);

        var flow = FlowKey.Create(TransportProtocol.Tcp, IPAddress.Parse("192.168.1.10"), 50000, IPAddress.Parse("93.184.216.34"), 443);
        var (bin, bout) = a.GetFlowBytes(flow);
        Assert.True(bout > 0 && bin > bout);

        a.Reset();
        Assert.Equal(0, a.TotalPackets);
    }

    [Fact]
    public void Flow_key_is_direction_independent()
    {
        var x = FlowKey.Create(TransportProtocol.Udp, IPAddress.Parse("10.0.0.2"), 5, IPAddress.Parse("10.0.0.1"), 9);
        var y = FlowKey.Create(TransportProtocol.Udp, IPAddress.Parse("10.0.0.1"), 9, IPAddress.Parse("10.0.0.2"), 5);
        Assert.Equal(x, y);
    }
}

public class PipelineTests
{
    private sealed class Collector : IPacketObserver
    {
        public List<PacketRecord> Seen { get; } = [];
        public int Resets;
        public void OnPacket(PacketRecord p) { lock (Seen) Seen.Add(p); }
        public void Reset() => Resets++;
    }

    private sealed class Throwing : IPacketObserver
    {
        public void OnPacket(PacketRecord p) => throw new InvalidOperationException("boom");
        public void Reset() { }
    }

    [Fact]
    public async Task Pipeline_decodes_stores_and_isolates_observer_failures()
    {
        var store = new RingPacketStore(100);
        using var pipe = new PacketPipeline(new PacketDecoder(), store);
        var c = new Collector();
        pipe.AddObserver(new Throwing());
        pipe.AddObserver(c);
        for (int i = 0; i < 250; i++) pipe.Post(Frame(Arp(1, MacA, "10.0.0.1", "00:00:00:00:00:00", "10.0.0.2")));
        await pipe.FlushAsync();

        Assert.Equal(250, c.Seen.Count);
        Assert.Equal(100, store.Count);
        Assert.Equal(250, store.LastNumber);
        Assert.True(store.TryGet(250, out var last) && last!.Number == 250);
        Assert.False(store.TryGet(100, out _));
        Assert.Equal(Enumerable.Range(241, 10).Select(i => (long)i), store.GetAfter(240, 50).Select(p => p.Number));

        pipe.Reset();
        Assert.Equal(1, c.Resets);
        Assert.Equal(0, store.Count);
    }

    [Fact]
    public async Task Bounded_channel_drops_oldest_when_consumer_is_slow()
    {
        var gate = new ManualResetEventSlim(false);
        var slow = new BlockingDecoder(gate);
        using var pipe = new PacketPipeline(slow, new RingPacketStore(100_000));
        var frame = Frame(new byte[60]);
        for (int i = 0; i < PacketPipeline.ChannelCapacity + 500; i++) pipe.Post(frame);
        gate.Set();
        await pipe.FlushAsync();
        Assert.True(pipe.Dropped >= 400, $"dropped {pipe.Dropped}");
        Assert.Equal(PacketPipeline.ChannelCapacity + 500, pipe.Processed + pipe.Dropped);
    }

    private sealed class BlockingDecoder(ManualResetEventSlim gate) : IPacketDecoder
    {
        private readonly PacketDecoder _inner = new();
        public PacketRecord Decode(RawFrame frame, long number) { gate.Wait(); return _inner.Decode(frame, number); }
        public ProtocolLayerNode BuildTree(PacketRecord packet) => _inner.BuildTree(packet);
    }

    [Fact]
    public void Factory_prefers_npcap_then_raw_socket_then_connection_table()
    {
        var adapter = new NetworkAdapterInfo("id", "Eth", "NIC", "AA:BB:CC:DD:EE:FF", "Ethernet", true, false, 0, ["10.0.0.2"], [], [24], [], []);
        var s = new MemorySettings();
        using var pipe = new PacketPipeline(new PacketDecoder(), new RingPacketStore(16));
        var files = new PcapFileService();

        var all = new CaptureProviderFactory(s, files, pipe) { NpcapAvailable = () => true, IsAdministrator = () => true }.CreateLiveCandidates(adapter, null).ToList();
        Assert.Equal(["Npcap", "Raw socket", "Connection monitor"], all.Select(p => p.Name));

        var user = new CaptureProviderFactory(s, files, pipe) { NpcapAvailable = () => false, IsAdministrator = () => false }.CreateLiveCandidates(adapter, null).ToList();
        var only = Assert.Single(user);
        Assert.True(only.Capabilities.HasFlag(CaptureCapabilities.FlowStatisticsOnly));
        Assert.NotEmpty(only.Limitations);

        var badReport = new CompatibilityReport(DateTimeOffset.Now, [new CompatibilityCheck(CheckNames.Npcap, CheckStatus.Unavailable, "missing")]);
        var noNpcap = new CaptureProviderFactory(s, files, pipe) { NpcapAvailable = () => true, IsAdministrator = () => true }.CreateLiveCandidates(adapter, badReport).ToList();
        Assert.Equal("Raw socket", noNpcap[0].Name);
    }
}

/// <summary>End-to-end: a generated .pcap replayed through capture service → pipeline → analytics, security and passive discovery.</summary>
public class ReplayIntegrationTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("netscope-replay").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public async Task Replayed_capture_feeds_every_engine()
    {
        var adapter = new NetworkAdapterInfo("id", "Ethernet", "NIC", MacA, "Ethernet", true, false, 0, ["192.168.1.10"], [], [24], ["192.168.1.1"], []);
        var t = DateTime.UtcNow.AddMinutes(-10);
        var frames = new List<byte[]>
        {
            Arp(2, MacB, "192.168.1.1", MacA, "192.168.1.10"),
            Ethernet(MacA, MacB, 0x0800, Ipv4("1.1.1.1", "192.168.1.10", 17, Udp(53, 5000, Dns(9, true, "netscope.test", DnsTypes.A, 0, (DnsTypes.A, Ip("198.51.100.7")))))),
            Ethernet(MacB, MacA, 0x0800, Ipv4("192.168.1.10", "198.51.100.7", 6, Tcp(50000, 443, 0x18, TlsClientHello("netscope.test")))),
            Arp(1, "DE:AD:BE:EF:00:01", "192.168.1.1", Broadcast, "192.168.1.1"),
        };
        var path = Path.Combine(_dir, "replay.pcap");
        using (var w = new PcapWriter(path))
            for (int i = 0; i < frames.Count; i++) w.Write(t.AddSeconds(i), 1, frames[i], frames[i].Length);

        var settings = new MemorySettings();
        var adapters = new FakeAdapters(adapter);
        var store = new RingPacketStore(1000);
        using var pipeline = new PacketPipeline(new PacketDecoder(), store, settings);
        using var analytics = new TrafficAnalyticsEngine(adapters, startTimer: false);
        var security = new SecurityEngine(settings, adapters);
        using var discovery = new LocalNetworkDiscoveryService(adapters, new OuiLookup(Path.Combine(_dir, "none.gz"), null), settings);
        pipeline.AddObserver(analytics);
        pipeline.AddObserver(security);
        pipeline.AddObserver(new PassiveDiscoveryObserver(discovery, adapters));

        var files = new PcapFileService();
        await using var capture = new CaptureService(new CaptureProviderFactory(settings, files, pipeline), pipeline, settings);
        await capture.OpenFileAsync(path);
        await ((PcapFileReplayProvider)capture.Provider!).Completion;
        await pipeline.FlushAsync();

        Assert.Equal(VisibilityLevel.ImportedCapture, capture.Provider!.Visibility);
        Assert.Equal(4, store.Count);
        Assert.Equal(4, analytics.TotalPackets);
        Assert.Equal("netscope.test", analytics.GetTopTalkers(TalkerKind.Domain, 3).First().Key);
        Assert.Contains(security.Alerts, a => a.RuleId == SecurityRuleIds.ArpSpoof && a.Severity == Severity.Critical);
        Assert.Contains(discovery.Devices, d => d.IpAddress == "192.168.1.1");
    }
}
