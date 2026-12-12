using System.Net;
using System.Text;
using NetScope.Domain;
using NetScope.Protocols;
using static NetScope.Tests.PacketBuilder;

namespace NetScope.Tests;

public class ProtocolDissectorTests
{
    private static readonly PacketDecoder Decoder = new();
    private static PacketRecord Decode(byte[] data, int linkType = 1) => Decoder.Decode(Frame(data, linkType: linkType), 1);

    private static byte[] TcpFrame(string src, string dst, ushort sport, ushort dport, byte flags, byte[]? payload = null) =>
        Ethernet(MacB, MacA, 0x0800, Ipv4(src, dst, 6, Tcp(sport, dport, flags, payload)));

    private static byte[] UdpFrame(string src, string dst, ushort sport, ushort dport, byte[] payload) =>
        Ethernet(MacB, MacA, 0x0800, Ipv4(src, dst, 17, Udp(sport, dport, payload)));

    [Fact]
    public void Arp_request_reply_and_gratuitous()
    {
        var req = Decode(Arp(1, MacA, "192.168.1.10", "00:00:00:00:00:00", "192.168.1.1"));
        Assert.Equal(ProtocolKind.Arp, req.TopProtocol);
        Assert.Equal("Who has 192.168.1.1? Tell 192.168.1.10", req.Info);
        Assert.True(req.Details.Arp!.IsRequest);
        Assert.Equal(MacA, req.Details.Arp.SenderMac);

        var reply = Decode(Arp(2, MacB, "192.168.1.1", MacA, "192.168.1.10"));
        Assert.Equal($"192.168.1.1 is at {MacB}", reply.Info);

        var grat = Decode(Arp(1, MacB, "192.168.1.1", Broadcast, "192.168.1.1"));
        Assert.True(grat.Details.Arp!.IsGratuitous);
        Assert.Contains("Gratuitous", grat.Info);
        Assert.False(grat.Details.Malformed);
    }

    [Fact]
    public void Tcp_syn_over_ipv4_sets_flags_ports_ttl_and_tree()
    {
        var p = Decode(TcpFrame("10.0.0.2", "93.184.216.34", 51000, 443, 0x02));
        var d = p.Details;
        Assert.Equal(ProtocolKind.Tcp, p.TopProtocol);
        Assert.Equal(TcpFlags.Syn, d.TcpFlags);
        Assert.Equal(51000, d.SrcPort);
        Assert.Equal(443, d.DstPort);
        Assert.Equal(64, d.Ttl);
        Assert.Equal("10.0.0.2", p.Source);
        Assert.Contains("[SYN]", p.Info);
        Assert.NotNull(d.Flow);

        var tree = Decoder.BuildTree(p);
        Assert.Collection(tree.Children,
            e => Assert.StartsWith("Ethernet II", e.Name),
            ip => { Assert.StartsWith("Internet Protocol Version 4", ip.Name); Assert.Contains(ip.Fields, f => f.Name == "Flags" && f.Value.Contains("Don't fragment")); },
            tcp => { Assert.StartsWith("Transmission Control Protocol", tcp.Name); Assert.Equal(34, tcp.Offset); });
    }

    [Fact]
    public void Vlan_tagged_frame_is_unwrapped()
    {
        var p = Decode(Ethernet(MacB, MacA, 0x0800, Ipv4("10.0.0.1", "10.0.0.2", 17, Udp(1000, 2000, [1, 2, 3])), vlan: 42));
        Assert.Equal((ushort)42, p.Details.VlanId);
        Assert.Equal(ProtocolKind.Udp, p.TopProtocol);
        Assert.Equal("10.0.0.2", p.Destination);
    }

    [Fact]
    public void Ipv6_icmpv6_neighbor_solicitation()
    {
        var icmp = new byte[24];
        icmp[0] = 135;
        IPAddress.Parse("fe80::2").GetAddressBytes().CopyTo(icmp, 8);
        var p = Decode(Ethernet("33:33:FF:00:00:02", MacA, 0x86DD, Ipv6("fe80::1", "ff02::1:ff00:2", 58, icmp)));
        Assert.Equal(ProtocolKind.IcmpV6, p.TopProtocol);
        Assert.Equal("Neighbor solicitation for fe80::2", p.Info);
        Assert.Equal(IPAddress.Parse("fe80::1"), p.Details.SrcIp);
    }

    [Fact]
    public void Raw_ip_link_type_is_supported()
    {
        var p = Decode(Ipv4("10.0.0.1", "8.8.8.8", 1, [8, 0, 0, 0, 0, 1, 0, 7]), linkType: 101);
        Assert.Equal(ProtocolKind.Icmp, p.TopProtocol);
        Assert.StartsWith("Echo (ping) request", p.Info);
    }

    [Fact]
    public void Dns_query_and_compressed_response()
    {
        var q = Decode(UdpFrame("10.0.0.2", "1.1.1.1", 53000, 53, Dns(0x1A2B, false, "example.com", DnsTypes.A)));
        Assert.Equal(ProtocolKind.Dns, q.TopProtocol);
        Assert.Equal("Standard query 0x1A2B A example.com", q.Info);
        Assert.Equal("example.com", Assert.Single(q.Details.Dns!.Questions).Name);

        var cname = DnsName("edge.example.net");
        var r = Decode(UdpFrame("1.1.1.1", "10.0.0.2", 53, 53000, Dns(0x1A2B, true, "example.com", DnsTypes.A, 0,
            (DnsTypes.CNAME, cname), (DnsTypes.A, Ip("93.184.216.34")), (DnsTypes.AAAA, Ip("2606:2800::1")))));
        var dns = r.Details.Dns!;
        Assert.True(dns.IsResponse);
        Assert.Equal(3, dns.Answers.Count);
        Assert.Equal("edge.example.net", dns.Answers[0].Data);
        Assert.Equal("example.com", dns.Answers[1].Name); // via compression pointer
        Assert.Equal("93.184.216.34", dns.Answers[1].Data);
        Assert.Equal("2606:2800::1", dns.Answers[2].Data);
        Assert.Contains("A 93.184.216.34", r.Info);
    }

    [Fact]
    public void Dns_nxdomain_is_detected()
    {
        var r = Decode(UdpFrame("1.1.1.1", "10.0.0.2", 53, 53000, Dns(7, true, "nope.invalid", DnsTypes.A, 3)));
        Assert.True(r.Details.Dns!.IsNxDomain);
        Assert.Contains("No such name", r.Info);
    }

    [Fact]
    public void Dns_pointer_loop_is_reported_as_malformed_not_thrown()
    {
        var msg = Dns(1, true, "a.com", DnsTypes.A, 0, (DnsTypes.CNAME, [0xC0, 0x29]));
        // make the CNAME rdata point at itself
        int rdataOffset = msg.Length - 2;
        msg[^1] = (byte)rdataOffset;
        var p = Decode(UdpFrame("1.1.1.1", "10.0.0.2", 53, 5000, msg));
        Assert.True(p.Details.Malformed);
        Assert.Contains(Decoder.BuildTree(p).Children, c => c.Name.StartsWith("[Malformed"));
    }

    [Fact]
    public void Mdns_response_is_multicast()
    {
        var p = Decode(UdpFrame("192.168.1.30", "224.0.0.251", 5353, 5353, Dns(0, true, "living-room.local", DnsTypes.A, 0, (DnsTypes.A, Ip("192.168.1.30")))));
        Assert.Equal(ProtocolKind.Mdns, p.TopProtocol);
        Assert.True(p.Details.Dns!.IsMulticast);
    }

    [Fact]
    public void Http_request_with_basic_auth_is_flagged_and_redacted()
    {
        var req = Encoding.ASCII.GetBytes("GET /admin HTTP/1.1\r\nHost: router.lan\r\nUser-Agent: curl/8.0\r\nAuthorization: Basic dXNlcjpwYXNz\r\n\r\n");
        var p = Decode(TcpFrame("192.168.1.10", "192.168.1.1", 50000, 80, 0x18, req));
        var h = p.Details.Http!;
        Assert.Equal(ProtocolKind.Http, p.TopProtocol);
        Assert.Equal("GET", h.Method);
        Assert.Equal("/admin", h.Uri);
        Assert.Equal("router.lan", h.Host);
        Assert.Equal("curl/8.0", h.UserAgent);
        Assert.True(h.HasBasicAuth);
        Assert.Equal("HTTP Basic authentication", p.Details.CleartextCredentialProtocol);
        Assert.Equal("GET /admin (Host: router.lan)", p.Info);
        var http = Decoder.BuildTree(p).Children.Single(c => c.Name.StartsWith("Hypertext"));
        Assert.DoesNotContain(http.Fields, f => f.Value.Contains("dXNlcjpwYXNz"));
    }

    [Fact]
    public void Http_response_status()
    {
        var p = Decode(TcpFrame("192.168.1.1", "192.168.1.10", 80, 50000, 0x18, Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n")));
        Assert.Equal(404, p.Details.Http!.StatusCode);
        Assert.Equal("text/html", p.Details.Http.ContentType);
    }

    [Fact]
    public void Tls_client_hello_extracts_sni_alpn_and_versions()
    {
        var p = Decode(TcpFrame("10.0.0.2", "142.250.1.1", 50123, 443, 0x18, TlsClientHello("www.google.com", "h2", "http/1.1")));
        var tls = p.Details.Tls!;
        Assert.Equal(ProtocolKind.Tls, p.TopProtocol);
        Assert.Equal("www.google.com", tls.ServerName);
        Assert.Equal(["h2", "http/1.1"], tls.Alpn);
        Assert.Contains((ushort)0x1301, tls.CipherSuites);
        Assert.Contains((ushort)0x0304, tls.SupportedVersions);
        Assert.Equal("Client Hello (SNI=www.google.com)", p.Info);
    }

    [Fact]
    public void Dhcp_request_with_hostname()
    {
        var p = Decode(Ethernet(Broadcast, MacA, 0x0800, Ipv4("0.0.0.0", "255.255.255.255", 17, Udp(68, 67, Dhcp(3, MacA, "kitchen-pi", "192.168.1.77")))));
        var dhcp = p.Details.Dhcp!;
        Assert.Equal(ProtocolKind.Dhcp, p.TopProtocol);
        Assert.Equal("Request", dhcp.MessageTypeName);
        Assert.Equal("kitchen-pi", dhcp.Hostname);
        Assert.Equal(MacA, dhcp.ClientMac);
        Assert.Equal(IPAddress.Parse("192.168.1.77"), dhcp.RequestedIp);
    }

    [Fact]
    public void Ssdp_notify_and_ftp_credentials()
    {
        var ssdp = Decode(UdpFrame("192.168.1.40", "239.255.255.250", 1900, 1900,
            Encoding.ASCII.GetBytes("NOTIFY * HTTP/1.1\r\nSERVER: Linux UPnP/1.0 Sonos/70\r\nNT: upnp:rootdevice\r\nLOCATION: http://192.168.1.40:1400/xml\r\n\r\n")));
        Assert.Equal("Linux UPnP/1.0 Sonos/70", ssdp.Details.Ssdp!.Server);
        Assert.Equal("upnp:rootdevice", ssdp.Details.Ssdp.SearchTarget);

        var ftp = Decode(TcpFrame("192.168.1.10", "192.168.1.5", 50000, 21, 0x18, Encoding.ASCII.GetBytes("PASS hunter2\r\n")));
        Assert.Equal("FTP", ftp.Details.CleartextCredentialProtocol);
        Assert.DoesNotContain("hunter2", ftp.Info);
    }

    [Fact]
    public void Netbios_registration_sets_name()
    {
        var nb = new List<byte>();
        nb.AddRange(U16(0x1234)); nb.AddRange(U16(0x2910)); nb.AddRange(U16(1)); nb.AddRange(U16(0)); nb.AddRange(U16(0)); nb.AddRange(U16(1));
        nb.Add(32);
        var name = "DESKTOP-ABC".PadRight(15) + "\0";
        foreach (var c in Encoding.ASCII.GetBytes(name)) { nb.Add((byte)('A' + (c >> 4))); nb.Add((byte)('A' + (c & 0xF))); }
        nb.Add(0); nb.AddRange(U16(0x20)); nb.AddRange(U16(1));
        var p = Decode(UdpFrame("192.168.1.50", "192.168.1.255", 137, 137, nb.ToArray()));
        Assert.Equal("DESKTOP-ABC", p.Details.NetBiosName);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(20)]
    [InlineData(37)]
    [InlineData(50)]
    public void Truncated_frames_never_throw(int cut)
    {
        var full = TcpFrame("10.0.0.2", "1.2.3.4", 1, 443, 0x18, TlsClientHello("a.example"));
        var data = full.Take(Math.Min(cut, full.Length)).ToArray();
        var p = Decoder.Decode(new NetScope.Application.RawFrame(DateTime.UtcNow, 1, data, data.Length, "t"), 1);
        Assert.NotNull(p.Protocol);
        Decoder.BuildTree(p);
    }

    [Fact]
    public void Snap_length_cut_is_not_marked_malformed()
    {
        var full = TcpFrame("10.0.0.2", "1.2.3.4", 1, 80, 0x18, Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: x\r\n\r\n"));
        var p = Decoder.Decode(new NetScope.Application.RawFrame(DateTime.UtcNow, 1, full[..30], full.Length, "t"), 1);
        Assert.False(p.Details.Malformed);
    }

    [Fact]
    public void Random_garbage_is_survived()
    {
        var rnd = new Random(42);
        for (int i = 0; i < 2000; i++)
        {
            var data = new byte[rnd.Next(0, 200)];
            rnd.NextBytes(data);
            if (data.Length > 13) { data[12] = 0x08; data[13] = 0x00; }
            if (data.Length > 14) data[14] = 0x45;
            var p = Decoder.Decode(new NetScope.Application.RawFrame(DateTime.UtcNow, 1, data, data.Length, "t"), i);
            Decoder.BuildTree(p);
        }
    }
}

public class DisplayFilterTests
{
    private static readonly PacketDecoder Decoder = new();
    private static readonly PacketRecord Dns = Decoder.Decode(PacketBuilder.Frame(PacketBuilder.Ethernet(PacketBuilder.MacB, PacketBuilder.MacA, 0x0800,
        PacketBuilder.Ipv4("10.0.0.2", "1.1.1.1", 17, PacketBuilder.Udp(5000, 53, PacketBuilder.Dns(1, false, "example.com", DnsTypes.A))))), 1);
    private static readonly PacketRecord Syn = Decoder.Decode(PacketBuilder.Frame(PacketBuilder.Ethernet(PacketBuilder.MacB, PacketBuilder.MacA, 0x0800,
        PacketBuilder.Ipv4("10.0.0.2", "93.184.216.34", 6, PacketBuilder.Tcp(5000, 443, 0x02)))), 2);

    [Theory]
    [InlineData("", true, true)]
    [InlineData("dns", true, false)]
    [InlineData("tcp", false, true)]
    [InlineData("!tcp", true, false)]
    [InlineData("not dns", false, true)]
    [InlineData("port:443", false, true)]
    [InlineData("53", true, false)]
    [InlineData("ip:1.1.1.1", true, false)]
    [InlineData("10.0.0.2", true, true)]
    [InlineData("dst:93.184.216.34 and syn", false, true)]
    [InlineData("example.com", true, false)]
    [InlineData("mac:aa:bb:cc:00:00:01", true, true)]
    [InlineData("10.0.0.", true, true)]
    public void Filter_matches(string expr, bool dns, bool syn)
    {
        var f = new DisplayFilter(expr);
        Assert.Equal(dns, f.Matches(Dns));
        Assert.Equal(syn, f.Matches(Syn));
    }
}
