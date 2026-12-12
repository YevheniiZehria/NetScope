using System.Net;
using NetScope.Domain;

namespace NetScope.Protocols;

/// <summary>
/// Packet-list display filter. Terms are AND-ed; prefix "!" or "not" negates. Forms:
/// <c>tcp</c>, <c>dns</c> (protocol names), <c>proto:tls</c>, <c>ip:10.0.0.5</c>, <c>src:…</c>, <c>dst:…</c>, <c>port:443</c>,
/// <c>mac:aa:bb</c>, a bare IP address or port number, or any other text (searched in source, destination, protocol and info).
/// </summary>
public sealed class DisplayFilter
{
    private readonly List<(bool Negate, Func<PacketRecord, bool> Test)> _terms = [];

    public static readonly DisplayFilter Empty = new("");

    public DisplayFilter(string? expression)
    {
        Expression = expression?.Trim() ?? "";
        var tokens = Expression.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        bool negate = false;
        foreach (var raw in tokens)
        {
            var t = raw;
            if (t.Equals("and", StringComparison.OrdinalIgnoreCase) || t == "&&") continue;
            if (t.Equals("not", StringComparison.OrdinalIgnoreCase)) { negate = !negate; continue; }
            while (t.StartsWith('!')) { negate = !negate; t = t[1..]; }
            if (t.Length == 0) continue;
            _terms.Add((negate, Compile(t)));
            negate = false;
        }
    }

    public string Expression { get; }
    public bool IsEmpty => _terms.Count == 0;

    public bool Matches(PacketRecord p)
    {
        foreach (var (neg, test) in _terms)
            if (test(p) == neg) return false;
        return true;
    }

    private static Func<PacketRecord, bool> Compile(string t)
    {
        int colon = t.IndexOf(':');
        if (colon > 0 && !IPAddress.TryParse(t, out _))
        {
            string key = t[..colon].ToLowerInvariant(), value = t[(colon + 1)..];
            switch (key)
            {
                case "proto" or "protocol": return Protocol(value);
                case "ip" or "host": return p => Ip(p.Details.SrcIp, value) || Ip(p.Details.DstIp, value) || ArpIp(p, value);
                case "src": return p => Ip(p.Details.SrcIp, value) || Mac(p.Details.SrcMac, value);
                case "dst": return p => Ip(p.Details.DstIp, value) || Mac(p.Details.DstMac, value);
                case "port" when int.TryParse(value, out int port): return p => p.Details.SrcPort == port || p.Details.DstPort == port;
                case "mac": return p => Mac(p.Details.SrcMac, value) || Mac(p.Details.DstMac, value);
                case "text": return Text(value);
            }
        }
        if (IPAddress.TryParse(t, out _) && t.Contains('.') || t.Contains("::")) return p => Ip(p.Details.SrcIp, t) || Ip(p.Details.DstIp, t) || ArpIp(p, t);
        if (int.TryParse(t, out int n) && n is >= 0 and <= 65535) return p => p.Details.SrcPort == n || p.Details.DstPort == n;
        if (KnownProtocol(t)) return Protocol(t);
        return Text(t);
    }

    private static readonly HashSet<string> Known = new(StringComparer.OrdinalIgnoreCase)
    {
        "eth", "ethernet", "arp", "ip", "ipv4", "ipv6", "icmp", "icmpv6", "tcp", "udp", "dns", "mdns", "llmnr", "http", "tls", "ssl",
        "dhcp", "ssdp", "nbns", "netbios", "ftp", "telnet", "ssh", "smb", "rdp", "ntp", "quic", "vlan", "syn", "rst", "malformed",
    };

    private static bool KnownProtocol(string t) => Known.Contains(t);

    private static Func<PacketRecord, bool> Protocol(string name) => name.ToLowerInvariant() switch
    {
        "eth" or "ethernet" => p => p.LinkType == 1,
        "arp" => p => p.Details.Arp is not null,
        "ip" or "ipv4" => p => p.Details.SrcIp?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork,
        "ipv6" => p => p.Details.SrcIp?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6,
        "icmp" => p => p.Details.IpProtocol == 1,
        "icmpv6" => p => p.Details.IpProtocol == 58,
        "tcp" => p => p.Details.IsTcp,
        "udp" => p => p.Details.IsUdp,
        "dns" => p => p.Details.Dns is not null && !p.Details.Dns.IsMulticast || p.TopProtocol == ProtocolKind.Dns,
        "mdns" => p => p.TopProtocol == ProtocolKind.Mdns,
        "http" => p => p.TopProtocol == ProtocolKind.Http,
        "tls" or "ssl" => p => p.TopProtocol == ProtocolKind.Tls,
        "dhcp" => p => p.Details.Dhcp is not null,
        "nbns" or "netbios" => p => p.TopProtocol == ProtocolKind.NetBios,
        "vlan" => p => p.Details.VlanId is not null,
        "syn" => p => p.Details.TcpFlags.HasFlag(TcpFlags.Syn),
        "rst" => p => p.Details.TcpFlags.HasFlag(TcpFlags.Rst),
        "malformed" => p => p.Details.Malformed,
        var other => p => p.Protocol.Equals(other, StringComparison.OrdinalIgnoreCase) || p.TopProtocol.ToString().Equals(other, StringComparison.OrdinalIgnoreCase),
    };

    private static Func<PacketRecord, bool> Text(string s) => p =>
        p.Info.Contains(s, StringComparison.OrdinalIgnoreCase) || p.Source.Contains(s, StringComparison.OrdinalIgnoreCase)
        || p.Destination.Contains(s, StringComparison.OrdinalIgnoreCase) || p.Protocol.Contains(s, StringComparison.OrdinalIgnoreCase);

    private static bool Ip(IPAddress? a, string v) => a is not null && (a.ToString() == v || v.EndsWith('.') && a.ToString().StartsWith(v, StringComparison.Ordinal));

    private static bool ArpIp(PacketRecord p, string v) => p.Details.Arp is { } a && (a.SenderIp.ToString() == v || a.TargetIp.ToString() == v);

    private static bool Mac(string? m, string v) => m is not null && m.Replace("-", ":").Contains(v.Replace("-", ":"), StringComparison.OrdinalIgnoreCase);
}
