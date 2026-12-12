using System.Net;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Security.Rules;

/// <summary>
/// ARP spoofing / MITM: an IP whose MAC changes (critical for the gateway), gratuitous ARP that rebinds a known address,
/// or one MAC claiming the gateway's IP while also answering for other addresses.
/// </summary>
public sealed class ArpSpoofRule : ISecurityRule
{
    private readonly Dictionary<string, string> _ipToMac = [];
    private readonly Dictionary<string, HashSet<string>> _macToIps = new(StringComparer.OrdinalIgnoreCase);

    public string Id => SecurityRuleIds.ArpSpoof;
    public bool IsEnabled(AppSettings s) => s.RuleArpSpoof;
    public void Reset() { _ipToMac.Clear(); _macToIps.Clear(); }

    public IEnumerable<SecurityAlert> Evaluate(PacketRecord p, SecurityContext ctx)
    {
        if (p.Details.Arp is not { } arp || arp.SenderIp.Equals(IPAddress.Any)) yield break;
        string ip = arp.SenderIp.ToString(), mac = arp.SenderMac;
        bool gateway = ctx.GatewayIps.Contains(ip);

        if (_ipToMac.TryGetValue(ip, out var known) && !string.Equals(known, mac, StringComparison.OrdinalIgnoreCase))
        {
            yield return new SecurityAlert
            {
                RuleId = Id,
                Severity = gateway ? Severity.Critical : Severity.High,
                Title = gateway ? "Router address claimed by another device (ARP spoofing)" : "IP address moved to a different MAC (possible ARP spoofing)",
                Description = $"{ip} was at {known} and is now announced by {mac}{(arp.IsGratuitous ? " using gratuitous ARP" : "")}. " +
                              (gateway ? "Someone may be intercepting all your traffic (man-in-the-middle)." : "This can be a legitimate DHCP change or a cache-poisoning attack."),
                SourceIp = ip,
                SourceMac = mac,
                Timestamp = new DateTimeOffset(DateTime.SpecifyKind(p.TimestampUtc, DateTimeKind.Utc)).ToLocalTime(),
                EvidencePackets = [p.Number],
            };
        }
        _ipToMac[ip] = mac;

        if (!_macToIps.TryGetValue(mac, out var ips)) _macToIps[mac] = ips = [];
        ips.Add(ip);
        if (ips.Count > 1 && ips.Any(ctx.GatewayIps.Contains) && ips.Count <= 64)
        {
            yield return new SecurityAlert
            {
                RuleId = Id,
                Severity = Severity.High,
                Title = "One device answers for the router and other addresses",
                Description = $"MAC {mac} claims {string.Join(", ", ips.Take(6))}. A device impersonating the gateway is a typical man-in-the-middle sign.",
                SourceIp = ip,
                SourceMac = mac,
                Timestamp = new DateTimeOffset(DateTime.SpecifyKind(p.TimestampUtc, DateTimeKind.Utc)).ToLocalTime(),
                EvidencePackets = [p.Number],
            };
        }
    }
}

/// <summary>Port scans (one source probing more than N ports/hosts in T seconds) and SYN floods (many bare SYNs to one target).</summary>
public sealed class PortScanRule : ISecurityRule
{
    private readonly Dictionary<string, Queue<(DateTime At, string Target, long Number)>> _probes = [];
    private readonly Dictionary<string, Queue<DateTime>> _syns = [];

    public string Id => SecurityRuleIds.PortScan;
    public bool IsEnabled(AppSettings s) => s.RulePortScan;
    public void Reset() { _probes.Clear(); _syns.Clear(); }

    public IEnumerable<SecurityAlert> Evaluate(PacketRecord p, SecurityContext ctx)
    {
        var d = p.Details;
        if (d.SrcIp is null || d.DstIp is null) yield break;
        bool bareSyn = d.IsTcp && d.TcpFlags.HasFlag(TcpFlags.Syn) && !d.TcpFlags.HasFlag(TcpFlags.Ack);
        if (!bareSyn) yield break;
        var t = p.TimestampUtc;
        var window = TimeSpan.FromSeconds(Math.Max(1, ctx.Settings.PortScanWindowSeconds));
        string src = d.SrcIp.ToString();

        if (!_probes.TryGetValue(src, out var q)) _probes[src] = q = new Queue<(DateTime, string, long)>();
        q.Enqueue((t, $"{d.DstIp}:{d.DstPort}", p.Number));
        while (q.Count > 0 && t - q.Peek().At > window) q.Dequeue();
        if (q.Count > 4096) q.Dequeue();
        int distinct = q.Select(x => x.Target).Distinct().Count();
        if (distinct > ctx.Settings.PortScanThreshold)
        {
            int hosts = q.Select(x => x.Target[..x.Target.LastIndexOf(':')]).Distinct().Count();
            yield return new SecurityAlert
            {
                RuleId = Id,
                Severity = ctx.LocalIps.Contains(src) ? Severity.Low : Severity.High,
                Title = hosts > 1 ? "Network sweep / port scan detected" : "Port scan detected",
                Description = $"{src} sent connection attempts to {distinct} different ports on {hosts} host(s) within {window.TotalSeconds:0} s.",
                SourceIp = src,
                SourceMac = d.SrcMac,
                Timestamp = Local(t),
                EvidencePackets = q.TakeLast(10).Select(x => x.Number).ToList(),
            };
            q.Clear();
        }

        string target = $"{d.DstIp}:{d.DstPort}";
        if (!_syns.TryGetValue(target, out var sq)) _syns[target] = sq = new Queue<DateTime>();
        sq.Enqueue(t);
        while (sq.Count > 0 && t - sq.Peek() > TimeSpan.FromSeconds(1)) sq.Dequeue();
        if (sq.Count > ctx.Settings.SynFloodThreshold)
        {
            yield return new SecurityAlert
            {
                RuleId = SecurityRuleIds.SynFlood,
                Severity = Severity.High,
                Title = "SYN flood",
                Description = $"{sq.Count} connection requests per second to {target} (last from {src}). This looks like a denial-of-service attempt.",
                SourceIp = src,
                SourceMac = d.SrcMac,
                Timestamp = Local(t),
                EvidencePackets = [p.Number],
            };
            sq.Clear();
        }
        if (_probes.Count > 10_000) _probes.Clear();
        if (_syns.Count > 10_000) _syns.Clear();
    }

    private static DateTimeOffset Local(DateTime utc) => new DateTimeOffset(DateTime.SpecifyKind(utc, DateTimeKind.Utc)).ToLocalTime();
}

/// <summary>Credentials or interactive sessions crossing the network unencrypted.</summary>
public sealed class CleartextRule : ISecurityRule
{
    public string Id => SecurityRuleIds.Cleartext;
    public bool IsEnabled(AppSettings s) => s.RuleCleartext;
    public void Reset() { }

    public IEnumerable<SecurityAlert> Evaluate(PacketRecord p, SecurityContext ctx)
    {
        var d = p.Details;
        if (d.CleartextCredentialProtocol is not { } proto) yield break;
        var server = d.Http is { IsRequest: true } || d.DstPort is 21 or 23 ? d.DstIp : d.SrcIp;
        yield return new SecurityAlert
        {
            RuleId = Id,
            Severity = proto == "Telnet" ? Severity.Medium : Severity.High,
            Title = $"Unencrypted login: {proto}",
            Description = $"{proto} traffic between {d.SrcIp} and {d.DstIp} is not encrypted; anyone on the path can read usernames and passwords. " +
                          "Use HTTPS, SFTP or SSH instead.",
            SourceIp = server?.ToString(),
            SourceMac = d.SrcMac,
            Timestamp = new DateTimeOffset(DateTime.SpecifyKind(p.TimestampUtc, DateTimeKind.Utc)).ToLocalTime(),
            EvidencePackets = [p.Number],
        };
    }
}

/// <summary>DNS tunnelling / DGA heuristics: very long labels, high-entropy subdomains and bursts of TXT queries.</summary>
public sealed class DnsTunnelRule : ISecurityRule
{
    private readonly Dictionary<string, Queue<DateTime>> _txt = [];

    public string Id => SecurityRuleIds.DnsTunnel;
    public bool IsEnabled(AppSettings s) => s.RuleDnsTunnel;
    public void Reset() => _txt.Clear();

    public IEnumerable<SecurityAlert> Evaluate(PacketRecord p, SecurityContext ctx)
    {
        var d = p.Details;
        if (d.Dns is not { IsResponse: false, IsMulticast: false } dns || d.DstPort != 53) yield break;
        string src = d.SrcIp?.ToString() ?? "?";
        var ts = new DateTimeOffset(DateTime.SpecifyKind(p.TimestampUtc, DateTimeKind.Utc)).ToLocalTime();
        foreach (var q in dns.Questions)
        {
            if (q.Name.EndsWith(".arpa", StringComparison.OrdinalIgnoreCase) || q.Name.Contains("._", StringComparison.Ordinal)) continue;
            var labels = q.Name.Split('.');
            int longest = labels.Max(l => l.Length);
            string sub = labels.Length > 2 ? string.Join("", labels[..^2]) : "";
            double entropy = Entropy(sub);
            if (longest > ctx.Settings.DnsLabelMaxLength)
            {
                yield return Alert(Severity.Medium, "Unusually long DNS name (possible DNS tunnelling)",
                    $"{src} looked up \"{Trim(q.Name)}\" with a {longest}-character label. Data hidden in DNS names is a common exfiltration technique.", src, ts, p);
            }
            else if (sub.Length >= 12 && entropy > ctx.Settings.DnsEntropyThreshold)
            {
                yield return Alert(Severity.Low, "Random-looking domain name (possible DGA malware)",
                    $"{src} looked up \"{Trim(q.Name)}\"; its subdomain has high randomness (entropy {entropy:0.00} bits/char).", src, ts, p);
            }

            if (q.Type == DnsTypes.TXT)
            {
                if (!_txt.TryGetValue(src, out var tq)) _txt[src] = tq = new Queue<DateTime>();
                tq.Enqueue(p.TimestampUtc);
                while (tq.Count > 0 && p.TimestampUtc - tq.Peek() > TimeSpan.FromMinutes(1)) tq.Dequeue();
                if (tq.Count > ctx.Settings.DnsTxtPerMinuteThreshold)
                {
                    yield return Alert(Severity.Medium, "Burst of DNS TXT queries", $"{src} sent {tq.Count} TXT lookups in one minute, typical of DNS tunnelling tools.", src, ts, p);
                    tq.Clear();
                }
            }
        }
    }

    private SecurityAlert Alert(Severity sev, string title, string text, string src, DateTimeOffset ts, PacketRecord p) => new()
    {
        RuleId = Id, Severity = sev, Title = title, Description = text, SourceIp = src, SourceMac = p.Details.SrcMac, Timestamp = ts, EvidencePackets = [p.Number],
    };

    private static string Trim(string s) => s.Length > 90 ? s[..87] + "…" : s;

    /// <summary>Shannon entropy in bits per character.</summary>
    public static double Entropy(string s)
    {
        if (s.Length == 0) return 0;
        var counts = new Dictionary<char, int>();
        foreach (var c in s.ToLowerInvariant()) counts[c] = counts.GetValueOrDefault(c) + 1;
        return -counts.Values.Sum(n => n / (double)s.Length * Math.Log2(n / (double)s.Length));
    }
}
