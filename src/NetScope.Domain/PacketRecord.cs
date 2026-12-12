using System.Net;

namespace NetScope.Domain;

/// <summary>A captured frame plus its decoded summary. The full protocol tree is built on demand from <see cref="Data"/>.</summary>
public sealed class PacketRecord
{
    public long Number { get; init; }
    public DateTime TimestampUtc { get; init; }
    public int OriginalLength { get; init; }
    public byte[] Data { get; init; } = [];
    /// <summary>libpcap link type: 1 = Ethernet, 101 = raw IP.</summary>
    public int LinkType { get; init; } = 1;
    public string Source { get; set; } = "";
    public string Destination { get; set; } = "";
    public string Protocol { get; set; } = "";
    public string Info { get; set; } = "";
    public ProtocolKind TopProtocol { get; set; }
    public PacketDetails Details { get; } = new();

    public int CapturedLength => Data.Length;
    public DateTime LocalTime => TimestampUtc.ToLocalTime();
}

/// <summary>Facts extracted while decoding; consumed by analytics, security rules and passive discovery.</summary>
public sealed class PacketDetails
{
    public string? SrcMac { get; set; }
    public string? DstMac { get; set; }
    public ushort EtherType { get; set; }
    public ushort? VlanId { get; set; }
    public IPAddress? SrcIp { get; set; }
    public IPAddress? DstIp { get; set; }
    public byte Ttl { get; set; }
    public byte IpProtocol { get; set; }
    public ushort SrcPort { get; set; }
    public ushort DstPort { get; set; }
    public TcpFlags TcpFlags { get; set; }
    public int PayloadLength { get; set; }
    public bool Malformed { get; set; }

    public ArpInfo? Arp { get; set; }
    public DnsInfo? Dns { get; set; }
    public HttpInfo? Http { get; set; }
    public TlsInfo? Tls { get; set; }
    public DhcpInfo? Dhcp { get; set; }
    public SsdpInfo? Ssdp { get; set; }
    public string? NetBiosName { get; set; }
    /// <summary>Set when credentials or an interactive session cross the wire unencrypted (HTTP Basic, FTP USER/PASS, Telnet).</summary>
    public string? CleartextCredentialProtocol { get; set; }

    public bool IsTcp => IpProtocol == 6;
    public bool IsUdp => IpProtocol == 17;

    public FlowKey? Flow => SrcIp is null || DstIp is null || (!IsTcp && !IsUdp)
        ? null
        : FlowKey.Create(IsTcp ? TransportProtocol.Tcp : TransportProtocol.Udp, SrcIp, SrcPort, DstIp, DstPort);
}

public sealed record ArpInfo(ushort Operation, string SenderMac, IPAddress SenderIp, string TargetMac, IPAddress TargetIp)
{
    public bool IsRequest => Operation == 1;
    public bool IsReply => Operation == 2;
    /// <summary>Gratuitous ARP: the sender announces its own address (sender IP == target IP).</summary>
    public bool IsGratuitous => SenderIp.Equals(TargetIp);
}

public sealed record DnsQuestion(string Name, ushort Type)
{
    public string TypeName => DnsTypes.Name(Type);
}

public sealed record DnsAnswer(string Name, ushort Type, uint Ttl, string Data)
{
    public string TypeName => DnsTypes.Name(Type);
}

public sealed class DnsInfo
{
    public ushort Id { get; init; }
    public bool IsResponse { get; init; }
    public int ResponseCode { get; init; }
    public bool IsMulticast { get; init; }
    public List<DnsQuestion> Questions { get; } = [];
    public List<DnsAnswer> Answers { get; } = [];
    public bool IsNxDomain => IsResponse && ResponseCode == 3;
}

public static class DnsTypes
{
    public const ushort A = 1, NS = 2, CNAME = 5, SOA = 6, PTR = 12, MX = 15, TXT = 16, AAAA = 28, SRV = 33, OPT = 41, HTTPS = 65, ANY = 255;

    public static string Name(ushort t) => t switch
    {
        A => "A", NS => "NS", CNAME => "CNAME", SOA => "SOA", PTR => "PTR", MX => "MX", TXT => "TXT",
        AAAA => "AAAA", SRV => "SRV", OPT => "OPT", HTTPS => "HTTPS", ANY => "ANY", _ => $"TYPE{t}",
    };
}

public sealed class HttpInfo
{
    public bool IsRequest { get; init; }
    public string? Method { get; init; }
    public string? Uri { get; init; }
    public string? Version { get; init; }
    public int? StatusCode { get; init; }
    public string? Reason { get; init; }
    public string? Host { get; set; }
    public string? UserAgent { get; set; }
    public string? ContentType { get; set; }
    public bool HasBasicAuth { get; set; }
}

public sealed class TlsInfo
{
    public ushort RecordVersion { get; init; }
    public string ContentType { get; init; } = "";
    public string? HandshakeType { get; set; }
    public ushort? ClientVersion { get; set; }
    public string? ServerName { get; set; }
    public List<ushort> CipherSuites { get; } = [];
    public List<string> Alpn { get; } = [];
    public List<ushort> SupportedVersions { get; } = [];

    public static string VersionName(ushort v) => v switch
    {
        0x0300 => "SSL 3.0", 0x0301 => "TLS 1.0", 0x0302 => "TLS 1.1", 0x0303 => "TLS 1.2", 0x0304 => "TLS 1.3", _ => $"0x{v:X4}",
    };
}

public sealed class DhcpInfo
{
    public byte MessageType { get; init; }
    public string ClientMac { get; init; } = "";
    public IPAddress? ClientIp { get; init; }
    public IPAddress? YourIp { get; init; }
    public IPAddress? RequestedIp { get; set; }
    public string? Hostname { get; set; }
    public string? VendorClass { get; set; }

    public string MessageTypeName => MessageType switch
    {
        1 => "Discover", 2 => "Offer", 3 => "Request", 4 => "Decline", 5 => "ACK", 6 => "NAK", 7 => "Release", 8 => "Inform",
        _ => $"Type {MessageType}",
    };
}

public sealed class SsdpInfo
{
    public string StartLine { get; init; } = "";
    public string? Server { get; set; }
    public string? Location { get; set; }
    public string? SearchTarget { get; set; }
    public string? Usn { get; set; }
}
