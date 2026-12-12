namespace NetScope.Protocols;

/// <summary>
/// One protocol layer. A dissector reads its header at <see cref="DissectContext.Offset"/>, fills
/// <see cref="NetScope.Domain.PacketDetails"/> and (when present) the tree, advances the offset past its header and sets
/// <see cref="DissectContext.Next"/> to the id of the payload's dissector.
/// </summary>
public interface IProtocolDissector
{
    string Id { get; }
    void Dissect(DissectContext ctx);
}

public static class LayerIds
{
    public const string Ethernet = "eth", RawIp = "rawip", Vlan = "vlan", Arp = "arp", IPv4 = "ipv4", IPv6 = "ipv6",
        Icmp = "icmp", IcmpV6 = "icmpv6", Tcp = "tcp", Udp = "udp", Dns = "dns", Http = "http", Tls = "tls", Dhcp = "dhcp",
        Ssdp = "ssdp", NetBios = "nbns", Ftp = "ftp", Telnet = "telnet", Named = "named";
}
