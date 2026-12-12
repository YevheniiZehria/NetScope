using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using NetScope.Application;
using NetScope.Domain;
using NetScope.Infrastructure;

namespace NetScope.DeviceDiscovery;

/// <summary>
/// Learns devices silently from captured ARP, DHCP, mDNS, NetBIOS, SSDP and ordinary IPv4 traffic on the local subnets.
/// Only sources inside a local subnet are trusted: frames from remote hosts carry the router's MAC, not their own.
/// </summary>
public sealed class PassiveDiscoveryObserver : IPacketObserver
{
    private static readonly TimeSpan TrafficThrottle = TimeSpan.FromSeconds(5);
    private readonly IDeviceDiscoveryService _discovery;
    private readonly INetworkAdapterService _adapters;
    private readonly ConcurrentDictionary<string, DateTime> _lastTraffic = new();
    private IReadOnlyList<Ipv4Subnet>? _subnets;

    public PassiveDiscoveryObserver(IDeviceDiscoveryService discovery, INetworkAdapterService adapters)
    {
        _discovery = discovery;
        _adapters = adapters;
    }

    /// <summary>Overrides the subnets learned from the adapters (used by tests and file replay).</summary>
    public void SetSubnets(IEnumerable<Ipv4Subnet> subnets) => _subnets = subnets.ToList();

    public void Reset()
    {
        _lastTraffic.Clear();
        _subnets = null;
    }

    public void OnPacket(PacketRecord p)
    {
        var d = p.Details;
        var subnets = _subnets ??= LoadSubnets();

        if (d.Arp is { } arp)
        {
            if (!arp.SenderIp.Equals(IPAddress.Any) && InSubnet(arp.SenderIp, subnets))
                Emit(new DeviceObservation(arp.SenderIp.ToString(), DiscoverySource.Arp) { Mac = arp.SenderMac });
            return;
        }

        if (d.Dhcp is { } dhcp)
        {
            var ip = Usable(dhcp.YourIp) ?? Usable(dhcp.RequestedIp) ?? Usable(dhcp.ClientIp);
            if (ip is not null && InSubnet(ip, subnets) && dhcp.MessageType is not (2 or 6))
                Emit(new DeviceObservation(ip.ToString(), DiscoverySource.Dhcp) { Mac = dhcp.ClientMac, Hostname = dhcp.Hostname });
            return;
        }

        if (d.SrcIp is null || d.SrcIp.AddressFamily != AddressFamily.InterNetwork || !InSubnet(d.SrcIp, subnets)) return;
        string src = d.SrcIp.ToString();

        if (d.Dns is { IsMulticast: true, IsResponse: true } mdns)
        {
            string? host = mdns.Answers.Where(a => a.Type == DnsTypes.A && a.Data == src).Select(a => StripLocal(a.Name)).FirstOrDefault();
            var services = mdns.Answers.Where(a => a.Type == DnsTypes.PTR && a.Name.StartsWith('_')).Select(a => ServiceName(a.Name)).Distinct().ToList();
            Emit(new DeviceObservation(src, DiscoverySource.Mdns) { Mac = d.SrcMac, Hostname = host, Services = services, Ttl = d.Ttl });
            return;
        }

        if (d.NetBiosName is { } nb)
        {
            Emit(new DeviceObservation(src, DiscoverySource.NetBios) { Mac = d.SrcMac, Hostname = nb, Ttl = d.Ttl });
            return;
        }

        if (d.Ssdp is { } ssdp && (ssdp.Server ?? ssdp.SearchTarget) is { } desc)
        {
            Emit(new DeviceObservation(src, DiscoverySource.Ssdp) { Mac = d.SrcMac, Services = [$"UPnP: {desc}"], Ttl = d.Ttl });
            return;
        }

        var now = p.TimestampUtc;
        if (_lastTraffic.TryGetValue(src, out var last) && now - last < TrafficThrottle && now >= last) return;
        _lastTraffic[src] = now;
        Emit(new DeviceObservation(src, DiscoverySource.Traffic) { Mac = d.SrcMac, Ttl = d.Ttl });
    }

    private void Emit(DeviceObservation o) => _discovery.Observe(o);

    private static IPAddress? Usable(IPAddress? ip) => ip is null || ip.Equals(IPAddress.Any) ? null : ip;

    private static bool InSubnet(IPAddress ip, IReadOnlyList<Ipv4Subnet> subnets)
    {
        if (ip.AddressFamily != AddressFamily.InterNetwork) return false;
        foreach (var s in subnets)
            if (s.Contains(ip) && !ip.Equals(s.Broadcast) && !ip.Equals(s.Network)) return true;
        return false;
    }

    private IReadOnlyList<Ipv4Subnet> LoadSubnets()
    {
        var list = new List<Ipv4Subnet>();
        foreach (var a in _adapters.GetAdapters().Where(a => a.IsUp))
            for (int i = 0; i < a.IPv4Addresses.Count; i++)
                if (IPAddress.TryParse(a.IPv4Addresses[i], out var ip))
                    list.Add(SubnetCalculator.Calculate(ip, i < a.IPv4PrefixLengths.Count ? a.IPv4PrefixLengths[i] : 24));
        return list;
    }

    private static string StripLocal(string name) => name.EndsWith(".local", StringComparison.OrdinalIgnoreCase) ? name[..^6] : name;

    /// <summary>"_googlecast._tcp.local" → "_googlecast._tcp".</summary>
    private static string ServiceName(string name) => StripLocal(name.TrimEnd('.'));
}
