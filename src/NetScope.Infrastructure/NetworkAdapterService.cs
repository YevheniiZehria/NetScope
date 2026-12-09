using System.Net.NetworkInformation;
using System.Net.Sockets;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Infrastructure;

public sealed class NetworkAdapterService : INetworkAdapterService
{
    public IReadOnlyList<NetworkAdapterInfo> GetAdapters()
    {
        var list = new List<NetworkAdapterInfo>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

            IPInterfaceProperties? props = null;
            try { props = nic.GetIPProperties(); } catch (NetworkInformationException) { }

            var v4 = new List<string>(); var v6 = new List<string>(); var prefixes = new List<int>();
            foreach (var ua in props?.UnicastAddresses ?? Enumerable.Empty<UnicastIPAddressInformation>())
            {
                if (ua.Address.AddressFamily == AddressFamily.InterNetwork) { v4.Add(ua.Address.ToString()); prefixes.Add(ua.PrefixLength); }
                else if (ua.Address.AddressFamily == AddressFamily.InterNetworkV6) v6.Add(ua.Address.ToString());
            }

            list.Add(new NetworkAdapterInfo(
                nic.Id,
                nic.Name,
                nic.Description,
                FormatMac(nic.GetPhysicalAddress()),
                nic.NetworkInterfaceType.ToString(),
                nic.OperationalStatus == OperationalStatus.Up,
                nic.NetworkInterfaceType == NetworkInterfaceType.Wireless80211,
                SafeSpeed(nic),
                v4, v6, prefixes,
                props?.GatewayAddresses.Select(g => g.Address.ToString()).Where(s => s != "0.0.0.0").ToList() ?? [],
                props?.DnsAddresses.Select(d => d.ToString()).ToList() ?? []));
        }
        return list.OrderByDescending(a => a.IsUp).ThenByDescending(a => a.Gateways.Count > 0).ThenBy(a => a.Name).ToList();
    }

    public static string FormatMac(PhysicalAddress mac)
    {
        var b = mac.GetAddressBytes();
        return b.Length == 0 ? "—" : string.Join(":", b.Select(x => x.ToString("X2")));
    }

    private static long SafeSpeed(NetworkInterface nic)
    {
        try { return nic.Speed; } catch { return 0; }
    }
}
