using System.Runtime.InteropServices;

namespace NetScope.DeviceDiscovery;

internal static class NativeMethods
{
    /// <summary>Resolves an IPv4 address to a MAC via ARP (uses the cache or sends a request). Returns 0 on success.</summary>
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern int SendARP(uint destIp, uint srcIp, byte[] macAddr, ref int physicalAddrLen);

    internal const int ErrorInsufficientBuffer = 122;

    /// <summary>Reads the IPv4 ARP table into a caller-allocated MIB_IPNETTABLE buffer.</summary>
    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    internal static extern int GetIpNetTable(IntPtr table, ref int size, bool order);
}
