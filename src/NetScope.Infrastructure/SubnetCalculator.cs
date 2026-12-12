using System.Net;
using System.Net.Sockets;

namespace NetScope.Infrastructure;

public sealed record Ipv4Subnet(IPAddress Network, int PrefixLength, IPAddress Broadcast, long UsableHosts)
{
    public override string ToString() => $"{Network}/{PrefixLength}";

    public bool Contains(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork) return false;
        uint mask = SubnetCalculator.Mask(PrefixLength);
        return (SubnetCalculator.ToUInt(address) & mask) == SubnetCalculator.ToUInt(Network);
    }

    /// <summary>Usable host addresses (excludes network/broadcast except for /31 and /32).</summary>
    public IEnumerable<IPAddress> EnumerateHosts()
    {
        uint first = SubnetCalculator.ToUInt(Network), last = SubnetCalculator.ToUInt(Broadcast);
        if (PrefixLength < 31) { first++; last--; }
        for (ulong v = first; v <= last; v++) yield return SubnetCalculator.FromUInt((uint)v);
    }
}

public static class SubnetCalculator
{
    public static Ipv4Subnet Calculate(IPAddress address, int prefixLength)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("IPv4 address required.", nameof(address));
        if (prefixLength is < 0 or > 32) throw new ArgumentOutOfRangeException(nameof(prefixLength));

        uint mask = Mask(prefixLength);
        uint net = ToUInt(address) & mask;
        uint bcast = net | ~mask;
        long usable = prefixLength switch { 32 => 1, 31 => 2, _ => (long)(bcast - net) - 1 };
        return new Ipv4Subnet(FromUInt(net), prefixLength, FromUInt(bcast), usable);
    }

    internal static uint Mask(int prefix) => prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);

    internal static uint ToUInt(IPAddress a)
    {
        var b = a.GetAddressBytes();
        return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
    }

    internal static IPAddress FromUInt(uint v) =>
        new([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);
}
