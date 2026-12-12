using System.Net;

namespace NetScope.Domain;

/// <summary>Direction-independent 5-tuple: endpoint A is always the "smaller" one, so both directions map to the same key.</summary>
public readonly record struct FlowKey(TransportProtocol Protocol, IPAddress AddressA, ushort PortA, IPAddress AddressB, ushort PortB)
{
    public static FlowKey Create(TransportProtocol protocol, IPAddress src, ushort srcPort, IPAddress dst, ushort dstPort)
    {
        int cmp = Compare(src, dst);
        return cmp < 0 || (cmp == 0 && srcPort <= dstPort)
            ? new FlowKey(protocol, src, srcPort, dst, dstPort)
            : new FlowKey(protocol, dst, dstPort, src, srcPort);
    }

    private static int Compare(IPAddress a, IPAddress b)
    {
        Span<byte> x = stackalloc byte[16], y = stackalloc byte[16];
        a.TryWriteBytes(x, out int lx);
        b.TryWriteBytes(y, out int ly);
        if (lx != ly) return lx.CompareTo(ly);
        return x[..lx].SequenceCompareTo(y[..ly]);
    }

    public override string ToString() => $"{Protocol} {AddressA}:{PortA} ↔ {AddressB}:{PortB}";
}
