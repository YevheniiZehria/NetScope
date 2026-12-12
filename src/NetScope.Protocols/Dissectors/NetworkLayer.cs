using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

internal static class IpProtocols
{
    public static string Name(byte p) => p switch
    {
        0 => "HOPOPT", 1 => "ICMP", 2 => "IGMP", 6 => "TCP", 17 => "UDP", 41 => "IPv6", 47 => "GRE", 50 => "ESP", 51 => "AH",
        58 => "ICMPv6", 89 => "OSPF", 103 => "PIM", 112 => "VRRP", 132 => "SCTP", _ => $"Protocol {p}",
    };

    public static void Dispatch(DissectContext ctx, byte proto)
    {
        ctx.Details.IpProtocol = proto;
        ctx.Next = proto switch { 1 => LayerIds.Icmp, 6 => LayerIds.Tcp, 17 => LayerIds.Udp, 58 => LayerIds.IcmpV6, _ => null };
        if (ctx.Next is null)
        {
            var d = ctx.Details;
            ctx.SetProtocol(d.SrcIp?.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? ProtocolKind.IPv6 : ProtocolKind.IPv4,
                Name(proto), $"{Name(proto)} {d.SrcIp} → {d.DstIp}");
        }
    }
}

public sealed class Ipv4Dissector : IProtocolDissector
{
    public string Id => LayerIds.IPv4;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 20, "IPv4");
        byte vihl = ctx.U8(o);
        int ihl = (vihl & 0x0F) * 4;
        if (vihl >> 4 != 4 || ihl < 20) throw new TruncatedPacketException("IPv4 header length");
        ctx.Require(o, ihl, "IPv4 options");
        byte tos = ctx.U8(o + 1);
        ushort total = ctx.U16(o + 2), id = ctx.U16(o + 4), fl = ctx.U16(o + 6), csum = ctx.U16(o + 10);
        byte ttl = ctx.U8(o + 8), proto = ctx.U8(o + 9);
        var src = ctx.Ipv4(o + 12);
        var dst = ctx.Ipv4(o + 16);
        bool df = (fl & 0x4000) != 0, mf = (fl & 0x2000) != 0;
        int fragOffset = (fl & 0x1FFF) * 8;

        var d = ctx.Details;
        d.SrcIp = src;
        d.DstIp = dst;
        d.Ttl = ttl;
        d.IpProtocol = proto;
        ctx.Packet.Source = src.ToString();
        ctx.Packet.Destination = dst.ToString();

        if (ctx.Layer($"Internet Protocol Version 4, Src: {src}, Dst: {dst}", o, ihl) is { } n)
        {
            n.Add("Version", "4", o, 1);
            n.Add("Header length", $"{ihl} bytes", o, 1);
            n.Add("DSCP", $"{tos >> 2} ({DscpName(tos >> 2)})", o + 1, 1);
            n.Add("ECN", (tos & 3).ToString(), o + 1, 1);
            n.Add("Total length", total.ToString(), o + 2, 2);
            n.Add("Identification", $"0x{id:X4} ({id})", o + 4, 2);
            n.Add("Flags", $"0x{fl >> 13:X}{(df ? ", Don't fragment" : "")}{(mf ? ", More fragments" : "")}", o + 6, 1);
            n.Add("Fragment offset", fragOffset.ToString(), o + 6, 2);
            n.Add("Time to live", ttl.ToString(), o + 8, 1);
            n.Add("Protocol", $"{IpProtocols.Name(proto)} ({proto})", o + 9, 1);
            n.Add("Header checksum", $"0x{csum:X4}", o + 10, 2);
            n.Add("Source address", src.ToString(), o + 12, 4);
            n.Add("Destination address", dst.ToString(), o + 16, 4);
            if (ihl > 20) n.Add("Options", $"{ihl - 20} bytes", o + 20, ihl - 20);
        }

        if (total >= ihl && o + total < ctx.End) ctx.End = o + total; // strip Ethernet padding
        ctx.Offset = o + ihl;
        if (fragOffset > 0)
        {
            ctx.SetProtocol(ProtocolKind.IPv4, "IPv4", $"Fragmented IP protocol ({IpProtocols.Name(proto)}, offset {fragOffset}, id 0x{id:X4})");
            return;
        }
        IpProtocols.Dispatch(ctx, proto);
    }

    private static string DscpName(int dscp) => dscp switch
    {
        0 => "Default", 46 => "Expedited Forwarding", 34 => "AF41", 26 => "AF31", 18 => "AF21", 10 => "AF11", 8 => "CS1", 48 => "CS6", 56 => "CS7", _ => "Other",
    };
}

public sealed class Ipv6Dissector : IProtocolDissector
{
    public string Id => LayerIds.IPv6;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 40, "IPv6");
        uint first = ctx.U32(o);
        ushort payloadLen = ctx.U16(o + 4);
        byte next = ctx.U8(o + 6), hop = ctx.U8(o + 7);
        var src = ctx.Ipv6(o + 8);
        var dst = ctx.Ipv6(o + 24);
        var d = ctx.Details;
        d.SrcIp = src;
        d.DstIp = dst;
        d.Ttl = hop;
        ctx.Packet.Source = src.ToString();
        ctx.Packet.Destination = dst.ToString();

        var n = ctx.Layer($"Internet Protocol Version 6, Src: {src}, Dst: {dst}", o, 40);
        if (n is not null)
        {
            n.Add("Version", "6", o, 1);
            n.Add("Traffic class", $"0x{(first >> 20) & 0xFF:X2}", o, 2);
            n.Add("Flow label", $"0x{first & 0xFFFFF:X5}", o + 1, 3);
            n.Add("Payload length", payloadLen.ToString(), o + 4, 2);
            n.Add("Next header", $"{IpProtocols.Name(next)} ({next})", o + 6, 1);
            n.Add("Hop limit", hop.ToString(), o + 7, 1);
            n.Add("Source address", src.ToString(), o + 8, 16);
            n.Add("Destination address", dst.ToString(), o + 24, 16);
        }
        if (o + 40 + payloadLen < ctx.End) ctx.End = o + 40 + payloadLen;
        int p = o + 40;

        // Skip extension headers: hop-by-hop (0), routing (43), fragment (44), destination options (60).
        for (int i = 0; i < 8 && next is 0 or 43 or 44 or 60; i++)
        {
            ctx.Require(p, 8, "IPv6 extension header");
            int len = next == 44 ? 8 : (ctx.U8(p + 1) + 1) * 8;
            ctx.Require(p, len, "IPv6 extension header");
            n?.Add("Extension header", $"{ExtName(next)} ({len} bytes)", p, len);
            if (next == 44 && (ctx.U16(p + 2) & 0xFFF8) != 0)
            {
                ctx.Offset = p + 8;
                ctx.SetProtocol(ProtocolKind.IPv6, "IPv6", "Fragmented IPv6 packet");
                return;
            }
            next = ctx.U8(p);
            p += len;
        }
        if (n is not null) n.Length = p - o;
        ctx.Offset = p;
        IpProtocols.Dispatch(ctx, next);
    }

    private static string ExtName(byte t) => t switch { 0 => "Hop-by-Hop Options", 43 => "Routing", 44 => "Fragment", 60 => "Destination Options", _ => t.ToString() };
}

public sealed class IcmpDissector : IProtocolDissector
{
    public string Id => LayerIds.Icmp;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 4, "ICMP");
        byte type = ctx.U8(o), code = ctx.U8(o + 1);
        string name = type switch
        {
            0 => "Echo (ping) reply", 3 => $"Destination unreachable ({Unreachable(code)})", 5 => "Redirect", 8 => "Echo (ping) request",
            9 => "Router advertisement", 10 => "Router solicitation", 11 => "Time-to-live exceeded", 12 => "Parameter problem",
            13 => "Timestamp request", 14 => "Timestamp reply", _ => $"Type {type}",
        };
        string info = name;
        var n = ctx.Layer("Internet Control Message Protocol", o, ctx.Remaining);
        n?.Add("Type", $"{type} ({name})", o, 1);
        n?.Add("Code", code.ToString(), o + 1, 1);
        n?.Add("Checksum", $"0x{ctx.U16(o + 2):X4}", o + 2, 2);
        if (type is 0 or 8 && ctx.Has(o, 8))
        {
            ushort id = ctx.U16(o + 4), seq = ctx.U16(o + 6);
            info += $"  id=0x{id:X4}, seq={seq}, ttl={ctx.Details.Ttl}";
            n?.Add("Identifier", $"0x{id:X4}", o + 4, 2);
            n?.Add("Sequence number", seq.ToString(), o + 6, 2);
            if (ctx.Remaining > 8) n?.Add("Data", $"{ctx.Remaining - 8} bytes", o + 8, ctx.Remaining - 8);
        }
        ctx.SetProtocol(ProtocolKind.Icmp, "ICMP", info);
        ctx.Offset = ctx.End;
    }

    private static string Unreachable(byte c) => c switch
    {
        0 => "network unreachable", 1 => "host unreachable", 2 => "protocol unreachable", 3 => "port unreachable",
        4 => "fragmentation needed", 13 => "administratively prohibited", _ => $"code {c}",
    };
}

public sealed class IcmpV6Dissector : IProtocolDissector
{
    public string Id => LayerIds.IcmpV6;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 4, "ICMPv6");
        byte type = ctx.U8(o), code = ctx.U8(o + 1);
        string name = type switch
        {
            1 => "Destination unreachable", 2 => "Packet too big", 3 => "Time exceeded", 4 => "Parameter problem",
            128 => "Echo (ping) request", 129 => "Echo (ping) reply", 130 => "Multicast listener query", 131 => "Multicast listener report",
            133 => "Router solicitation", 134 => "Router advertisement", 135 => "Neighbor solicitation", 136 => "Neighbor advertisement",
            137 => "Redirect", 143 => "Multicast listener report v2", _ => $"Type {type}",
        };
        string info = name;
        var n = ctx.Layer("Internet Control Message Protocol v6", o, ctx.Remaining);
        n?.Add("Type", $"{name} ({type})", o, 1);
        n?.Add("Code", code.ToString(), o + 1, 1);
        n?.Add("Checksum", $"0x{ctx.U16(o + 2):X4}", o + 2, 2);
        if (type is 135 or 136 && ctx.Has(o, 24))
        {
            var target = ctx.Ipv6(o + 8);
            info += type == 135 ? $" for {target}" : $" {target}";
            n?.Add("Target address", target.ToString(), o + 8, 16);
        }
        else if (type is 128 or 129 && ctx.Has(o, 8))
        {
            info += $"  id=0x{ctx.U16(o + 4):X4}, seq={ctx.U16(o + 6)}";
            n?.Add("Identifier", $"0x{ctx.U16(o + 4):X4}", o + 4, 2);
            n?.Add("Sequence", ctx.U16(o + 6).ToString(), o + 6, 2);
        }
        ctx.SetProtocol(ProtocolKind.IcmpV6, "ICMPv6", info);
        ctx.Offset = ctx.End;
    }
}
