using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

internal static class EtherTypes
{
    public const ushort IPv4 = 0x0800, Arp = 0x0806, Vlan = 0x8100, QinQ = 0x88A8, IPv6 = 0x86DD, Lldp = 0x88CC, Eapol = 0x888E;

    public static string Name(ushort t) => t switch
    {
        IPv4 => "IPv4", Arp => "ARP", Vlan => "802.1Q VLAN", QinQ => "802.1ad", IPv6 => "IPv6", Lldp => "LLDP", Eapol => "EAPOL",
        _ => $"0x{t:X4}",
    };

    public static string? NextLayer(ushort t) => t switch
    {
        IPv4 => LayerIds.IPv4, IPv6 => LayerIds.IPv6, Arp => LayerIds.Arp, Vlan or QinQ => LayerIds.Vlan, _ => null,
    };

    public static void Dispatch(DissectContext ctx, ushort type)
    {
        ctx.Details.EtherType = type;
        ctx.Next = NextLayer(type);
        if (ctx.Next is null) ctx.SetProtocol(ProtocolKind.Ethernet, type < 0x0600 ? "LLC" : EtherTypes.Name(type),
            type < 0x0600 ? $"IEEE 802.3, length {type}" : $"EtherType {EtherTypes.Name(type)}");
    }
}

public sealed class EthernetDissector : IProtocolDissector
{
    public string Id => LayerIds.Ethernet;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 14, "Ethernet");
        string dst = ctx.Mac(o), src = ctx.Mac(o + 6);
        ushort type = ctx.U16(o + 12);
        ctx.Details.DstMac = dst;
        ctx.Details.SrcMac = src;
        if (ctx.Layer($"Ethernet II, Src: {src}, Dst: {dst}", o, 14) is { } n)
        {
            n.Add("Destination", dst + Describe(ctx.Data[o]), o, 6);
            n.Add("Source", src, o + 6, 6);
            n.Add("Type", $"{EtherTypes.Name(type)} (0x{type:X4})", o + 12, 2);
        }
        ctx.Offset = o + 14;
        ctx.SetProtocol(ProtocolKind.Ethernet, "Ethernet", $"{src} → {dst}");
        EtherTypes.Dispatch(ctx, type);
    }

    private static string Describe(byte first) =>
        first == 0xFF ? " (broadcast)" : (first & 1) == 1 ? " (multicast)" : "";
}

/// <summary>Link type 101 (raw IP): the frame starts directly with an IPv4 or IPv6 header.</summary>
public sealed class RawIpDissector : IProtocolDissector
{
    public string Id => LayerIds.RawIp;

    public void Dissect(DissectContext ctx)
    {
        ctx.Require(ctx.Offset, 1, "Raw IP");
        int version = ctx.U8(ctx.Offset) >> 4;
        ctx.Next = version switch { 4 => LayerIds.IPv4, 6 => LayerIds.IPv6, _ => null };
        ctx.Details.EtherType = version == 6 ? EtherTypes.IPv6 : EtherTypes.IPv4;
        if (ctx.Next is null) ctx.SetProtocol(ProtocolKind.Unknown, "Raw", $"Unknown IP version {version}");
    }
}

public sealed class VlanDissector : IProtocolDissector
{
    public string Id => LayerIds.Vlan;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 4, "802.1Q");
        ushort tci = ctx.U16(o), type = ctx.U16(o + 2);
        int vid = tci & 0x0FFF, pcp = tci >> 13;
        ctx.Details.VlanId ??= (ushort)vid;
        if (ctx.Layer($"802.1Q Virtual LAN, PRI: {pcp}, ID: {vid}", o, 4) is { } n)
        {
            n.Add("Priority (PCP)", pcp.ToString(), o, 2);
            n.Add("Drop eligible", ((tci >> 12) & 1).ToString(), o, 2);
            n.Add("VLAN ID", vid.ToString(), o, 2);
            n.Add("Type", $"{EtherTypes.Name(type)} (0x{type:X4})", o + 2, 2);
        }
        ctx.Offset = o + 4;
        EtherTypes.Dispatch(ctx, type);
    }
}

public sealed class ArpDissector : IProtocolDissector
{
    public string Id => LayerIds.Arp;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 28, "ARP");
        ushort htype = ctx.U16(o), ptype = ctx.U16(o + 2), op = ctx.U16(o + 6);
        byte hlen = ctx.U8(o + 4), plen = ctx.U8(o + 5);
        if (htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4)
        {
            ctx.SetProtocol(ProtocolKind.Arp, "ARP", $"Unsupported ARP (hw {htype}, proto 0x{ptype:X4})");
            ctx.Offset = ctx.End;
            return;
        }
        var arp = new ArpInfo(op, ctx.Mac(o + 8), ctx.Ipv4(o + 14), ctx.Mac(o + 18), ctx.Ipv4(o + 24));
        ctx.Details.Arp = arp;
        string info = op switch
        {
            1 when arp.IsGratuitous => $"Gratuitous ARP for {arp.SenderIp} (Request)",
            1 => $"Who has {arp.TargetIp}? Tell {arp.SenderIp}",
            2 when arp.IsGratuitous => $"Gratuitous ARP for {arp.SenderIp} (Reply)",
            2 => $"{arp.SenderIp} is at {arp.SenderMac}",
            _ => $"ARP opcode {op}",
        };
        ctx.SetProtocol(ProtocolKind.Arp, "ARP", info);
        if (ctx.Layer($"Address Resolution Protocol ({(op == 1 ? "request" : op == 2 ? "reply" : op.ToString())}{(arp.IsGratuitous ? ", gratuitous" : "")})", o, 28) is { } n)
        {
            n.Add("Hardware type", "Ethernet (1)", o, 2);
            n.Add("Protocol type", "IPv4 (0x0800)", o + 2, 2);
            n.Add("Hardware size", hlen.ToString(), o + 4, 1);
            n.Add("Protocol size", plen.ToString(), o + 5, 1);
            n.Add("Opcode", op == 1 ? "request (1)" : op == 2 ? "reply (2)" : op.ToString(), o + 6, 2);
            n.Add("Sender MAC address", arp.SenderMac, o + 8, 6);
            n.Add("Sender IP address", arp.SenderIp.ToString(), o + 14, 4);
            n.Add("Target MAC address", arp.TargetMac, o + 18, 6);
            n.Add("Target IP address", arp.TargetIp.ToString(), o + 24, 4);
        }
        ctx.Packet.Source = arp.SenderMac;
        ctx.Packet.Destination = ctx.Details.DstMac ?? arp.TargetMac;
        ctx.Offset = o + 28;
        ctx.End = ctx.Offset; // the rest is Ethernet padding
    }
}
