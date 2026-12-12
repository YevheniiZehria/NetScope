using System.Text;
using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

public sealed class TcpDissector : IProtocolDissector
{
    public string Id => LayerIds.Tcp;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 20, "TCP");
        ushort sport = ctx.U16(o), dport = ctx.U16(o + 2);
        uint seq = ctx.U32(o + 4), ack = ctx.U32(o + 8);
        int hlen = (ctx.U8(o + 12) >> 4) * 4;
        var flags = (TcpFlags)ctx.U8(o + 13);
        ushort win = ctx.U16(o + 14), csum = ctx.U16(o + 16), urg = ctx.U16(o + 18);
        if (hlen < 20) throw new TruncatedPacketException("TCP header length");
        var d = ctx.Details;
        d.SrcPort = sport;
        d.DstPort = dport;
        d.TcpFlags = flags;
        int payloadStart = Math.Min(o + hlen, ctx.End);
        int payload = ctx.End - payloadStart;
        d.PayloadLength = Math.Max(payload, 0);

        if (ctx.Layer($"Transmission Control Protocol, Src Port: {sport}, Dst Port: {dport}, Seq: {seq}, Len: {payload}", o, Math.Min(hlen, ctx.End - o)) is { } n)
        {
            n.Add("Source port", sport.ToString(), o, 2);
            n.Add("Destination port", dport.ToString(), o + 2, 2);
            n.Add("Sequence number", seq.ToString(), o + 4, 4);
            n.Add("Acknowledgment number", ack.ToString(), o + 8, 4);
            n.Add("Header length", $"{hlen} bytes", o + 12, 1);
            n.Add("Flags", $"0x{(byte)flags:X3} ({Format.Flags(flags)})", o + 13, 1);
            n.Add("Window", win.ToString(), o + 14, 2);
            n.Add("Checksum", $"0x{csum:X4}", o + 16, 2);
            n.Add("Urgent pointer", urg.ToString(), o + 18, 2);
            if (hlen > 20 && ctx.Has(o + 20, hlen - 20)) AddOptions(ctx, n, o + 20, hlen - 20);
            n.Add("Payload length", $"{payload} bytes", payloadStart, payload);
        }

        string info = $"{sport} → {dport} [{Format.Flags(flags)}] Seq={seq}{(flags.HasFlag(TcpFlags.Ack) ? $" Ack={ack}" : "")} Win={win} Len={payload}";
        ctx.SetProtocol(ProtocolKind.Tcp, "TCP", info);
        ctx.Offset = payloadStart;
        if (payload <= 0) return;

        var p = ctx.Payload;
        if (Ports(sport, dport, 53)) { ctx.DnsOverTcp = true; ctx.Next = LayerIds.Dns; }
        else if (HttpDissector.LooksLikeHttp(p) || Ports(sport, dport, 80, 8080, 8000, 8008, 3128) && p.Length > 0 && p[0] is >= (byte)'A' and <= (byte)'Z') ctx.Next = LayerIds.Http;
        else if (TlsDissector.LooksLikeTls(p)) ctx.Next = LayerIds.Tls;
        else if (Ports(sport, dport, 21)) ctx.Next = LayerIds.Ftp;
        else if (Ports(sport, dport, 23)) ctx.Next = LayerIds.Telnet;
        else if (Named(sport, dport) is { } named) { ctx.Named = named; ctx.Next = LayerIds.Named; }
    }

    private static (ProtocolKind, string)? Named(ushort s, ushort d)
    {
        if (Ports(s, d, 22)) return (ProtocolKind.Ssh, "SSH");
        if (Ports(s, d, 445, 139)) return (ProtocolKind.Smb, "SMB");
        if (Ports(s, d, 3389)) return (ProtocolKind.Rdp, "RDP");
        if (Ports(s, d, 443, 8443, 993, 995, 465, 853)) return (ProtocolKind.Tls, "TLS");
        if (Ports(s, d, 80, 8080)) return (ProtocolKind.Http, "HTTP");
        return null;
    }

    internal static bool Ports(ushort s, ushort d, params ushort[] ports) => Array.IndexOf(ports, s) >= 0 || Array.IndexOf(ports, d) >= 0;

    private static void AddOptions(DissectContext ctx, ProtocolLayerNode n, int o, int len)
    {
        var sb = new StringBuilder();
        int end = o + len;
        while (o < end)
        {
            byte kind = ctx.U8(o);
            if (kind == 0) break;
            if (kind == 1) { o++; continue; }
            if (o + 1 >= end) break;
            int l = ctx.U8(o + 1);
            if (l < 2 || o + l > end) break;
            sb.Append(kind switch
            {
                2 when l == 4 => $"MSS={ctx.U16(o + 2)} ",
                3 when l == 3 => $"WS={1 << ctx.U8(o + 2)} ",
                4 => "SACK_PERM ",
                5 => "SACK ",
                8 => "TS ",
                _ => $"opt{kind} ",
            });
            o += l;
        }
        n.Add("Options", sb.Length == 0 ? $"{len} bytes" : sb.ToString().Trim(), end - len, len);
    }
}

public sealed class UdpDissector : IProtocolDissector
{
    public string Id => LayerIds.Udp;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 8, "UDP");
        ushort sport = ctx.U16(o), dport = ctx.U16(o + 2), len = ctx.U16(o + 4), csum = ctx.U16(o + 6);
        var d = ctx.Details;
        d.SrcPort = sport;
        d.DstPort = dport;
        if (len >= 8 && o + len < ctx.End) ctx.End = o + len;
        int payload = ctx.End - (o + 8);
        d.PayloadLength = Math.Max(payload, 0);
        if (ctx.Layer($"User Datagram Protocol, Src Port: {sport}, Dst Port: {dport}", o, 8) is { } n)
        {
            n.Add("Source port", sport.ToString(), o, 2);
            n.Add("Destination port", dport.ToString(), o + 2, 2);
            n.Add("Length", len.ToString(), o + 4, 2);
            n.Add("Checksum", $"0x{csum:X4}", o + 6, 2);
        }
        ctx.SetProtocol(ProtocolKind.Udp, "UDP", $"{sport} → {dport} Len={payload}");
        ctx.Offset = o + 8;
        if (payload <= 0) return;

        if (TcpDissector.Ports(sport, dport, 53, 5353, 5355)) ctx.Next = LayerIds.Dns;
        else if (TcpDissector.Ports(sport, dport, 67, 68)) ctx.Next = LayerIds.Dhcp;
        else if (TcpDissector.Ports(sport, dport, 1900)) ctx.Next = LayerIds.Ssdp;
        else if (TcpDissector.Ports(sport, dport, 137)) ctx.Next = LayerIds.NetBios;
        else if (TcpDissector.Ports(sport, dport, 123)) { ctx.Named = (ProtocolKind.Ntp, "NTP"); ctx.Next = LayerIds.Named; }
        else if (TcpDissector.Ports(sport, dport, 443)) { ctx.Named = (ProtocolKind.Quic, "QUIC"); ctx.Next = LayerIds.Named; }
    }
}

/// <summary>Labels payloads identified by well-known port only (no parsing).</summary>
public sealed class NamedPayloadDissector : IProtocolDissector
{
    public string Id => LayerIds.Named;

    public void Dissect(DissectContext ctx)
    {
        var (kind, name) = ctx.Named;
        var d = ctx.Details;
        ctx.Layer($"{name} ({ctx.Remaining} bytes)", ctx.Offset, ctx.Remaining)?.Add("Encrypted / opaque payload", Format.HexBytes(ctx.Payload, 48), ctx.Offset, ctx.Remaining);
        ctx.SetProtocol(kind, name, $"{d.SrcPort} → {d.DstPort} {name} payload, {ctx.Remaining} bytes");
        ctx.Offset = ctx.End;
    }
}
