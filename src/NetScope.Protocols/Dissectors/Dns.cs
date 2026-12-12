using System.Net;
using System.Text;
using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

/// <summary>DNS, mDNS (5353) and LLMNR (5355), over UDP or TCP. Parses every resource-record section with name compression.</summary>
public sealed class DnsDissector : IProtocolDissector
{
    public string Id => LayerIds.Dns;

    public void Dissect(DissectContext ctx)
    {
        int start = ctx.Offset;
        if (ctx.DnsOverTcp)
        {
            ctx.Require(start, 2, "DNS length");
            start += 2;
        }
        ctx.Require(start, 12, "DNS");
        var d = ctx.Details;
        bool mdns = d.SrcPort == 5353 || d.DstPort == 5353;
        bool llmnr = d.SrcPort == 5355 || d.DstPort == 5355;
        ushort id = ctx.U16(start), flags = ctx.U16(start + 2);
        int qd = ctx.U16(start + 4), an = ctx.U16(start + 6), ns = ctx.U16(start + 8), ar = ctx.U16(start + 10);
        bool response = (flags & 0x8000) != 0;
        int opcode = (flags >> 11) & 0xF, rcode = flags & 0xF;
        var info = new DnsInfo { Id = id, IsResponse = response, ResponseCode = rcode, IsMulticast = mdns };
        d.Dns = info;

        string name = mdns ? "MDNS" : llmnr ? "LLMNR" : "DNS";
        var n = ctx.Layer(mdns ? "Multicast Domain Name System" : llmnr ? "Link-local Multicast Name Resolution" : "Domain Name System", ctx.Offset, ctx.Remaining);
        n?.Add("Transaction ID", $"0x{id:X4}", start, 2);
        n?.Add("Flags", $"0x{flags:X4} ({(response ? "response" : "query")}, opcode {opcode}{(response ? $", {RcodeName(rcode)}" : "")}{((flags & 0x0400) != 0 ? ", authoritative" : "")}{((flags & 0x0100) != 0 ? ", recursion desired" : "")})", start + 2, 2);
        n?.Add("Questions", qd.ToString(), start + 4, 2);
        n?.Add("Answer RRs", an.ToString(), start + 6, 2);
        n?.Add("Authority RRs", ns.ToString(), start + 8, 2);
        n?.Add("Additional RRs", ar.ToString(), start + 10, 2);

        int pos = start + 12;
        try
        {
            var qn = qd > 0 ? n?.AddChild("Queries", pos, 0) : null;
            for (int i = 0; i < qd && i < 64; i++)
            {
                int q0 = pos;
                string qname = DnsReader.ReadName(ctx, start, ref pos);
                ctx.Require(pos, 4, "DNS question");
                ushort qtype = ctx.U16(pos), qclass = ctx.U16(pos + 2);
                pos += 4;
                info.Questions.Add(new DnsQuestion(qname, qtype));
                qn?.Add(qname, $"type {DnsTypes.Name(qtype)}, class {(qclass & 0x7FFF) switch { 1 => "IN", var c => c.ToString() }}", q0, pos - q0);
            }
            if (qn is not null) qn.Length = pos - qn.Offset;

            ReadSection(ctx, start, ref pos, an, "Answers", info, n);
            ReadSection(ctx, start, ref pos, ns, "Authoritative nameservers", info, n);
            ReadSection(ctx, start, ref pos, ar, "Additional records", info, n);
        }
        finally
        {
            ctx.SetProtocol(mdns ? ProtocolKind.Mdns : llmnr ? ProtocolKind.Llmnr : ProtocolKind.Dns, name, Summary(info, opcode));
            ctx.Offset = ctx.End;
        }
    }

    private static void ReadSection(DissectContext ctx, int start, ref int pos, int count, string title, DnsInfo info, ProtocolLayerNode? n)
    {
        if (count == 0) return;
        var sec = n?.AddChild(title, pos, 0);
        for (int i = 0; i < count && i < 128; i++)
        {
            int r0 = pos;
            string rname = DnsReader.ReadName(ctx, start, ref pos);
            ctx.Require(pos, 10, "DNS record");
            ushort type = ctx.U16(pos);
            uint ttl = ctx.U32(pos + 4);
            ushort rdlen = ctx.U16(pos + 8);
            pos += 10;
            ctx.Require(pos, rdlen, "DNS rdata");
            string data = RData(ctx, start, pos, rdlen, type);
            pos += rdlen;
            if (type != DnsTypes.OPT) info.Answers.Add(new DnsAnswer(rname, type, ttl, data));
            sec?.Add(rname, $"type {DnsTypes.Name(type)}, ttl {ttl}, {data}", r0, pos - r0);
        }
        if (sec is not null) sec.Length = pos - sec.Offset;
    }

    private static string RData(DissectContext ctx, int start, int pos, int len, ushort type)
    {
        switch (type)
        {
            case DnsTypes.A when len == 4: return ctx.Ipv4(pos).ToString();
            case DnsTypes.AAAA when len == 16: return ctx.Ipv6(pos).ToString();
            case DnsTypes.CNAME or DnsTypes.PTR or DnsTypes.NS:
            {
                int p = pos;
                return DnsReader.ReadName(ctx, start, ref p);
            }
            case DnsTypes.MX when len >= 3:
            {
                int p = pos + 2;
                return $"{ctx.U16(pos)} {DnsReader.ReadName(ctx, start, ref p)}";
            }
            case DnsTypes.SRV when len >= 7:
            {
                int p = pos + 6;
                return $"priority {ctx.U16(pos)}, weight {ctx.U16(pos + 2)}, port {ctx.U16(pos + 4)}, target {DnsReader.ReadName(ctx, start, ref p)}";
            }
            case DnsTypes.TXT:
            {
                var parts = new List<string>();
                for (int p = pos; p < pos + len;)
                {
                    int l = ctx.U8(p);
                    if (p + 1 + l > pos + len) break;
                    parts.Add(Encoding.UTF8.GetString(ctx.Data, p + 1, l));
                    p += 1 + l;
                }
                return string.Join("; ", parts);
            }
            case DnsTypes.OPT: return $"EDNS0, {len} bytes";
            default: return $"{len} bytes";
        }
    }

    private static string RcodeName(int r) => r switch
    {
        0 => "No error", 1 => "Format error", 2 => "Server failure", 3 => "No such name", 4 => "Not implemented", 5 => "Refused", _ => $"rcode {r}",
    };

    private static string Summary(DnsInfo info, int opcode)
    {
        var sb = new StringBuilder(info.IsResponse ? "Standard query response" : opcode == 0 ? "Standard query" : $"Opcode {opcode}");
        sb.Append($" 0x{info.Id:X4}");
        foreach (var q in info.Questions.Take(3)) sb.Append($" {q.TypeName} {q.Name}");
        if (info.IsNxDomain) sb.Append(" No such name");
        else if (info.IsResponse && info.ResponseCode != 0) sb.Append($" {RcodeName(info.ResponseCode)}");
        foreach (var a in info.Answers.Take(3)) sb.Append($" {a.TypeName} {a.Data}");
        if (info.Answers.Count > 3) sb.Append(" …");
        return sb.ToString();
    }
}

internal static class DnsReader
{
    /// <summary>Reads a (possibly compressed) domain name. <paramref name="pos"/> advances past the name in the original position.</summary>
    public static string ReadName(DissectContext ctx, int msgStart, ref int pos)
    {
        var sb = new StringBuilder();
        int p = pos, jumps = 0;
        bool jumped = false;
        while (true)
        {
            ctx.Require(p, 1, "DNS name");
            byte len = ctx.U8(p);
            if (len == 0)
            {
                if (!jumped) pos = p + 1;
                break;
            }
            if ((len & 0xC0) == 0xC0)
            {
                ctx.Require(p, 2, "DNS name pointer");
                int target = msgStart + (ctx.U16(p) & 0x3FFF);
                if (!jumped) pos = p + 2;
                jumped = true;
                if (++jumps > 16) throw new TruncatedPacketException("DNS name loop");
                p = target;
                continue;
            }
            if ((len & 0xC0) != 0) throw new TruncatedPacketException("DNS label type");
            ctx.Require(p + 1, len, "DNS label");
            if (sb.Length > 0) sb.Append('.');
            for (int i = 0; i < len; i++)
            {
                byte c = ctx.Data[p + 1 + i];
                sb.Append(c is >= 0x21 and < 0x7F ? (char)c : '?');
            }
            if (sb.Length > 255) throw new TruncatedPacketException("DNS name too long");
            p += 1 + len;
        }
        return sb.Length == 0 ? "<Root>" : sb.ToString();
    }
}

/// <summary>NetBIOS Name Service (UDP 137): DNS-like header with first-level encoded names.</summary>
public sealed class NetBiosDissector : IProtocolDissector
{
    public string Id => LayerIds.NetBios;

    public void Dissect(DissectContext ctx)
    {
        int s = ctx.Offset;
        ctx.Require(s, 12, "NBNS");
        ushort id = ctx.U16(s), flags = ctx.U16(s + 2);
        int qd = ctx.U16(s + 4), an = ctx.U16(s + 6);
        bool response = (flags & 0x8000) != 0;
        int opcode = (flags >> 11) & 0xF;
        int pos = s + 12;
        string? name = null;
        byte suffix = 0;
        if (qd + an > 0 && ctx.Has(pos, 34) && ctx.U8(pos) == 32)
            (name, suffix) = Decode(ctx.Data.AsSpan(pos + 1, 32));

        string op = opcode switch { 0 => "Name query", 5 => "Registration", 6 => "Release", 7 => "WACK", 8 or 9 => "Refresh", _ => $"Opcode {opcode}" };
        if (ctx.Layer("NetBIOS Name Service", s, ctx.Remaining) is { } n)
        {
            n.Add("Transaction ID", $"0x{id:X4}", s, 2);
            n.Add("Flags", $"0x{flags:X4} ({(response ? "response" : "request")}, {op})", s + 2, 2);
            if (name is not null) n.Add("Name", $"{name}<{suffix:X2}>", pos, 34);
        }
        // A host announcing (registration / refresh) or answering for its own workstation/server name.
        if (name is not null && name != "*" && suffix is 0x00 or 0x20 && (opcode is 5 or 8 or 9 || response && an > 0))
            ctx.Details.NetBiosName = name;
        ctx.SetProtocol(ProtocolKind.NetBios, "NBNS", $"{op}{(response ? " response" : "")} 0x{id:X4} {name}{(name is null ? "" : $"<{suffix:X2}>")}");
        ctx.Offset = ctx.End;
    }

    public static (string Name, byte Suffix) Decode(ReadOnlySpan<byte> enc)
    {
        Span<byte> raw = stackalloc byte[16];
        for (int i = 0; i < 16; i++) raw[i] = (byte)(((enc[i * 2] - 'A') & 0xF) << 4 | ((enc[i * 2 + 1] - 'A') & 0xF));
        return (Encoding.ASCII.GetString(raw[..15]).TrimEnd(' ', '\0'), raw[15]);
    }
}
