using System.Text;
using NetScope.Domain;

namespace NetScope.Protocols.Dissectors;

/// <summary>TLS record layer plus ClientHello/ServerHello parsing (SNI, ALPN, versions, cipher suites). Nothing is decrypted.</summary>
public sealed class TlsDissector : IProtocolDissector
{
    public string Id => LayerIds.Tls;

    public static bool LooksLikeTls(ReadOnlySpan<byte> p) =>
        p.Length >= 5 && p[0] is >= 20 and <= 23 && p[1] == 3 && p[2] <= 4;

    public void Dissect(DissectContext ctx)
    {
        var parts = new List<string>();
        TlsInfo? info = null;
        int o = ctx.Offset;
        for (int rec = 0; rec < 16 && ctx.Has(o, 5) && LooksLikeTls(ctx.Data.AsSpan(o, 5)); rec++)
        {
            byte type = ctx.U8(o);
            ushort ver = ctx.U16(o + 1), len = ctx.U16(o + 3);
            int body = o + 5, avail = Math.Min(len, ctx.End - body);
            string typeName = type switch { 20 => "Change Cipher Spec", 21 => "Alert", 22 => "Handshake", 23 => "Application Data", _ => $"Type {type}" };
            info ??= new TlsInfo { RecordVersion = ver, ContentType = typeName };
            var n = ctx.Layer($"Transport Layer Security: {TlsInfo.VersionName(ver)} Record Layer: {typeName}", o, 5 + Math.Max(avail, 0));
            n?.Add("Content type", $"{typeName} ({type})", o, 1);
            n?.Add("Version", TlsInfo.VersionName(ver), o + 1, 2);
            n?.Add("Length", len.ToString(), o + 3, 2);

            if (type == 22 && avail >= 4) parts.Add(Handshake(ctx, body, avail, info, n));
            else parts.Add(type == 21 && avail >= 2 ? $"Alert (level {ctx.U8(body)}, description {ctx.U8(body + 1)})" : typeName);
            o = body + len;
        }

        if (info is null)
        {
            ctx.SetProtocol(ProtocolKind.Tls, "TLS", $"Continuation data ({ctx.Remaining} bytes)");
            ctx.Offset = ctx.End;
            return;
        }
        ctx.Details.Tls = info;
        string version = info.SupportedVersions.Contains(0x0304) && info.HandshakeType != "Client Hello" ? "TLSv1.3" : VersionTag(info.ClientVersion ?? info.RecordVersion);
        ctx.SetProtocol(ProtocolKind.Tls, version, string.Join(", ", parts.Distinct()));
        ctx.Offset = ctx.End;
    }

    private static string VersionTag(ushort v) => v switch { 0x0301 => "TLSv1.0", 0x0302 => "TLSv1.1", 0x0303 => "TLSv1.2", 0x0304 => "TLSv1.3", 0x0300 => "SSLv3", _ => "TLS" };

    private static string Handshake(DissectContext ctx, int o, int avail, TlsInfo info, ProtocolLayerNode? parent)
    {
        byte hs = ctx.U8(o);
        int hlen = ctx.U8(o + 1) << 16 | ctx.U16(o + 2);
        string name = hs switch
        {
            1 => "Client Hello", 2 => "Server Hello", 4 => "New Session Ticket", 8 => "Encrypted Extensions", 11 => "Certificate",
            12 => "Server Key Exchange", 13 => "Certificate Request", 14 => "Server Hello Done", 15 => "Certificate Verify",
            16 => "Client Key Exchange", 20 => "Finished", _ => "Encrypted Handshake Message",
        };
        if (hlen > 1 << 16 || hs > 24) name = "Encrypted Handshake Message";
        info.HandshakeType ??= name;
        var n = parent?.AddChild($"Handshake Protocol: {name}", o, Math.Min(4 + hlen, avail));
        n?.Add("Handshake type", $"{name} ({hs})", o, 1);
        n?.Add("Length", hlen.ToString(), o + 1, 3);
        if (hs is not (1 or 2)) return name;

        int end = o + Math.Min(4 + hlen, avail);
        int p = o + 4;
        if (p + 34 > end) return name;
        ushort cv = ctx.U16(p);
        info.ClientVersion = cv;
        n?.Add("Version", TlsInfo.VersionName(cv), p, 2);
        n?.Add("Random", Format.HexBytes(ctx.Data.AsSpan(p + 2, 32)), p + 2, 32);
        p += 34;
        if (p + 1 > end) return name;
        int sidLen = ctx.U8(p);
        n?.Add("Session ID length", sidLen.ToString(), p, 1);
        p += 1 + sidLen;
        if (hs == 1)
        {
            if (p + 2 > end) return name;
            int csLen = ctx.U16(p);
            var cs = n?.AddChild($"Cipher Suites ({csLen / 2} suites)", p, 2 + csLen);
            for (int i = p + 2; i + 2 <= p + 2 + csLen && i + 2 <= end; i += 2)
            {
                ushort suite = ctx.U16(i);
                info.CipherSuites.Add(suite);
                cs?.Add("Cipher Suite", CipherName(suite), i, 2);
            }
            p += 2 + csLen;
            if (p + 1 > end) return name;
            p += 1 + ctx.U8(p); // compression methods
        }
        else
        {
            if (p + 3 > end) return name;
            ushort suite = ctx.U16(p);
            info.CipherSuites.Add(suite);
            n?.Add("Cipher Suite", CipherName(suite), p, 2);
            p += 3;
        }
        if (p + 2 > end) return name;
        int extEnd = Math.Min(p + 2 + ctx.U16(p), end);
        var exts = n?.AddChild("Extensions", p, extEnd - p);
        p += 2;
        while (p + 4 <= extEnd)
        {
            ushort et = ctx.U16(p), el = ctx.U16(p + 2);
            int d = p + 4;
            if (d + el > extEnd) break;
            switch (et)
            {
                case 0 when el >= 5: // server_name
                {
                    int nl = ctx.U16(d + 3);
                    if (d + 5 + nl <= d + el)
                    {
                        info.ServerName = Encoding.ASCII.GetString(ctx.Data, d + 5, nl);
                        exts?.Add("Server Name Indication", info.ServerName, d + 5, nl);
                    }
                    break;
                }
                case 16 when el >= 2: // ALPN
                    for (int q = d + 2; q < d + el;)
                    {
                        int l = ctx.U8(q);
                        if (q + 1 + l > d + el) break;
                        info.Alpn.Add(Encoding.ASCII.GetString(ctx.Data, q + 1, l));
                        q += 1 + l;
                    }
                    exts?.Add("ALPN", string.Join(", ", info.Alpn), d, el);
                    break;
                case 43: // supported_versions
                    if (hs == 1 && el >= 1)
                        for (int q = d + 1; q + 2 <= d + el; q += 2) info.SupportedVersions.Add(ctx.U16(q));
                    else if (hs == 2 && el == 2) info.SupportedVersions.Add(ctx.U16(d));
                    exts?.Add("Supported versions", string.Join(", ", info.SupportedVersions.Where(v => (v & 0x0F0F) != 0x0A0A).Select(TlsInfo.VersionName)), d, el);
                    break;
                default:
                    exts?.Add("Extension", $"{ExtName(et)} ({el} bytes)", p, 4 + el);
                    break;
            }
            p = d + el;
        }
        return hs == 1 && info.ServerName is not null ? $"Client Hello (SNI={info.ServerName})" : name;
    }

    private static string ExtName(ushort t) => t switch
    {
        5 => "status_request", 10 => "supported_groups", 11 => "ec_point_formats", 13 => "signature_algorithms", 18 => "signed_certificate_timestamp",
        21 => "padding", 23 => "extended_master_secret", 35 => "session_ticket", 41 => "pre_shared_key", 45 => "psk_key_exchange_modes",
        51 => "key_share", 65281 => "renegotiation_info", _ when (t & 0x0F0F) == 0x0A0A => "GREASE", _ => $"type {t}",
    };

    public static string CipherName(ushort s) => s switch
    {
        0x1301 => "TLS_AES_128_GCM_SHA256", 0x1302 => "TLS_AES_256_GCM_SHA384", 0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA", 0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x00FF => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        _ when (s & 0x0F0F) == 0x0A0A => $"Reserved (GREASE) 0x{s:X4}",
        _ => $"0x{s:X4}",
    };
}

public sealed class DhcpDissector : IProtocolDissector
{
    public string Id => LayerIds.Dhcp;

    public void Dissect(DissectContext ctx)
    {
        int o = ctx.Offset;
        ctx.Require(o, 240, "DHCP");
        byte op = ctx.U8(o), hlen = ctx.U8(o + 2);
        uint xid = ctx.U32(o + 4);
        string mac = hlen == 6 ? ctx.Mac(o + 28) : Format.HexBytes(ctx.Data.AsSpan(o + 28, Math.Min((int)hlen, 16)));
        var ciaddr = ctx.Ipv4(o + 12);
        var yiaddr = ctx.Ipv4(o + 16);
        bool cookie = ctx.U32(o + 236) == 0x63825363;

        var n = ctx.Layer("Dynamic Host Configuration Protocol", o, ctx.Remaining);
        n?.Add("Message type", op == 1 ? "Boot Request (1)" : "Boot Reply (2)", o, 1);
        n?.Add("Transaction ID", $"0x{xid:X8}", o + 4, 4);
        n?.Add("Client IP address", ciaddr.ToString(), o + 12, 4);
        n?.Add("Your (client) IP address", yiaddr.ToString(), o + 16, 4);
        n?.Add("Next server IP address", ctx.Ipv4(o + 20).ToString(), o + 20, 4);
        n?.Add("Relay agent IP address", ctx.Ipv4(o + 24).ToString(), o + 24, 4);
        n?.Add("Client MAC address", mac, o + 28, 16);

        byte msgType = 0;
        System.Net.IPAddress? requested = null;
        string? host = null, vendor = null;
        if (cookie)
        {
            var opts = n?.AddChild("Options", o + 240, ctx.End - (o + 240));
            int p = o + 240;
            while (p < ctx.End)
            {
                byte code = ctx.U8(p);
                if (code == 255) { opts?.Add("Option (255)", "End", p, 1); break; }
                if (code == 0) { p++; continue; }
                if (p + 1 >= ctx.End) break;
                int len = ctx.U8(p + 1);
                int d = p + 2;
                if (d + len > ctx.End) throw new TruncatedPacketException("DHCP option");
                switch (code)
                {
                    case 53 when len >= 1: msgType = ctx.U8(d); break;
                    case 50 when len == 4: requested = ctx.Ipv4(d); break;
                    case 12: host = Encoding.ASCII.GetString(ctx.Data, d, len).TrimEnd('\0'); break;
                    case 60: vendor = Encoding.ASCII.GetString(ctx.Data, d, len).TrimEnd('\0'); break;
                }
                opts?.Add($"Option ({code}) {OptionName(code)}", OptionValue(ctx, code, d, len, msgType), p, 2 + len);
                p = d + len;
            }
        }

        var info = new DhcpInfo { MessageType = msgType, ClientMac = mac, ClientIp = ciaddr, YourIp = yiaddr, RequestedIp = requested, Hostname = host, VendorClass = vendor };
        ctx.Details.Dhcp = info;
        ctx.SetProtocol(ProtocolKind.Dhcp, "DHCP", $"DHCP {info.MessageTypeName} - Transaction ID 0x{xid:X8}{(host is null ? "" : $" ({host})")}");
        ctx.Offset = ctx.End;
    }

    private static string OptionName(byte c) => c switch
    {
        1 => "Subnet Mask", 3 => "Router", 6 => "Domain Name Server", 12 => "Host Name", 15 => "Domain Name", 50 => "Requested IP Address",
        51 => "IP Address Lease Time", 53 => "DHCP Message Type", 54 => "DHCP Server Identifier", 55 => "Parameter Request List",
        57 => "Maximum DHCP Message Size", 60 => "Vendor class identifier", 61 => "Client identifier", 81 => "Client FQDN", _ => "",
    };

    private static string OptionValue(DissectContext ctx, byte code, int d, int len, byte msgType) => code switch
    {
        53 => new DhcpInfo { MessageType = msgType }.MessageTypeName,
        1 or 3 or 6 or 50 or 54 when len >= 4 => string.Join(", ", Enumerable.Range(0, len / 4).Select(i => ctx.Ipv4(d + i * 4).ToString())),
        12 or 15 or 60 => Encoding.ASCII.GetString(ctx.Data, d, len).TrimEnd('\0'),
        51 when len == 4 => $"{ctx.U32(d)} s",
        _ => Format.HexBytes(ctx.Data.AsSpan(d, len), 24),
    };
}
