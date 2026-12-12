using System.Buffers.Binary;
using System.Net;
using System.Text;
using NetScope.Application;

namespace NetScope.Tests;

/// <summary>Builds well-formed frames for dissector, rule and pipeline tests.</summary>
internal static class PacketBuilder
{
    public const string MacA = "AA:BB:CC:00:00:01", MacB = "AA:BB:CC:00:00:02", Broadcast = "FF:FF:FF:FF:FF:FF";

    public static byte[] Mac(string m) => m.Split(':').Select(x => Convert.ToByte(x, 16)).ToArray();

    public static byte[] Ethernet(string dst, string src, ushort type, byte[] payload, ushort? vlan = null)
    {
        var b = new List<byte>();
        b.AddRange(Mac(dst));
        b.AddRange(Mac(src));
        if (vlan is { } v) { b.AddRange(U16(0x8100)); b.AddRange(U16((ushort)(0x6000 | v))); }
        b.AddRange(U16(type));
        b.AddRange(payload);
        return b.ToArray();
    }

    public static byte[] Ipv4(string src, string dst, byte proto, byte[] payload, byte ttl = 64)
    {
        var h = new byte[20];
        h[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(2), (ushort)(20 + payload.Length));
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(4), 0x1234);
        h[6] = 0x40; // DF
        h[8] = ttl;
        h[9] = proto;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(h, 12);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(h, 16);
        return [.. h, .. payload];
    }

    public static byte[] Ipv6(string src, string dst, byte next, byte[] payload)
    {
        var h = new byte[40];
        h[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(4), (ushort)payload.Length);
        h[6] = next;
        h[7] = 255;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(h, 8);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(h, 24);
        return [.. h, .. payload];
    }

    public static byte[] Tcp(ushort sport, ushort dport, byte flags, byte[]? payload = null, uint seq = 1000, uint ack = 0)
    {
        var h = new byte[20];
        BinaryPrimitives.WriteUInt16BigEndian(h, sport);
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(2), dport);
        BinaryPrimitives.WriteUInt32BigEndian(h.AsSpan(4), seq);
        BinaryPrimitives.WriteUInt32BigEndian(h.AsSpan(8), ack);
        h[12] = 5 << 4;
        h[13] = flags;
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(14), 64240);
        return [.. h, .. payload ?? []];
    }

    public static byte[] Udp(ushort sport, ushort dport, byte[] payload)
    {
        var h = new byte[8];
        BinaryPrimitives.WriteUInt16BigEndian(h, sport);
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(2), dport);
        BinaryPrimitives.WriteUInt16BigEndian(h.AsSpan(4), (ushort)(8 + payload.Length));
        return [.. h, .. payload];
    }

    public static byte[] Arp(ushort op, string senderMac, string senderIp, string targetMac, string targetIp)
    {
        var b = new List<byte>();
        b.AddRange(U16(1)); b.AddRange(U16(0x0800)); b.Add(6); b.Add(4); b.AddRange(U16(op));
        b.AddRange(Mac(senderMac)); b.AddRange(IPAddress.Parse(senderIp).GetAddressBytes());
        b.AddRange(Mac(targetMac)); b.AddRange(IPAddress.Parse(targetIp).GetAddressBytes());
        return Ethernet(op == 1 ? Broadcast : targetMac, senderMac, 0x0806, [.. b, .. new byte[18]]); // padded to 60 bytes
    }

    public static byte[] DnsName(string name, Dictionary<string, int>? compress = null, int baseOffset = 0)
    {
        var b = new List<byte>();
        foreach (var label in name.Split('.'))
        {
            b.Add((byte)label.Length);
            b.AddRange(Encoding.ASCII.GetBytes(label));
        }
        b.Add(0);
        return b.ToArray();
    }

    /// <summary>DNS message; answers use a compression pointer to the question name (offset 12).</summary>
    public static byte[] Dns(ushort id, bool response, string qname, ushort qtype, int rcode = 0, params (ushort Type, byte[] Data)[] answers)
    {
        var b = new List<byte>();
        b.AddRange(U16(id));
        b.AddRange(U16((ushort)((response ? 0x8180 : 0x0100) | rcode)));
        b.AddRange(U16(1)); b.AddRange(U16((ushort)answers.Length)); b.AddRange(U16(0)); b.AddRange(U16(0));
        b.AddRange(DnsName(qname)); b.AddRange(U16(qtype)); b.AddRange(U16(1));
        foreach (var (type, data) in answers)
        {
            b.AddRange(U16(0xC00C)); b.AddRange(U16(type)); b.AddRange(U16(1)); b.AddRange(U32(300));
            b.AddRange(U16((ushort)data.Length)); b.AddRange(data);
        }
        return b.ToArray();
    }

    public static byte[] TlsClientHello(string sni, params string[] alpn)
    {
        var ext = new List<byte>();
        var name = Encoding.ASCII.GetBytes(sni);
        ext.AddRange(U16(0)); ext.AddRange(U16((ushort)(name.Length + 5))); ext.AddRange(U16((ushort)(name.Length + 3))); ext.Add(0); ext.AddRange(U16((ushort)name.Length)); ext.AddRange(name);
        if (alpn.Length > 0)
        {
            var list = alpn.SelectMany(a => new[] { (byte)a.Length }.Concat(Encoding.ASCII.GetBytes(a))).ToArray();
            ext.AddRange(U16(16)); ext.AddRange(U16((ushort)(list.Length + 2))); ext.AddRange(U16((ushort)list.Length)); ext.AddRange(list);
        }
        ext.AddRange(U16(43)); ext.AddRange(U16(5)); ext.Add(4); ext.AddRange(U16(0x0304)); ext.AddRange(U16(0x0303));

        var hello = new List<byte>();
        hello.AddRange(U16(0x0303)); hello.AddRange(new byte[32]); hello.Add(0);
        hello.AddRange(U16(4)); hello.AddRange(U16(0x1301)); hello.AddRange(U16(0xC02F));
        hello.Add(1); hello.Add(0);
        hello.AddRange(U16((ushort)ext.Count)); hello.AddRange(ext);

        var hs = new List<byte> { 1, 0 };
        hs.AddRange(U16((ushort)hello.Count)); hs.AddRange(hello);
        var rec = new List<byte> { 22, 3, 1 };
        rec.AddRange(U16((ushort)hs.Count)); rec.AddRange(hs);
        return rec.ToArray();
    }

    public static byte[] Dhcp(byte msgType, string clientMac, string? hostname = null, string? requestedIp = null)
    {
        var b = new byte[240];
        b[0] = 1; b[1] = 1; b[2] = 6;
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(4), 0xDEADBEEF);
        Mac(clientMac).CopyTo(b, 28);
        BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(236), 0x63825363);
        var opts = new List<byte> { 53, 1, msgType };
        if (requestedIp is not null) { opts.Add(50); opts.Add(4); opts.AddRange(IPAddress.Parse(requestedIp).GetAddressBytes()); }
        if (hostname is not null) { opts.Add(12); opts.Add((byte)hostname.Length); opts.AddRange(Encoding.ASCII.GetBytes(hostname)); }
        opts.Add(255);
        return [.. b, .. opts];
    }

    public static RawFrame Frame(byte[] data, DateTime? at = null, int linkType = 1) => new(at ?? DateTime.UtcNow, linkType, data, data.Length, "test");

    public static byte[] U16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, v); return b; }
    public static byte[] U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
    public static byte[] Ip(string ip) => IPAddress.Parse(ip).GetAddressBytes();
}
