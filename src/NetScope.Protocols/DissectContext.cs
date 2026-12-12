using System.Buffers.Binary;
using System.Net;
using NetScope.Domain;

namespace NetScope.Protocols;

/// <summary>Thrown when a header claims more bytes than the frame holds. Caught by <see cref="PacketDecoder"/>.</summary>
public sealed class TruncatedPacketException(string layer) : Exception($"{layer}: truncated")
{
    public string Layer { get; } = layer;
}

/// <summary>Mutable cursor passed through the dissector chain. <see cref="Tree"/> is null on the fast summary path.</summary>
public sealed class DissectContext
{
    public DissectContext(PacketRecord packet, ProtocolLayerNode? tree)
    {
        Packet = packet;
        Data = packet.Data;
        End = Data.Length;
        Tree = tree;
    }

    public PacketRecord Packet { get; }
    public PacketDetails Details => Packet.Details;
    public byte[] Data { get; }
    /// <summary>Start of the bytes not yet consumed by a dissector.</summary>
    public int Offset { get; set; }
    /// <summary>Exclusive end of the current layer's payload (IP total length can shrink it, e.g. Ethernet padding).</summary>
    public int End { get; set; }
    public ProtocolLayerNode? Tree { get; }
    /// <summary>Id of the dissector to run next, or null to stop.</summary>
    public string? Next { get; set; }

    /// <summary>DNS over TCP carries a 2-byte length prefix.</summary>
    public bool DnsOverTcp { get; set; }
    /// <summary>Protocol recognised by port only (SSH, SMB, RDP, NTP, QUIC …), for <see cref="Dissectors.NamedPayloadDissector"/>.</summary>
    public (ProtocolKind Kind, string Name) Named { get; set; }

    public int Remaining => Math.Max(0, End - Offset);
    public ReadOnlySpan<byte> Payload => Data.AsSpan(Offset, Remaining);
    public bool Has(int offset, int count) => offset >= 0 && count >= 0 && offset + count <= End;

    public void Require(int offset, int count, string layer)
    {
        if (!Has(offset, count)) throw new TruncatedPacketException(layer);
    }

    public byte U8(int o) => Data[o];
    public ushort U16(int o) => BinaryPrimitives.ReadUInt16BigEndian(Data.AsSpan(o));
    public uint U32(int o) => BinaryPrimitives.ReadUInt32BigEndian(Data.AsSpan(o));
    public string Mac(int o) => Format.Mac(Data.AsSpan(o, 6));
    public IPAddress Ipv4(int o) => new(Data.AsSpan(o, 4));
    public IPAddress Ipv6(int o) => new(Data.AsSpan(o, 16));

    /// <summary>Adds a top-level layer node (no-op on the summary path).</summary>
    public ProtocolLayerNode? Layer(string name, int offset, int length) => Tree?.AddChild(name, offset, Math.Max(0, length));

    public void SetProtocol(ProtocolKind kind, string name, string info)
    {
        Packet.TopProtocol = kind;
        Packet.Protocol = name;
        Packet.Info = info;
    }
}

public static class Format
{
    private static readonly string[] Hex = Enumerable.Range(0, 256).Select(i => i.ToString("X2")).ToArray();

    public static string Mac(ReadOnlySpan<byte> b) =>
        string.Create(17, b.ToArray(), (dst, src) =>
        {
            for (int i = 0; i < 6; i++)
            {
                var h = Hex[src[i]];
                dst[i * 3] = h[0];
                dst[i * 3 + 1] = h[1];
                if (i < 5) dst[i * 3 + 2] = ':';
            }
        });

    public static string HexBytes(ReadOnlySpan<byte> b, int max = 32)
    {
        int n = Math.Min(b.Length, max);
        var s = Convert.ToHexString(b[..n]).ToLowerInvariant();
        return b.Length > max ? s + "…" : s;
    }

    public static string Flags(TcpFlags f)
    {
        if (f == TcpFlags.None) return "none";
        var parts = new List<string>(8);
        if (f.HasFlag(TcpFlags.Syn)) parts.Add("SYN");
        if (f.HasFlag(TcpFlags.Ack)) parts.Add("ACK");
        if (f.HasFlag(TcpFlags.Fin)) parts.Add("FIN");
        if (f.HasFlag(TcpFlags.Rst)) parts.Add("RST");
        if (f.HasFlag(TcpFlags.Psh)) parts.Add("PSH");
        if (f.HasFlag(TcpFlags.Urg)) parts.Add("URG");
        if (f.HasFlag(TcpFlags.Ece)) parts.Add("ECE");
        if (f.HasFlag(TcpFlags.Cwr)) parts.Add("CWR");
        return string.Join(", ", parts);
    }

    /// <summary>Printable ASCII with control characters replaced by '.'.</summary>
    public static string Ascii(ReadOnlySpan<byte> b, int max = 120)
    {
        int n = Math.Min(b.Length, max);
        var chars = new char[n];
        for (int i = 0; i < n; i++) chars[i] = b[i] is >= 0x20 and < 0x7F ? (char)b[i] : '.';
        return new string(chars);
    }
}
