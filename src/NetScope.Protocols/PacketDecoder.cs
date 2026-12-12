using NetScope.Application;
using NetScope.Domain;
using NetScope.Protocols.Dissectors;

namespace NetScope.Protocols;

/// <summary>Runs the dissector chain. The summary path (no tree) runs for every packet; the tree is built only for display.</summary>
public sealed class PacketDecoder : IPacketDecoder
{
    private readonly Dictionary<string, IProtocolDissector> _dissectors;

    public PacketDecoder() : this(DefaultDissectors()) { }

    public PacketDecoder(IEnumerable<IProtocolDissector> dissectors) => _dissectors = dissectors.ToDictionary(d => d.Id);

    public static IEnumerable<IProtocolDissector> DefaultDissectors() =>
    [
        new EthernetDissector(), new RawIpDissector(), new VlanDissector(), new ArpDissector(),
        new Ipv4Dissector(), new Ipv6Dissector(), new IcmpDissector(), new IcmpV6Dissector(),
        new TcpDissector(), new UdpDissector(), new DnsDissector(), new HttpDissector(), new TlsDissector(),
        new DhcpDissector(), new SsdpDissector(), new NetBiosDissector(), new FtpDissector(), new TelnetDissector(),
        new NamedPayloadDissector(),
    ];

    public PacketRecord Decode(RawFrame frame, long number)
    {
        var p = new PacketRecord
        {
            Number = number, TimestampUtc = frame.TimestampUtc, Data = frame.Data, OriginalLength = frame.OriginalLength, LinkType = frame.LinkType,
        };
        Run(p, null);
        return p;
    }

    public ProtocolLayerNode BuildTree(PacketRecord packet)
    {
        // Decode a fresh copy so the stored summary is never mutated by the UI thread.
        var copy = new PacketRecord
        {
            Number = packet.Number, TimestampUtc = packet.TimestampUtc, Data = packet.Data, OriginalLength = packet.OriginalLength, LinkType = packet.LinkType,
        };
        var root = new ProtocolLayerNode($"Frame {packet.Number}: {packet.OriginalLength} bytes on wire, {packet.CapturedLength} bytes captured", 0, packet.CapturedLength);
        root.Add("Arrival time", packet.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.ffffff"), 0, 0);
        root.Add("Frame length", $"{packet.OriginalLength} bytes", 0, 0);
        root.Add("Capture length", $"{packet.CapturedLength} bytes", 0, 0);
        root.Add("Link type", packet.LinkType switch { 1 => "Ethernet (1)", 101 => "Raw IP (101)", _ => packet.LinkType.ToString() }, 0, 0);
        Run(copy, root);
        return root;
    }

    private void Run(PacketRecord p, ProtocolLayerNode? tree)
    {
        var ctx = new DissectContext(p, tree)
        {
            Next = p.LinkType switch { 1 => LayerIds.Ethernet, 101 or 12 or 228 or 229 => LayerIds.RawIp, _ => null },
        };
        p.Protocol = "Unknown";
        p.Info = p.LinkType is 1 or 101 or 12 or 228 or 229 ? $"{p.OriginalLength} bytes" : $"Unsupported link type {p.LinkType}";
        int guard = 0;
        bool failed = true;
        try
        {
            while (ctx.Next is { } id && guard++ < 16)
            {
                ctx.Next = null;
                if (!_dissectors.TryGetValue(id, out var d)) break;
                d.Dissect(ctx);
            }
            failed = false;
        }
        catch (TruncatedPacketException ex)
        {
            bool snapped = p.CapturedLength < p.OriginalLength;
            if (!snapped) p.Details.Malformed = true;
            tree?.AddChild(snapped ? $"[Packet cut by snap length inside {ex.Layer}]" : $"[Malformed packet: {ex.Layer}]", ctx.Offset, ctx.Remaining);
        }
        catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or FormatException or OverflowException)
        {
            p.Details.Malformed = true;
            tree?.AddChild($"[Malformed packet: {ex.Message}]", ctx.Offset, ctx.Remaining);
        }

        if (string.IsNullOrEmpty(p.Source))
        {
            var d = p.Details;
            p.Source = d.SrcIp?.ToString() ?? d.SrcMac ?? "";
            p.Destination = d.DstIp?.ToString() ?? d.DstMac ?? "";
        }
        if (tree is not null && !failed && ctx.Remaining > 0)
            tree.AddChild($"Data ({ctx.Remaining} bytes)", ctx.Offset, ctx.Remaining)
                .Add("Data", Format.HexBytes(ctx.Payload, 64), ctx.Offset, ctx.Remaining);
    }
}
