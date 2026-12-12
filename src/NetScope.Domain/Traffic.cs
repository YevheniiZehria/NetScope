namespace NetScope.Domain;

/// <summary>Traffic counters for one time bucket. "In" = to this computer, "Out" = from it, "Other" = neither (broadcast, other hosts).</summary>
public sealed record TrafficSnapshot(DateTime TimestampUtc, TimeSpan Span, long BytesIn, long BytesOut, long BytesOther, long PacketsIn, long PacketsOut, long PacketsOther)
{
    public long TotalBytes => BytesIn + BytesOut + BytesOther;
    public long TotalPackets => PacketsIn + PacketsOut + PacketsOther;
    private double Seconds => Math.Max(Span.TotalSeconds, 1e-9);
    public double BitsPerSecondIn => BytesIn * 8 / Seconds;
    public double BitsPerSecondOut => BytesOut * 8 / Seconds;
    public double BitsPerSecondTotal => TotalBytes * 8 / Seconds;
    public double PacketsPerSecond => TotalPackets / Seconds;

    public static TrafficSnapshot Empty(DateTime ts, TimeSpan span) => new(ts, span, 0, 0, 0, 0, 0, 0);
}

public sealed record ProtocolStat(string Name, long Bytes, long Packets, double Percent);

public sealed record TopTalker(string Key, string Label, long Bytes, long Packets)
{
    public string BytesText => ByteFormat.Bytes(Bytes);
}

public sealed record CaptureSession(Guid Id, DateTimeOffset Started, DateTimeOffset? Ended, string Provider, string Source, string? FilePath, long Packets, long Bytes);

public static class ByteFormat
{
    public static string Bytes(double b) => b switch
    {
        >= 1L << 30 => $"{b / (1L << 30):0.##} GB",
        >= 1L << 20 => $"{b / (1L << 20):0.##} MB",
        >= 1L << 10 => $"{b / (1L << 10):0.#} KB",
        _ => $"{b:0} B",
    };

    public static string Bits(double bps) => bps switch
    {
        >= 1e9 => $"{bps / 1e9:0.##} Gbps",
        >= 1e6 => $"{bps / 1e6:0.##} Mbps",
        >= 1e3 => $"{bps / 1e3:0.#} Kbps",
        _ => $"{bps:0} bps",
    };
}
