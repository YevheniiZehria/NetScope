using System.Buffers.Binary;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Classic libpcap writer and a reader for libpcap (µs / ns, either byte order) and pcapng (SHB/IDB/EPB/SPB).</summary>
public sealed class PcapFileService : IPcapFileService
{
    public const int LinkTypeEthernet = 1;
    public const int LinkTypeRawIp = 101;
    private const uint MagicMicro = 0xA1B2C3D4, MagicNano = 0xA1B23C4D;
    private const uint PcapNgShb = 0x0A0D0D0A, PcapNgIdb = 1, PcapNgSpb = 3, PcapNgEpb = 6, ByteOrderMagic = 0x1A2B3C4D;

    public int Save(string path, IEnumerable<PacketRecord> packets)
    {
        using var w = new PcapWriter(path);
        int n = 0;
        foreach (var p in packets)
            if (w.Write(p.TimestampUtc, p.LinkType, p.Data, p.OriginalLength)) n++;
        return n;
    }

    public IEnumerable<RawFrame> Read(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
        Span<byte> head = stackalloc byte[4];
        if (fs.Read(head) != 4) throw new InvalidDataException("The file is too short to be a capture file.");
        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(head);
        fs.Position = 0;
        string source = Path.GetFileName(path);
        var frames = magic == PcapNgShb ? ReadPcapNg(fs, source) : ReadPcap(fs, source);
        foreach (var f in frames) yield return f;
    }

    private static IEnumerable<RawFrame> ReadPcap(Stream s, string source)
    {
        var hdr = new byte[24];
        if (s.Read(hdr, 0, 24) != 24) throw new InvalidDataException("Truncated pcap header.");
        uint le = BinaryPrimitives.ReadUInt32LittleEndian(hdr), be = BinaryPrimitives.ReadUInt32BigEndian(hdr);
        bool big, nano;
        if (le == MagicMicro || le == MagicNano) { big = false; nano = le == MagicNano; }
        else if (be == MagicMicro || be == MagicNano) { big = true; nano = be == MagicNano; }
        else throw new InvalidDataException("Not a pcap or pcapng file.");

        uint U32(ReadOnlySpan<byte> b) => big ? BinaryPrimitives.ReadUInt32BigEndian(b) : BinaryPrimitives.ReadUInt32LittleEndian(b);
        int linkType = (int)(U32(hdr.AsSpan(20)) & 0x0FFFFFFF);
        var rec = new byte[16];
        while (s.Read(rec, 0, 16) == 16)
        {
            uint sec = U32(rec), frac = U32(rec.AsSpan(4)), incl = U32(rec.AsSpan(8)), orig = U32(rec.AsSpan(12));
            if (incl > 262_144) throw new InvalidDataException($"Corrupt record length {incl}.");
            var data = new byte[incl];
            if (ReadExactly(s, data) < incl) yield break;
            var ts = DateTime.UnixEpoch.AddSeconds(sec).AddTicks(nano ? frac / 100 : frac * 10L);
            yield return new RawFrame(ts, linkType, data, (int)orig, source);
        }
    }

    private static IEnumerable<RawFrame> ReadPcapNg(Stream s, string source)
    {
        bool big = false;
        var interfaces = new List<(int LinkType, double TicksPerUnit)>();
        var hdr = new byte[8];
        while (s.Read(hdr, 0, 8) == 8)
        {
            uint type = big ? BinaryPrimitives.ReadUInt32BigEndian(hdr) : BinaryPrimitives.ReadUInt32LittleEndian(hdr);
            uint len = big ? BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(4)) : BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(4));
            if (type == PcapNgShb)
            {
                var bom = new byte[4];
                if (s.Read(bom, 0, 4) != 4) yield break;
                big = BinaryPrimitives.ReadUInt32BigEndian(bom) == ByteOrderMagic;
                len = big ? BinaryPrimitives.ReadUInt32BigEndian(hdr.AsSpan(4)) : BinaryPrimitives.ReadUInt32LittleEndian(hdr.AsSpan(4));
                interfaces.Clear();
                if (len < 28 || len > 1 << 20) throw new InvalidDataException("Corrupt pcapng section header.");
                s.Seek(len - 12, SeekOrigin.Current);
                continue;
            }
            if (len < 12 || len > 1 << 20 || len % 4 != 0) throw new InvalidDataException($"Corrupt pcapng block length {len}.");
            var body = new byte[len - 12];
            if (ReadExactly(s, body) < body.Length) yield break;
            s.Seek(4, SeekOrigin.Current); // trailing length

            uint U32(int off) => big ? BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(off)) : BinaryPrimitives.ReadUInt32LittleEndian(body.AsSpan(off));
            ushort U16(int off) => big ? BinaryPrimitives.ReadUInt16BigEndian(body.AsSpan(off)) : BinaryPrimitives.ReadUInt16LittleEndian(body.AsSpan(off));

            switch (type)
            {
                case PcapNgIdb when body.Length >= 8:
                {
                    double ticksPerUnit = 10; // default resolution 1 µs = 10 ticks
                    for (int o = 8; o + 4 <= body.Length;)
                    {
                        ushort code = U16(o), olen = U16(o + 2);
                        if (code == 0) break;
                        if (code == 9 && olen >= 1 && o + 4 < body.Length)
                        {
                            byte r = body[o + 4];
                            double unitsPerSecond = (r & 0x80) != 0 ? Math.Pow(2, r & 0x7F) : Math.Pow(10, r);
                            ticksPerUnit = TimeSpan.TicksPerSecond / unitsPerSecond;
                        }
                        o += 4 + (olen + 3) / 4 * 4;
                    }
                    interfaces.Add((U16(0), ticksPerUnit));
                    break;
                }
                case PcapNgEpb when body.Length >= 20:
                {
                    int iface = (int)U32(0);
                    ulong ts = (ulong)U32(4) << 32 | U32(8);
                    int cap = (int)U32(12), orig = (int)U32(16);
                    if (cap < 0 || 20 + cap > body.Length || iface >= interfaces.Count) continue;
                    var (lt, tpu) = interfaces[iface];
                    yield return new RawFrame(DateTime.UnixEpoch.AddTicks((long)(ts * tpu)), lt, body.AsSpan(20, cap).ToArray(), orig, source);
                    break;
                }
                case PcapNgSpb when body.Length >= 4 && interfaces.Count > 0:
                {
                    int orig = (int)U32(0);
                    int cap = Math.Min(orig, body.Length - 4);
                    yield return new RawFrame(DateTime.UtcNow, interfaces[0].LinkType, body.AsSpan(4, cap).ToArray(), orig, source);
                    break;
                }
            }
        }
    }

    private static int ReadExactly(Stream s, byte[] buf)
    {
        int total = 0;
        while (total < buf.Length)
        {
            int n = s.Read(buf, total, buf.Length - total);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}

/// <summary>Streams packets into a classic libpcap (µs) file. The link type is fixed by the first packet written.</summary>
public sealed class PcapWriter : IDisposable
{
    private readonly FileStream _fs;
    private int _linkType = -1;
    private readonly byte[] _rec = new byte[16];

    public PcapWriter(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        _fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read, 1 << 16);
        FilePath = path;
    }

    public string FilePath { get; }
    public long BytesWritten => _fs.Position;

    /// <summary>Returns false (and skips the packet) if its link type differs from the file's.</summary>
    public bool Write(DateTime timestampUtc, int linkType, ReadOnlySpan<byte> data, int originalLength)
    {
        if (_linkType < 0)
        {
            _linkType = linkType;
            Span<byte> h = stackalloc byte[24];
            BinaryPrimitives.WriteUInt32LittleEndian(h, 0xA1B2C3D4);
            BinaryPrimitives.WriteUInt16LittleEndian(h[4..], 2);
            BinaryPrimitives.WriteUInt16LittleEndian(h[6..], 4);
            BinaryPrimitives.WriteUInt32LittleEndian(h[16..], 262_144);
            BinaryPrimitives.WriteUInt32LittleEndian(h[20..], (uint)linkType);
            _fs.Write(h);
        }
        else if (linkType != _linkType) return false;

        var since = timestampUtc - DateTime.UnixEpoch;
        long sec = (long)since.TotalSeconds;
        long usec = (since.Ticks - sec * TimeSpan.TicksPerSecond) / 10;
        BinaryPrimitives.WriteUInt32LittleEndian(_rec, (uint)sec);
        BinaryPrimitives.WriteUInt32LittleEndian(_rec.AsSpan(4), (uint)usec);
        BinaryPrimitives.WriteUInt32LittleEndian(_rec.AsSpan(8), (uint)data.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(_rec.AsSpan(12), (uint)Math.Max(originalLength, data.Length));
        _fs.Write(_rec);
        _fs.Write(data);
        return true;
    }

    public void Flush() => _fs.Flush();
    public void Dispose() => _fs.Dispose();
}
