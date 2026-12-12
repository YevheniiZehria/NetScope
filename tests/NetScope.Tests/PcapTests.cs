using System.Buffers.Binary;
using NetScope.Domain;
using NetScope.PacketCapture;

namespace NetScope.Tests;

public class PcapTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("netscope-pcap").FullName;
    public void Dispose() => Directory.Delete(_dir, true);

    [Fact]
    public void Save_then_read_roundtrips_data_timestamps_and_lengths()
    {
        var t0 = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc).AddTicks(1234560);
        var packets = Enumerable.Range(1, 3).Select(i => new PacketRecord
        {
            Number = i, TimestampUtc = t0.AddSeconds(i), Data = Enumerable.Range(0, 60 + i).Select(b => (byte)b).ToArray(), OriginalLength = 100 + i, LinkType = 1,
        }).ToList();
        var path = Path.Combine(_dir, "a.pcap");
        var svc = new PcapFileService();

        Assert.Equal(3, svc.Save(path, packets));
        var frames = svc.Read(path).ToList();

        Assert.Equal(3, frames.Count);
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(packets[i].Data, frames[i].Data);
            Assert.Equal(packets[i].OriginalLength, frames[i].OriginalLength);
            Assert.Equal(1, frames[i].LinkType);
            Assert.Equal(packets[i].TimestampUtc, frames[i].TimestampUtc);
        }
    }

    [Fact]
    public void Writer_skips_packets_with_a_different_link_type()
    {
        var path = Path.Combine(_dir, "b.pcap");
        using (var w = new PcapWriter(path))
        {
            Assert.True(w.Write(DateTime.UtcNow, 1, new byte[20], 20));
            Assert.False(w.Write(DateTime.UtcNow, 101, new byte[20], 20));
        }
        Assert.Single(new PcapFileService().Read(path));
    }

    [Fact]
    public void Reads_big_endian_nanosecond_pcap()
    {
        var path = Path.Combine(_dir, "be.pcap");
        var bytes = new List<byte>();
        void U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); bytes.AddRange(b); }
        void U16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16BigEndian(b, v); bytes.AddRange(b); }
        U32(0xA1B23C4D); U16(2); U16(4); U32(0); U32(0); U32(65535); U32(101);
        U32(10); U32(500); U32(4); U32(4); bytes.AddRange(new byte[] { 0x45, 0, 0, 4 });
        File.WriteAllBytes(path, bytes.ToArray());

        var f = Assert.Single(new PcapFileService().Read(path));
        Assert.Equal(101, f.LinkType);
        Assert.Equal(DateTime.UnixEpoch.AddSeconds(10).AddTicks(5), f.TimestampUtc);
    }

    [Fact]
    public void Reads_pcapng_with_enhanced_packet_blocks()
    {
        var path = Path.Combine(_dir, "a.pcapng");
        var ms = new MemoryStream();
        void U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); ms.Write(b); }
        void U16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16LittleEndian(b, v); ms.Write(b); }
        // SHB (28 bytes)
        U32(0x0A0D0D0A); U32(28); U32(0x1A2B3C4D); U16(1); U16(0); U32(0xFFFFFFFF); U32(0xFFFFFFFF); U32(28);
        // IDB (20 bytes): Ethernet, no options
        U32(1); U32(20); U16(1); U16(0); U32(65535); U32(20);
        // EPB with 6 data bytes padded to 8: 32 + 8 = 40
        ulong ts = 1_700_000_000_000_000UL; // µs
        U32(6); U32(40); U32(0); U32((uint)(ts >> 32)); U32((uint)ts); U32(6); U32(60);
        ms.Write(new byte[] { 1, 2, 3, 4, 5, 6, 0, 0 }); U32(40);
        File.WriteAllBytes(path, ms.ToArray());

        var f = Assert.Single(new PcapFileService().Read(path));
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6 }, f.Data);
        Assert.Equal(60, f.OriginalLength);
        Assert.Equal(DateTime.UnixEpoch.AddTicks((long)ts * 10), f.TimestampUtc);
    }

    [Fact]
    public void Rejects_non_capture_files()
    {
        var path = Path.Combine(_dir, "x.pcap");
        File.WriteAllText(path, "this is not a capture file at all");
        Assert.Throws<InvalidDataException>(() => new PcapFileService().Read(path).ToList());
    }
}
