using NetScope.Application;

namespace NetScope.PacketCapture;

/// <summary>Writes live frames to rotating .pcap files in the captures folder.</summary>
public sealed class CaptureFileRecorder : IDisposable
{
    private readonly object _lock = new();
    private readonly string _directory;
    private readonly long _maxBytes;
    private readonly string _baseName;
    private PcapWriter? _writer;
    private int _index;
    private int _linkType = -1;

    public CaptureFileRecorder(string directory, long maxFileBytes)
    {
        _directory = directory;
        _maxBytes = Math.Max(1 << 20, maxFileBytes);
        _baseName = $"capture-{DateTime.Now:yyyyMMdd-HHmmss}";
        Directory.CreateDirectory(directory);
    }

    public string? CurrentPath { get; private set; }
    public List<string> Files { get; } = [];

    public void Write(RawFrame f)
    {
        lock (_lock)
        {
            if (_writer is null || _writer.BytesWritten >= _maxBytes || f.LinkType != _linkType) Rotate(f.LinkType);
            _writer!.Write(f.TimestampUtc, f.LinkType, f.Data, f.OriginalLength);
        }
    }

    private void Rotate(int linkType)
    {
        _writer?.Dispose();
        _linkType = linkType;
        CurrentPath = Path.Combine(_directory, _index++ == 0 ? $"{_baseName}.pcap" : $"{_baseName}-{_index}.pcap");
        Files.Add(CurrentPath);
        _writer = new PcapWriter(CurrentPath);
    }

    public void Dispose()
    {
        lock (_lock)
        {
            _writer?.Dispose();
            _writer = null;
        }
    }

    /// <summary>Deletes capture files older than the retention period, then oldest-first until under the size budget.</summary>
    public static int Prune(string directory, int retentionDays, long maxTotalBytes)
    {
        if (!Directory.Exists(directory)) return 0;
        var files = new DirectoryInfo(directory).GetFiles("*.pcap*").OrderBy(f => f.LastWriteTimeUtc).ToList();
        int deleted = 0;
        var cutoff = DateTime.UtcNow.AddDays(-retentionDays);
        long total = files.Sum(f => f.Length);
        foreach (var f in files)
        {
            if (f.LastWriteTimeUtc >= cutoff && total <= maxTotalBytes) break;
            try
            {
                f.Delete();
                total -= f.Length;
                deleted++;
            }
            catch (IOException) { /* in use */ }
            catch (UnauthorizedAccessException) { /* read-only */ }
        }
        return deleted;
    }
}
