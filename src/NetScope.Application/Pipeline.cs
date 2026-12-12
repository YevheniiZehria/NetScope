using NetScope.Domain;

namespace NetScope.Application;

public interface IPacketDecoder
{
    /// <summary>Decodes the summary and <see cref="PacketDetails"/>. Never throws for malformed data.</summary>
    PacketRecord Decode(RawFrame frame, long number);
    /// <summary>Builds the full protocol tree for display.</summary>
    ProtocolLayerNode BuildTree(PacketRecord packet);
}

/// <summary>Receives every decoded packet on the pipeline thread. Implementations must be fast and must not block.</summary>
public interface IPacketObserver
{
    void OnPacket(PacketRecord packet);
    /// <summary>Called when a new capture starts so per-capture state can be cleared.</summary>
    void Reset();
}

/// <summary>Fixed-size ring buffer of the most recent packets.</summary>
public interface IPacketStore
{
    int Capacity { get; }
    int Count { get; }
    /// <summary>Number of the newest packet stored (0 when empty).</summary>
    long LastNumber { get; }
    void Add(PacketRecord packet);
    bool TryGet(long number, out PacketRecord? packet);
    /// <summary>Packets with Number &gt; <paramref name="afterNumber"/>, oldest first, at most <paramref name="max"/>.</summary>
    IReadOnlyList<PacketRecord> GetAfter(long afterNumber, int max);
    IReadOnlyList<PacketRecord> Snapshot();
    void Clear(int? newCapacity = null);
}

/// <summary>Bounded frame channel between capture threads and the single decoding consumer.</summary>
public interface IPacketPipeline
{
    /// <summary>Non-blocking; when the channel is full the oldest pending frame is dropped.</summary>
    void Post(RawFrame frame);
    long Processed { get; }
    /// <summary>Frames waiting to be decoded.</summary>
    int Pending { get; }
    long Dropped { get; }
    void AddObserver(IPacketObserver observer);
    /// <summary>Clears the store and all observers and restarts numbering at 1.</summary>
    void Reset();
    /// <summary>Completes when all frames posted so far have been decoded.</summary>
    Task FlushAsync(CancellationToken ct = default);
}

public interface ICaptureProviderFactory
{
    /// <summary>Live providers in order of preference: Npcap, then raw sockets (admin only), then the connection-table monitor.
    /// The caller tries each until one starts.</summary>
    IEnumerable<ICaptureProvider> CreateLiveCandidates(NetworkAdapterInfo adapter, CompatibilityReport? report);
    ICaptureProvider CreateFileReplay(string path);
}

public interface ICaptureService
{
    ICaptureProvider? Provider { get; }
    CaptureState State { get; }
    VisibilityLevel Visibility { get; }
    /// <summary>File currently being recorded to, if recording is on.</summary>
    string? RecordingPath { get; }
    event EventHandler? StatusChanged;
    Task StartLiveAsync(NetworkAdapterInfo adapter, string? bpfFilter, CancellationToken ct = default);
    Task OpenFileAsync(string path, CancellationToken ct = default);
    Task StopAsync();
    void Pause();
    void Resume();
}

public interface IPcapFileService
{
    /// <summary>Writes a classic libpcap file. Returns the number of packets written.</summary>
    int Save(string path, IEnumerable<PacketRecord> packets);
    /// <summary>Reads .pcap (µs/ns, either byte order) or .pcapng.</summary>
    IEnumerable<RawFrame> Read(string path);
}
