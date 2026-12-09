using NetScope.Domain;

namespace NetScope.Application;

[Flags]
public enum CaptureCapabilities
{
    None = 0,
    LiveCapture = 1,
    BpfFilter = 2,
    PauseResume = 4,
    OtherDevicesUnicast = 8,
    WirelessFrames = 16,
    FlowStatisticsOnly = 32,
    FileReplay = 64,
}

public sealed record CaptureStatistics(long Received, long Dropped, long InterfaceDropped, long Bytes);

/// <summary>A raw captured frame, independent of the provider.</summary>
public sealed record RawFrame(DateTime TimestampUtc, int LinkType, byte[] Data, int OriginalLength, string Source);

/// <summary>Unified capture provider contract; the UI never depends on a concrete implementation.</summary>
public interface ICaptureProvider : IAsyncDisposable
{
    string Name { get; }
    string SourceDescription { get; }
    CaptureState State { get; }
    CaptureCapabilities Capabilities { get; }
    VisibilityLevel Visibility { get; }
    IReadOnlyList<string> Limitations { get; }
    CaptureStatistics Statistics { get; }
    string? LastError { get; }

    event EventHandler<RawFrame>? FrameCaptured;
    event EventHandler<CaptureState>? StateChanged;

    Task StartAsync(string? bpfFilter, CancellationToken ct = default);
    void Pause();
    void Resume();
    Task StopAsync();
}
