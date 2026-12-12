using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Shared state, statistics and event plumbing for capture providers.</summary>
public abstract class CaptureProviderBase : ICaptureProvider
{
    private CaptureState _state = CaptureState.Stopped;
    protected long ReceivedCount, BytesCount, DroppedCount;
    protected volatile bool IsPaused;

    public abstract string Name { get; }
    public abstract string SourceDescription { get; }
    public abstract CaptureCapabilities Capabilities { get; }
    public abstract VisibilityLevel Visibility { get; }
    public abstract IReadOnlyList<string> Limitations { get; }
    public string? LastError { get; protected set; }
    public virtual CaptureStatistics Statistics => new(Interlocked.Read(ref ReceivedCount), Interlocked.Read(ref DroppedCount), 0, Interlocked.Read(ref BytesCount));

    public CaptureState State
    {
        get => _state;
        protected set
        {
            if (_state == value) return;
            _state = value;
            StateChanged?.Invoke(this, value);
        }
    }

    public event EventHandler<RawFrame>? FrameCaptured;
    public event EventHandler<CaptureState>? StateChanged;

    protected void Emit(RawFrame frame)
    {
        if (IsPaused) return;
        Interlocked.Increment(ref ReceivedCount);
        Interlocked.Add(ref BytesCount, frame.OriginalLength);
        FrameCaptured?.Invoke(this, frame);
    }

    public abstract Task StartAsync(string? bpfFilter, CancellationToken ct = default);
    public abstract Task StopAsync();

    public virtual void Pause()
    {
        if (State != CaptureState.Running || !Capabilities.HasFlag(CaptureCapabilities.PauseResume)) return;
        IsPaused = true;
        State = CaptureState.Paused;
    }

    public virtual void Resume()
    {
        if (State != CaptureState.Paused) return;
        IsPaused = false;
        State = CaptureState.Running;
    }

    public virtual async ValueTask DisposeAsync()
    {
        if (State is CaptureState.Running or CaptureState.Paused or CaptureState.Starting) await StopAsync().ConfigureAwait(false);
        GC.SuppressFinalize(this);
    }
}
