using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Owns the active provider: picks the best one with fallback, feeds frames to the pipeline, records sessions and files.</summary>
public sealed class CaptureService : ICaptureService, IAsyncDisposable, IDisposable
{
    private readonly ICaptureProviderFactory _factory;
    private readonly IPacketPipeline _pipeline;
    private readonly ISettingsStore _settings;
    private readonly ICaptureSessionRepository? _sessions;
    private readonly ISystemDiagnostics? _diagnostics;
    private readonly string _captureDir;
    private readonly ILogger _log;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private CaptureFileRecorder? _recorder;
    private CaptureSession? _session;
    private readonly List<string> _fallbackNotes = [];

    public CaptureService(ICaptureProviderFactory factory, IPacketPipeline pipeline, ISettingsStore settings,
        ICaptureSessionRepository? sessions = null, ISystemDiagnostics? diagnostics = null, string? captureDirectory = null, ILogger<CaptureService>? log = null)
    {
        _diagnostics = diagnostics;
        _factory = factory;
        _pipeline = pipeline;
        _settings = settings;
        _sessions = sessions;
        _captureDir = captureDirectory ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetScope", "captures");
        _log = log ?? (ILogger)NullLogger.Instance;
    }

    public ICaptureProvider? Provider { get; private set; }
    public CaptureState State => Provider?.State ?? CaptureState.Stopped;
    public VisibilityLevel Visibility => Provider is { State: CaptureState.Running or CaptureState.Paused } p ? p.Visibility
        : Provider is { Visibility: VisibilityLevel.ImportedCapture } ? VisibilityLevel.ImportedCapture : VisibilityLevel.None;
    public string? RecordingPath => _recorder?.CurrentPath;
    /// <summary>Why preferred providers were skipped (e.g. "Npcap failed: …").</summary>
    public IReadOnlyList<string> FallbackNotes => _fallbackNotes;
    public event EventHandler? StatusChanged;

    public async Task StartLiveAsync(NetworkAdapterInfo adapter, string? bpfFilter, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
            _pipeline.Reset();
            _fallbackNotes.Clear();
            CompatibilityReport? report = _diagnostics?.LastReport;
            foreach (var candidate in _factory.CreateLiveCandidates(adapter, report))
            {
                Attach(candidate);
                try
                {
                    await candidate.StartAsync(candidate.Capabilities.HasFlag(CaptureCapabilities.BpfFilter) ? bpfFilter : null, ct).ConfigureAwait(false);
                    break;
                }
                catch (InvalidOperationException ex)
                {
                    _log.LogWarning(ex, "Capture provider {Provider} failed", candidate.Name);
                    _fallbackNotes.Add(ex.Message);
                    Detach(candidate);
                    await candidate.DisposeAsync().ConfigureAwait(false);
                    if (!string.IsNullOrWhiteSpace(bpfFilter) && candidate.Capabilities.HasFlag(CaptureCapabilities.BpfFilter) && ex.Message.Contains("filter", StringComparison.OrdinalIgnoreCase))
                        throw; // a bad BPF expression is the user's to fix, not a reason to fall back
                }
            }
            if (Provider is null) throw new InvalidOperationException("No capture method is available.");

            var s = _settings.Current;
            if (s.RecordToFile && !Provider.Capabilities.HasFlag(CaptureCapabilities.FlowStatisticsOnly))
            {
                CaptureFileRecorder.Prune(_captureDir, s.RetentionDays, s.MaxStorageBytes);
                _recorder = new CaptureFileRecorder(_captureDir, s.MaxCaptureFileBytes);
            }
            await BeginSessionAsync(adapter.Name).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
            Raise();
        }
    }

    public async Task OpenFileAsync(string path, CancellationToken ct = default)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
            _pipeline.Reset();
            _fallbackNotes.Clear();
            var p = _factory.CreateFileReplay(path);
            Attach(p);
            await p.StartAsync(null, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
            Raise();
        }
    }

    public async Task StopAsync()
    {
        await _gate.WaitAsync().ConfigureAwait(false);
        try { await StopCoreAsync().ConfigureAwait(false); }
        finally
        {
            _gate.Release();
            Raise();
        }
    }

    public void Pause() { Provider?.Pause(); Raise(); }
    public void Resume() { Provider?.Resume(); Raise(); }

    private void Attach(ICaptureProvider p)
    {
        Provider = p;
        p.FrameCaptured += OnFrame;
        p.StateChanged += OnState;
    }

    private void Detach(ICaptureProvider p)
    {
        p.FrameCaptured -= OnFrame;
        p.StateChanged -= OnState;
        if (ReferenceEquals(Provider, p)) Provider = null;
    }

    private void OnFrame(object? sender, RawFrame f)
    {
        _pipeline.Post(f);
        if (_recorder is { } r)
        {
            try { r.Write(f); }
            catch (IOException ex)
            {
                _log.LogError(ex, "Recording failed; recording stopped");
                _recorder = null;
                r.Dispose();
            }
        }
    }

    private void OnState(object? sender, CaptureState s) => Raise();

    private async Task StopCoreAsync()
    {
        var p = Provider;
        if (p is null) return;
        bool replay = p.Visibility == VisibilityLevel.ImportedCapture;
        await p.StopAsync().ConfigureAwait(false);
        p.FrameCaptured -= OnFrame;
        p.StateChanged -= OnState;
        await p.DisposeAsync().ConfigureAwait(false);
        _recorder?.Dispose();
        await EndSessionAsync(p).ConfigureAwait(false);
        _recorder = null;
        Provider = replay ? p : null; // keep "Imported capture" visible after a replay ends
    }

    private async Task BeginSessionAsync(string source)
    {
        if (_sessions is null || Provider is null) return;
        _session = new CaptureSession(Guid.NewGuid(), DateTimeOffset.Now, null, Provider.Name, source, _recorder?.CurrentPath, 0, 0);
        try { await _sessions.AddOrUpdateAsync(_session).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "Could not save capture session"); }
    }

    private async Task EndSessionAsync(ICaptureProvider p)
    {
        if (_sessions is null || _session is null) return;
        var st = p.Statistics;
        var s = _session with { Ended = DateTimeOffset.Now, Packets = st.Received, Bytes = st.Bytes, FilePath = _recorder?.Files.FirstOrDefault() ?? _session.FilePath };
        _session = null;
        try { await _sessions.AddOrUpdateAsync(s).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OperationCanceledException) { _log.LogWarning(ex, "Could not save capture session"); }
    }

    private void Raise() => StatusChanged?.Invoke(this, EventArgs.Empty);

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _gate.Dispose();
    }

    /// <summary>Synchronous stop for container disposal at shutdown (all awaits use ConfigureAwait(false)).</summary>
    public void Dispose()
    {
        if (!_gate.Wait(TimeSpan.FromSeconds(5))) return;
        try { StopCoreAsync().GetAwaiter().GetResult(); }
        finally { _gate.Release(); }
    }
}
