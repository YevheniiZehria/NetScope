using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Replays a saved .pcap/.pcapng as fast as the pipeline accepts it (back-pressure instead of drops).</summary>
public sealed class PcapFileReplayProvider(string path, IPcapFileService files, Func<int> pending) : CaptureProviderBase
{
    private const int HighWater = PacketPipeline.ChannelCapacity / 2;
    private CancellationTokenSource? _cts;
    private Task? _task;

    public override string Name => "File replay";
    public override string SourceDescription => Path.GetFileName(path);
    public override CaptureCapabilities Capabilities => CaptureCapabilities.FileReplay | CaptureCapabilities.PauseResume;
    public override VisibilityLevel Visibility => VisibilityLevel.ImportedCapture;
    public override IReadOnlyList<string> Limitations => ["Saved file: shows only what was recorded at the time; not live."];

    public override Task StartAsync(string? bpfFilter, CancellationToken ct = default)
    {
        if (!File.Exists(path)) throw new FileNotFoundException("Capture file not found.", path);
        State = CaptureState.Running;
        _cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        _task = Task.Run(() => Replay(_cts.Token));
        return Task.CompletedTask;
    }

    /// <summary>Completes when the whole file has been emitted (or the replay stopped).</summary>
    public Task Completion => _task ?? Task.CompletedTask;

    private async Task Replay(CancellationToken ct)
    {
        try
        {
            foreach (var f in files.Read(path))
            {
                while ((IsPaused || pending() > HighWater) && !ct.IsCancellationRequested) await Task.Delay(2, ct).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                Emit(f);
            }
            State = CaptureState.Stopped;
        }
        catch (OperationCanceledException) { State = CaptureState.Stopped; }
        catch (Exception ex) when (ex is InvalidDataException or IOException)
        {
            LastError = ex.Message;
            State = CaptureState.Faulted;
        }
    }

    public override async Task StopAsync()
    {
        _cts?.Cancel();
        if (_task is not null) await _task.ConfigureAwait(false);
        _cts?.Dispose();
        _cts = null;
        State = CaptureState.Stopped;
    }
}
