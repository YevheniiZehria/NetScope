using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>
/// Capture threads post frames into a bounded channel (drop-oldest, so a slow consumer never blocks the NIC thread).
/// One background consumer decodes each frame, stores it in the ring buffer and hands it to the observers.
/// </summary>
public sealed class PacketPipeline : IPacketPipeline, IDisposable
{
    public const int ChannelCapacity = 8192;
    private readonly Channel<RawFrame> _channel;
    private readonly IPacketDecoder _decoder;
    private readonly IPacketStore _store;
    private readonly ISettingsStore? _settings;
    private readonly ILogger _log;
    private readonly List<IPacketObserver> _observers = [];
    private readonly object _gate = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _consumer;
    private long _number, _processed, _dropped, _posted, _discarded;

    public PacketPipeline(IPacketDecoder decoder, IPacketStore store, ISettingsStore? settings = null, ILogger<PacketPipeline>? log = null)
    {
        _decoder = decoder;
        _store = store;
        _settings = settings;
        _log = log ?? (ILogger)NullLogger.Instance;
        _channel = Channel.CreateBounded<RawFrame>(
            new BoundedChannelOptions(ChannelCapacity) { FullMode = BoundedChannelFullMode.DropOldest, SingleReader = true },
            _ => Interlocked.Increment(ref _dropped));
        _consumer = Task.Run(ConsumeAsync);
    }

    public long Processed => Interlocked.Read(ref _processed);
    public long Dropped => Interlocked.Read(ref _dropped);
    public int Pending => _channel.Reader.Count;

    public void AddObserver(IPacketObserver observer)
    {
        lock (_gate) _observers.Add(observer);
    }

    public void Post(RawFrame frame)
    {
        Interlocked.Increment(ref _posted);
        _channel.Writer.TryWrite(frame);
    }

    public void Reset()
    {
        lock (_gate)
        {
            while (_channel.Reader.TryRead(out _)) Interlocked.Increment(ref _discarded);
            _number = 0;
            Interlocked.Exchange(ref _processed, 0);
            Interlocked.Exchange(ref _dropped, 0);
            Interlocked.Exchange(ref _discarded, 0);
            Interlocked.Exchange(ref _posted, 0);
            _store.Clear(_settings?.Current.PacketBufferSize);
            foreach (var o in _observers) o.Reset();
        }
    }

    public async Task FlushAsync(CancellationToken ct = default)
    {
        while (Interlocked.Read(ref _processed) + Interlocked.Read(ref _dropped) + Interlocked.Read(ref _discarded) < Interlocked.Read(ref _posted))
            await Task.Delay(5, ct).ConfigureAwait(false);
    }

    private async Task ConsumeAsync()
    {
        var reader = _channel.Reader;
        try
        {
            while (await reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false))
                while (reader.TryRead(out var frame))
                    lock (_gate) Process(frame);
        }
        catch (OperationCanceledException) { /* shutting down */ }
    }

    private void Process(RawFrame frame)
    {
        PacketRecord packet;
        try
        {
            packet = _decoder.Decode(frame, ++_number);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Decoder failed on frame {Number}", _number);
            packet = new PacketRecord { Number = _number, TimestampUtc = frame.TimestampUtc, Data = frame.Data, OriginalLength = frame.OriginalLength, LinkType = frame.LinkType, Protocol = "Error", Info = ex.Message };
        }
        _store.Add(packet);
        foreach (var o in _observers)
        {
            try { o.OnPacket(packet); }
            catch (Exception ex) { _log.LogWarning(ex, "Packet observer {Observer} failed", o.GetType().Name); }
        }
        Interlocked.Increment(ref _processed);
    }

    public void Dispose()
    {
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try { _consumer.Wait(TimeSpan.FromSeconds(2)); }
        catch (AggregateException) { /* consumer cancelled */ }
        _cts.Dispose();
    }
}
