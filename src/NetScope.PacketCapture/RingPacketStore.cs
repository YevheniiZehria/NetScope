using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Fixed-capacity ring of the newest packets, indexed by packet number. Thread-safe.</summary>
public sealed class RingPacketStore : IPacketStore
{
    private readonly object _lock = new();
    private PacketRecord?[] _ring;
    private long _last;
    private int _count;

    public RingPacketStore(ISettingsStore settings) : this(settings.Current.PacketBufferSize) { }

    public RingPacketStore(int capacity) => _ring = new PacketRecord?[Math.Max(16, capacity)];

    public int Capacity { get { lock (_lock) return _ring.Length; } }
    public int Count { get { lock (_lock) return _count; } }
    public long LastNumber { get { lock (_lock) return _last; } }

    public void Add(PacketRecord packet)
    {
        lock (_lock)
        {
            _ring[packet.Number % _ring.Length] = packet;
            _last = packet.Number;
            if (_count < _ring.Length) _count++;
        }
    }

    public bool TryGet(long number, out PacketRecord? packet)
    {
        lock (_lock)
        {
            packet = null;
            if (number <= 0 || number > _last || number <= _last - _count) return false;
            packet = _ring[number % _ring.Length];
            return packet?.Number == number;
        }
    }

    public IReadOnlyList<PacketRecord> GetAfter(long afterNumber, int max)
    {
        lock (_lock)
        {
            long first = Math.Max(afterNumber + 1, _last - _count + 1);
            int n = (int)Math.Clamp(_last - first + 1, 0, max);
            var list = new List<PacketRecord>(n);
            for (long i = first; i < first + n; i++)
                if (_ring[i % _ring.Length] is { } p && p.Number == i) list.Add(p);
            return list;
        }
    }

    public IReadOnlyList<PacketRecord> Snapshot() => GetAfter(0, int.MaxValue);

    public void Clear(int? newCapacity = null)
    {
        lock (_lock)
        {
            _ring = new PacketRecord?[Math.Max(16, newCapacity ?? _ring.Length)];
            _last = 0;
            _count = 0;
        }
    }
}
