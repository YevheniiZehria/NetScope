using NetScope.Application;
using NetScope.Domain;

namespace NetScope.DeviceDiscovery;

public readonly record struct MergeResult(DiscoveredDevice Device, bool Created, bool IsNewDevice);

/// <summary>
/// Thread-safe set of devices keyed by MAC (when known) and IP. Merges observations from active scans and passive capture.
/// A MAC never seen before raises "new device" only after a baseline exists (stored devices or one finished scan),
/// so the very first launch does not flag the whole network.
/// </summary>
public sealed class DeviceRegistry(Func<string?, string?>? vendorLookup = null)
{
    private readonly object _lock = new();
    private readonly Dictionary<string, DiscoveredDevice> _byMac = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DiscoveredDevice> _byIp = [];
    private readonly HashSet<string> _knownMacs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string?, string?> _vendor = vendorLookup ?? (_ => null);

    public NetworkAdapterInfo? Adapter { get; set; }
    public bool BaselineComplete { get; private set; }

    public void CompleteBaseline() { lock (_lock) BaselineComplete = true; }

    public IReadOnlyList<DiscoveredDevice> Snapshot()
    {
        lock (_lock) return _byIp.Values.Concat(_byMac.Values).Distinct().ToList();
    }

    public void Clear()
    {
        lock (_lock) { _byMac.Clear(); _byIp.Clear(); }
    }

    public DiscoveredDevice? FindByIp(string ip) { lock (_lock) return _byIp.GetValueOrDefault(ip); }

    public void Import(IEnumerable<DiscoveredDevice> devices)
    {
        lock (_lock)
        {
            foreach (var d in devices)
            {
                var mac = DeviceClassifier.NormalizeMac(d.MacAddress);
                if (mac is null) continue;
                d.MacAddress = mac;
                d.IsOnline = false;
                d.ResponseTimeMs = null;
                d.Sources |= DiscoverySource.Stored;
                _knownMacs.Add(mac);
                _byMac[mac] = d;
                _byIp.TryAdd(d.IpAddress, d);
            }
            if (_knownMacs.Count > 0) BaselineComplete = true;
        }
    }

    public MergeResult Merge(DeviceObservation obs, DateTimeOffset now)
    {
        var mac = UsableMac(obs.Mac);
        lock (_lock)
        {
            DiscoveredDevice? d = null;
            bool created = false;
            _byIp.TryGetValue(obs.Ip, out var byIp);

            if (mac is not null && _byMac.TryGetValue(mac, out var byMac))
            {
                d = byMac;
                if (d.IpAddress != obs.Ip)
                {
                    // DHCP renumbering: the MAC moved to a new IP.
                    if (_byIp.TryGetValue(d.IpAddress, out var old) && ReferenceEquals(old, d)) _byIp.Remove(d.IpAddress);
                    d.IpAddress = obs.Ip;
                }
            }
            else if (byIp is not null && (mac is null || byIp.MacAddress is null))
            {
                d = byIp;
            }

            if (d is null)
            {
                if (byIp is not null) { byIp.IsOnline = false; byIp.ResponseTimeMs = null; } // IP now used by another MAC
                d = new DiscoveredDevice { IpAddress = obs.Ip, FirstSeen = now, LastSeen = now };
                created = true;
            }

            _byIp[obs.Ip] = d;
            if (mac is not null)
            {
                d.MacAddress = mac;
                _byMac[mac] = d;
            }

            Apply(d, obs, now);

            bool isNew = false;
            if (mac is not null && _knownMacs.Add(mac))
                isNew = BaselineComplete && d.DeviceType is not (DeviceType.LocalHost);
            return new MergeResult(d, created, isNew);
        }
    }

    /// <summary>Marks devices offline whose last sighting is older than <paramref name="cutoff"/>. Returns those changed.</summary>
    public IReadOnlyList<DiscoveredDevice> MarkOfflineBefore(DateTimeOffset cutoff)
    {
        lock (_lock)
        {
            var changed = _byIp.Values.Concat(_byMac.Values).Distinct()
                .Where(d => d.IsOnline && d.LastSeen < cutoff && d.DeviceType != DeviceType.LocalHost).ToList();
            foreach (var d in changed) { d.IsOnline = false; d.ResponseTimeMs = null; }
            return changed;
        }
    }

    public void SetUserInfo(DiscoveredDevice d, string? name, string? notes)
    {
        lock (_lock)
        {
            d.CustomName = string.IsNullOrWhiteSpace(name) ? null : name.Trim();
            d.Notes = string.IsNullOrWhiteSpace(notes) ? null : notes.Trim();
        }
    }

    private void Apply(DiscoveredDevice d, DeviceObservation obs, DateTimeOffset now)
    {
        d.Sources |= obs.Source;
        if (obs.Online)
        {
            d.IsOnline = true;
            d.LastSeen = now;
        }
        if (obs.LatencyMs is not null) d.ResponseTimeMs = obs.LatencyMs;
        if (!string.IsNullOrWhiteSpace(obs.Hostname)) d.Hostname = obs.Hostname.TrimEnd('.');
        if (obs.Ttl is > 0) d.Ttl = obs.Ttl;
        foreach (var p in obs.OpenPorts) d.OpenPorts.Add(p);
        foreach (var s in obs.Services) d.Services.Add(s);
        if (d.MacAddress is not null && (d.Vendor == "Unknown" || string.IsNullOrEmpty(d.Vendor)))
            d.Vendor = _vendor(d.MacAddress) ?? "Unknown";

        var type = Adapter is null ? DeviceType.Endpoint : DeviceClassifier.Classify(d.IpAddress, Adapter);
        var (guessType, os) = DeviceFingerprinter.Guess(d);
        d.DeviceType = type == DeviceType.Endpoint ? guessType : type;
        if (type == DeviceType.LocalHost) os = "Windows";
        if (os is not null) d.OsGuess = os;
    }

    /// <summary>Normalised unicast MAC, or null for missing, all-zero, broadcast and multicast addresses.</summary>
    public static string? UsableMac(string? mac)
    {
        var m = DeviceClassifier.NormalizeMac(mac);
        if (m is null || m == "00:00:00:00:00:00" || m == "FF:FF:FF:FF:FF:FF") return null;
        return (Convert.ToByte(m[..2], 16) & 1) == 1 ? null : m;
    }
}
