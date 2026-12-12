using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using NetScope.Application;
using NetScope.Domain;
using NetScope.Security.Rules;

namespace NetScope.Security;

/// <summary>
/// Runs the heuristic rules on every packet (pipeline thread). Identical alerts (rule + source + title) are suppressed
/// for a cool-down period so one attack does not flood the feed. Alerts are persisted when a repository is available.
/// </summary>
public sealed class SecurityEngine : ISecurityEngine
{
    public static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(5);
    private const int MaxAlerts = 2000;

    private readonly IReadOnlyList<ISecurityRule> _rules;
    private readonly ISettingsStore _settings;
    private readonly INetworkAdapterService? _adapters;
    private readonly IAlertRepository? _repo;
    private readonly ILogger _log;
    private readonly object _lock = new();
    private readonly List<SecurityAlert> _alerts = [];
    private readonly Dictionary<string, DateTimeOffset> _lastRaised = [];
    private SecurityContext _context;

    public SecurityEngine(ISettingsStore settings, INetworkAdapterService? adapters = null, IAlertRepository? repo = null,
        IEnumerable<ISecurityRule>? rules = null, ILogger<SecurityEngine>? log = null)
    {
        _settings = settings;
        _adapters = adapters;
        _repo = repo;
        _log = log ?? (ILogger)NullLogger.Instance;
        var list = rules?.ToList();
        _rules = list is { Count: > 0 } ? list : DefaultRules().ToList(); // DI supplies an empty sequence when none are registered
        _context = BuildContext();
    }

    public static IEnumerable<ISecurityRule> DefaultRules() => [new ArpSpoofRule(), new PortScanRule(), new CleartextRule(), new DnsTunnelRule()];

    public event EventHandler<SecurityAlert>? AlertRaised;

    public IReadOnlyList<SecurityAlert> Alerts { get { lock (_lock) return _alerts.ToList(); } }

    /// <summary>Overrides local/gateway addresses (tests, file replay).</summary>
    public void SetNetwork(IEnumerable<string> localIps, IEnumerable<string> gatewayIps) =>
        _context = new SecurityContext { Settings = _settings.Current, LocalIps = localIps.ToHashSet(), GatewayIps = gatewayIps.ToHashSet() };

    public void Load(IEnumerable<SecurityAlert> history)
    {
        lock (_lock)
        {
            var known = _alerts.Select(a => a.Id).ToHashSet();
            _alerts.AddRange(history.Where(a => known.Add(a.Id)));
            _alerts.Sort((a, b) => b.Timestamp.CompareTo(a.Timestamp));
        }
    }

    public void Reset()
    {
        foreach (var r in _rules) r.Reset();
        lock (_lock) _lastRaised.Clear();
        if (_adapters is not null) _context = BuildContext();
    }

    public void OnPacket(PacketRecord packet)
    {
        var s = _settings.Current;
        foreach (var rule in _rules)
        {
            if (!rule.IsEnabled(s)) continue;
            foreach (var alert in rule.Evaluate(packet, _context)) Raise(alert);
        }
    }

    public void OnNewDevice(DiscoveredDevice d)
    {
        if (!_settings.Current.RuleNewDevice) return;
        Raise(new SecurityAlert
        {
            RuleId = SecurityRuleIds.NewDevice,
            Severity = Severity.Low,
            Title = "New device joined the network",
            Description = $"A device never seen before appeared: {d.IpAddress} ({d.MacAddress}, {d.Vendor}{(d.Hostname is null ? "" : $", \"{d.Hostname}\"")}). " +
                          "If you don't recognise it, check your Wi-Fi password and router's client list.",
            SourceIp = d.IpAddress,
            SourceMac = d.MacAddress,
        });
    }

    public void Acknowledge(Guid id)
    {
        lock (_lock)
        {
            var a = _alerts.FirstOrDefault(x => x.Id == id);
            if (a is null) return;
            a.IsAcknowledged = true;
        }
        Persist(r => r.SetAcknowledgedAsync(id, true));
    }

    public void Dismiss(Guid id)
    {
        lock (_lock) _alerts.RemoveAll(x => x.Id == id);
        Persist(r => r.DeleteAsync(id));
    }

    private void Raise(SecurityAlert alert)
    {
        string key = $"{alert.RuleId}|{alert.SourceIp}|{alert.Title}";
        lock (_lock)
        {
            if (_lastRaised.TryGetValue(key, out var last) && alert.Timestamp - last < Cooldown && alert.Timestamp >= last) return;
            _lastRaised[key] = alert.Timestamp;
            _alerts.Insert(0, alert);
            if (_alerts.Count > MaxAlerts) _alerts.RemoveRange(MaxAlerts, _alerts.Count - MaxAlerts);
        }
        Persist(r => r.AddAsync(alert));
        AlertRaised?.Invoke(this, alert);
    }

    private void Persist(Func<IAlertRepository, Task> op)
    {
        if (_repo is null) return;
        _ = Task.Run(async () =>
        {
            try { await op(_repo).ConfigureAwait(false); }
            catch (Exception ex) { _log.LogWarning(ex, "Could not persist security alert"); }
        });
    }

    private SecurityContext BuildContext()
    {
        var local = new HashSet<string>();
        var gateways = new HashSet<string>();
        foreach (var a in _adapters?.GetAdapters() ?? [])
        {
            foreach (var ip in a.IPv4Addresses.Concat(a.IPv6Addresses)) local.Add(ip.Split('%')[0]);
            foreach (var g in a.Gateways) if (IPAddress.TryParse(g, out _)) gateways.Add(g);
        }
        return new SecurityContext { Settings = _settings.Current, LocalIps = local, GatewayIps = gateways };
    }
}
