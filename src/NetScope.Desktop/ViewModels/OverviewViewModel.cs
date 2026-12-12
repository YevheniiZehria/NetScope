using System.Collections.ObjectModel;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class OverviewViewModel : ObservableObject, IActivatable
{
    private readonly INetworkAdapterService _adapters;
    private readonly ISettingsStore _settings;
    private readonly ITrafficAnalytics _analytics;
    private readonly IDeviceDiscoveryService _discovery;
    private readonly ISecurityEngine _security;
    private readonly DispatcherTimer _timer;

    public OverviewViewModel(INetworkAdapterService adapters, ISettingsStore settings, CompatibilityViewModel compat, CaptureControlViewModel capture,
        ITrafficAnalytics analytics, IDeviceDiscoveryService discovery, ISecurityEngine security)
    {
        _adapters = adapters;
        _settings = settings;
        _analytics = analytics;
        _discovery = discovery;
        _security = security;
        Compatibility = compat;
        Capture = capture;
        Refresh();
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => Tick(), Dispatcher.CurrentDispatcher);
        _timer.Start();
    }

    public CompatibilityViewModel Compatibility { get; }
    public CaptureControlViewModel Capture { get; }
    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public ObservableCollection<SecurityAlert> RecentAlerts { get; } = [];

    [ObservableProperty] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _connectionSummary = "";
    [ObservableProperty] private double[] _downSeries = [];
    [ObservableProperty] private double[] _upSeries = [];
    [ObservableProperty] private string _downText = "0 bps";
    [ObservableProperty] private string _upText = "0 bps";
    [ObservableProperty] private string _ppsText = "0";
    [ObservableProperty] private string _totalText = "";
    [ObservableProperty] private int _devicesOnline;
    [ObservableProperty] private int _devicesTotal;
    [ObservableProperty] private string _healthText = "No problems detected";
    [ObservableProperty] private Severity _healthLevel = Severity.Informational;
    [ObservableProperty] private bool _isActive = true;

    partial void OnSelectedAdapterChanged(NetworkAdapterInfo? value)
    {
        if (value is null || _settings.Current.SelectedAdapterId == value.Id) return;
        _settings.Current.SelectedAdapterId = value.Id;
        _settings.Save();
    }

    [RelayCommand]
    private void Refresh()
    {
        var list = _adapters.GetAdapters();
        Adapters.Clear();
        foreach (var a in list) Adapters.Add(a);
        SelectedAdapter = list.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId)
                          ?? list.FirstOrDefault(a => a.IsUp && a.Gateways.Count > 0);
        var primary = list.FirstOrDefault(a => a.IsUp && a.Gateways.Count > 0);
        ConnectionSummary = primary is null
            ? "This computer does not appear to be connected to a network."
            : $"This computer is connected through {(primary.IsWireless ? "Wi-Fi" : "a wired connection")} (\"{primary.Name}\"). Your router is at {primary.Gateways[0]}.";
    }

    private void Tick()
    {
        if (!IsActive) return;
        var series = _analytics.GetSeries(TimeSpan.FromSeconds(60));
        DownSeries = series.Select(s => s.BitsPerSecondIn).ToArray();
        UpSeries = series.Select(s => s.BitsPerSecondOut).ToArray();
        var last = series.Count > 0 ? series[^1] : null;
        DownText = ByteFormat.Bits(last?.BitsPerSecondIn ?? 0);
        UpText = ByteFormat.Bits(last?.BitsPerSecondOut ?? 0);
        PpsText = $"{last?.PacketsPerSecond ?? 0:N0}";
        TotalText = $"{_analytics.TotalPackets:N0} packets · {ByteFormat.Bytes(_analytics.TotalBytes)} this session";

        var devices = _discovery.Devices;
        DevicesTotal = devices.Count;
        DevicesOnline = devices.Count(d => d.IsOnline);

        var alerts = _security.Alerts;
        var recent = alerts.Take(5).ToList();
        if (!recent.Select(a => a.Id).SequenceEqual(RecentAlerts.Select(a => a.Id)))
        {
            RecentAlerts.Clear();
            foreach (var a in recent) RecentAlerts.Add(a);
        }
        var open = alerts.Where(a => !a.IsAcknowledged && a.Timestamp > DateTimeOffset.Now.AddHours(-24)).ToList();
        HealthLevel = open.Count == 0 ? Severity.Informational : open.Max(a => a.Severity);
        HealthText = HealthLevel switch
        {
            Severity.Critical or Severity.High => $"Attention needed: {open.Count(a => a.Severity >= Severity.High)} serious alert(s) in the last 24 h",
            Severity.Medium or Severity.Low => $"{open.Count} alert(s) to review",
            _ => "No problems detected",
        };
    }
}
