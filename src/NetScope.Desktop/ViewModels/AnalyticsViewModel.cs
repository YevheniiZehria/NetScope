using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using NetScope.Application;
using NetScope.Desktop.Controls;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public enum AnalyticsWindow { OneMinute, FiveMinutes, Day }

public sealed partial class AnalyticsViewModel : ObservableObject, IActivatable
{
    private readonly ITrafficAnalytics _analytics;
    private readonly ITrafficHistoryRepository _history;
    private readonly DispatcherTimer _timer;
    private DateTime _lastHistoryLoad = DateTime.MinValue;

    public AnalyticsViewModel(ITrafficAnalytics analytics, ITrafficHistoryRepository history)
    {
        _analytics = analytics;
        _history = history;
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, async (_, _) => await TickAsync(), Dispatcher.CurrentDispatcher);
        _timer.Start();
    }

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private AnalyticsWindow _window = AnalyticsWindow.OneMinute;
    [ObservableProperty] private double[] _inSeries = [];
    [ObservableProperty] private double[] _outSeries = [];
    [ObservableProperty] private string _summary = "";
    [ObservableProperty] private string _windowDescription = "";
    [ObservableProperty] private IReadOnlyList<ProtocolStat> _networkStats = [];
    [ObservableProperty] private IReadOnlyList<ProtocolStat> _transportStats = [];
    [ObservableProperty] private IReadOnlyList<ProtocolStat> _applicationStats = [];
    [ObservableProperty] private IReadOnlyList<ChartSlice> _transportSlices = [];
    [ObservableProperty] private IReadOnlyList<ChartSlice> _applicationSlices = [];
    [ObservableProperty] private IReadOnlyList<TopTalker> _topIps = [];
    [ObservableProperty] private IReadOnlyList<TopTalker> _topDomains = [];
    [ObservableProperty] private IReadOnlyList<TopTalker> _topProcesses = [];
    [ObservableProperty] private IReadOnlyList<TopTalker> _topMacs = [];

    partial void OnIsActiveChanged(bool value) { if (value) _ = TickAsync(); }

    partial void OnWindowChanged(AnalyticsWindow value)
    {
        _lastHistoryLoad = DateTime.MinValue;
        _ = TickAsync();
    }

    private async Task TickAsync()
    {
        if (!IsActive) return;
        IReadOnlyList<TrafficSnapshot> series;
        if (Window == AnalyticsWindow.Day)
        {
            if (DateTime.UtcNow - _lastHistoryLoad < TimeSpan.FromSeconds(30)) { UpdateBreakdowns(); return; }
            _lastHistoryLoad = DateTime.UtcNow;
            var to = DateTime.UtcNow;
            try { series = await _history.GetRangeAsync(to.AddHours(-24), to); }
            catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException) { series = []; WindowDescription = $"History unavailable: {ex.Message}"; }
            WindowDescription = series.Count == 0 ? "No stored history yet. One-minute totals are saved while capturing." : $"Last 24 hours, {series.Count} minute(s) with traffic (average rate per minute)";
        }
        else
        {
            series = _analytics.GetSeries(Window == AnalyticsWindow.OneMinute ? TimeSpan.FromMinutes(1) : TimeSpan.FromMinutes(5));
            WindowDescription = Window == AnalyticsWindow.OneMinute ? "Last 60 seconds (per second)" : "Last 5 minutes (per second)";
        }
        InSeries = series.Select(s => s.BitsPerSecondIn).ToArray();
        OutSeries = series.Select(s => s.BitsPerSecondOut).ToArray();
        long bytes = series.Sum(s => s.TotalBytes), packets = series.Sum(s => s.TotalPackets);
        double peak = series.Count == 0 ? 0 : series.Max(s => s.BitsPerSecondTotal);
        double seconds = Math.Max(1, series.Sum(s => s.Span.TotalSeconds));
        Summary = $"Downloaded {ByteFormat.Bytes(series.Sum(s => s.BytesIn))} · uploaded {ByteFormat.Bytes(series.Sum(s => s.BytesOut))} · other {ByteFormat.Bytes(series.Sum(s => s.BytesOther))} · " +
                  $"{packets:N0} packets · average {ByteFormat.Bits(bytes * 8 / seconds)} · peak {ByteFormat.Bits(peak)}";
        UpdateBreakdowns();
    }

    private void UpdateBreakdowns()
    {
        NetworkStats = _analytics.GetProtocolStats(ProtocolLayer.Network);
        TransportStats = _analytics.GetProtocolStats(ProtocolLayer.Transport);
        ApplicationStats = _analytics.GetProtocolStats(ProtocolLayer.Application);
        TransportSlices = ChartPalette.Slices(TransportStats);
        ApplicationSlices = ChartPalette.Slices(ApplicationStats.Where(s => s.Name != "Other").Concat(ApplicationStats.Where(s => s.Name == "Other")));
        TopIps = _analytics.GetTopTalkers(TalkerKind.Ip, 10);
        TopDomains = _analytics.GetTopTalkers(TalkerKind.Domain, 10);
        TopProcesses = _analytics.GetTopTalkers(TalkerKind.Process, 10);
        TopMacs = _analytics.GetTopTalkers(TalkerKind.Mac, 10);
    }
}
