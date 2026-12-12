using System.Collections.ObjectModel;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.Domain;
using NetScope.PacketCapture;
using Serilog;

namespace NetScope.Desktop.ViewModels;

/// <summary>Global capture controls and status, shared by the shell banner, Overview and Live Packets.</summary>
public sealed partial class CaptureControlViewModel : ObservableObject
{
    private readonly ICaptureService _capture;
    private readonly IPacketPipeline _pipeline;
    private readonly ISettingsStore _settings;
    private readonly INetworkAdapterService _adapters;
    private readonly IDialogService _dialogs;
    private readonly ISystemDiagnostics _diagnostics;
    private readonly DispatcherTimer _timer;

    public CaptureControlViewModel(ICaptureService capture, IPacketPipeline pipeline, ISettingsStore settings, INetworkAdapterService adapters,
        IDialogService dialogs, ISystemDiagnostics diagnostics)
    {
        _capture = capture;
        _pipeline = pipeline;
        _settings = settings;
        _adapters = adapters;
        _dialogs = dialogs;
        _diagnostics = diagnostics;
        _bpfFilter = settings.Current.DefaultBpfFilter;
        LoadAdapters();
        _capture.StatusChanged += (_, _) => System.Windows.Application.Current?.Dispatcher.BeginInvoke(Refresh);
        _settings.Changed += (_, _) =>
        {
            if (SelectedAdapter?.Id != _settings.Current.SelectedAdapterId && Adapters.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId) is { } m)
                SelectedAdapter = m;
        };
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) => RefreshStats(), System.Windows.Application.Current?.Dispatcher ?? Dispatcher.CurrentDispatcher);
        _timer.Start();
        Refresh();
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];

    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(StartCommand))] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _bpfFilter;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(StartCommand), nameof(StopCommand), nameof(TogglePauseCommand))] private CaptureState _state;
    [ObservableProperty] private VisibilityLevel _visibility;
    [ObservableProperty] private string _providerName = "";
    [ObservableProperty] private string _sourceDescription = "";
    [ObservableProperty] private string _limitations = "";
    [ObservableProperty] private string _statsText = "";
    [ObservableProperty] private string? _errorText;
    [ObservableProperty] private bool _isBusy;
    [ObservableProperty] private bool _canFilter = true;

    public bool IsRunning => State is CaptureState.Running or CaptureState.Paused;
    public bool IsPaused => State == CaptureState.Paused;
    public string StateText => State switch
    {
        CaptureState.Running => $"Capturing on {SourceDescription}",
        CaptureState.Paused => "Paused",
        CaptureState.Starting => "Starting…",
        CaptureState.Stopping => "Stopping…",
        CaptureState.Faulted => "Capture failed",
        _ => _capture.Provider?.Visibility == VisibilityLevel.ImportedCapture ? $"Viewing file {SourceDescription}" : "Not capturing",
    };
    public string PauseLabel => IsPaused ? "Resume" : "Pause";

    /// <summary>Expectation shown before capture starts, from the compatibility report.</summary>
    public string ReadinessText
    {
        get
        {
            var r = _diagnostics.LastReport;
            if (r is null) return "Checking capture tools…";
            if (r.CanCaptureLocally) return "Npcap is ready: full packet capture is available.";
            return CaptureProviderFactory.CheckAdministrator()
                ? "Npcap is not available. NetScope will use a Windows raw socket (IPv4 only, no BPF filters)."
                : "Npcap is not available and NetScope is not elevated. Only the connection list (no packets) will work. Install Npcap or run as administrator.";
        }
    }

    partial void OnStateChanged(CaptureState value)
    {
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(IsPaused));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(PauseLabel));
    }

    partial void OnSelectedAdapterChanged(NetworkAdapterInfo? value)
    {
        if (value is null || _settings.Current.SelectedAdapterId == value.Id) return;
        _settings.Current.SelectedAdapterId = value.Id;
        _settings.Save();
    }

    [RelayCommand]
    private void LoadAdapters()
    {
        var list = _adapters.GetAdapters().Where(a => a.IsUp).ToList();
        Adapters.Clear();
        foreach (var a in list) Adapters.Add(a);
        SelectedAdapter = list.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId)
                          ?? list.FirstOrDefault(a => a.Gateways.Count > 0 && a.IPv4Addresses.Count > 0) ?? list.FirstOrDefault();
    }

    private bool CanStart() => !IsRunning && !IsBusy && SelectedAdapter is not null;

    [RelayCommand(CanExecute = nameof(CanStart))]
    private async Task StartAsync()
    {
        if (SelectedAdapter is null) return;
        ErrorText = null;
        IsBusy = true;
        try
        {
            if (_diagnostics.LastReport is null) await _diagnostics.RunAsync();
            await _capture.StartLiveAsync(SelectedAdapter, string.IsNullOrWhiteSpace(BpfFilter) ? null : BpfFilter.Trim());
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            Log.Warning(ex, "Capture start failed");
            ErrorText = ex.Message;
        }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    [RelayCommand(CanExecute = nameof(IsRunning))]
    private async Task StopAsync()
    {
        IsBusy = true;
        try { await _capture.StopAsync(); }
        finally
        {
            IsBusy = false;
            Refresh();
        }
    }

    [RelayCommand(CanExecute = nameof(IsRunning))]
    private void TogglePause()
    {
        if (IsPaused) _capture.Resume();
        else _capture.Pause();
    }

    [RelayCommand]
    private async Task OpenFileAsync()
    {
        var path = _dialogs.OpenFile("Open capture file", FileFilters.Pcap);
        if (path is null) return;
        ErrorText = null;
        try { await _capture.OpenFileAsync(path); }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            ErrorText = $"Could not open {Path.GetFileName(path)}: {ex.Message}";
        }
        Refresh();
    }

    public Task OpenPathAsync(string path) => _capture.OpenFileAsync(path).ContinueWith(_ => System.Windows.Application.Current?.Dispatcher.BeginInvoke(Refresh), TaskScheduler.Default);

    private void Refresh()
    {
        var p = _capture.Provider;
        State = _capture.State;
        Visibility = _capture.Visibility;
        ProviderName = p?.Name ?? "";
        SourceDescription = p?.SourceDescription ?? "";
        var notes = (_capture as CaptureService)?.FallbackNotes ?? [];
        Limitations = p is null ? "" : string.Join(" ", notes.Concat(p.Limitations));
        CanFilter = p is null || p.Capabilities.HasFlag(CaptureCapabilities.BpfFilter);
        if (p?.State == CaptureState.Faulted && p.LastError is { } err) ErrorText = err;
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(ReadinessText));
        RefreshStats();
    }

    /// <summary>Re-evaluates <see cref="ReadinessText"/> after the compatibility check finishes.</summary>
    public void RefreshReadiness() => OnPropertyChanged(nameof(ReadinessText));

    private void RefreshStats()
    {
        var p = _capture.Provider;
        if (p is null) { StatsText = ""; return; }
        if (_capture.State != State) Refresh();
        var s = p.Statistics;
        StatsText = p.Capabilities.HasFlag(CaptureCapabilities.FlowStatisticsOnly)
            ? "Connection monitor active (no packet capture)"
            : $"{_pipeline.Processed:N0} packets · {ByteFormat.Bytes(s.Bytes)} · dropped: {s.Dropped + _pipeline.Dropped:N0}"
              + (_capture.RecordingPath is { } rec ? $" · recording to {Path.GetFileName(rec)}" : "");
    }
}
