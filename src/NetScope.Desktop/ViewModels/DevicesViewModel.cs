using System.Collections.Concurrent;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.DeviceDiscovery;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class DevicesViewModel : ObservableObject
{
    private readonly IDeviceDiscoveryService _discovery;
    private readonly INetworkAdapterService _adapters;
    private readonly ISettingsStore _settings;
    private readonly IExportService _export;
    private readonly IDialogService _dialogs;
    private readonly ConcurrentDictionary<DiscoveredDevice, byte> _pending = new();
    private readonly DispatcherTimer _flush;
    private CancellationTokenSource? _cts;

    public DevicesViewModel(IDeviceDiscoveryService discovery, INetworkAdapterService adapters, ISettingsStore settings, IExportService export, IDialogService dialogs)
    {
        _discovery = discovery;
        _adapters = adapters;
        _settings = settings;
        _export = export;
        _dialogs = dialogs;
        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = o => o is DiscoveredDevice d && DeviceFilter.Matches(d, FilterText) && (ShowOffline || d.IsOnline);
        _discovery.DeviceDiscovered += (_, d) => _pending[d] = 0;
        foreach (var d in DeviceFilter.Sort(_discovery.Devices)) Devices.Add(d);
        _flush = new DispatcherTimer(TimeSpan.FromMilliseconds(250), DispatcherPriority.Background, (_, _) => FlushPending(), Dispatcher.CurrentDispatcher);
        _flush.Start();
        LoadAdapters();
        _settings.Changed += (_, _) =>
        {
            if (IsScanning || SelectedAdapter?.Id == _settings.Current.SelectedAdapterId) return;
            var match = Adapters.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId);
            if (match is not null) SelectedAdapter = match;
        };
        UpdateCounts();
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public ObservableCollection<DiscoveredDevice> Devices { get; } = [];
    public ICollectionView DevicesView { get; }

    [ObservableProperty] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _filterText = "";
    [ObservableProperty] private bool _showOffline = true;
    [ObservableProperty] private double _progress;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(ScanCommand), nameof(CancelCommand))] private bool _isScanning;
    [ObservableProperty] private string _statusText = "Press \"Scan network\" to find devices on your local network. Devices are also discovered passively while capturing.";
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(SaveUserInfoCommand))] private DiscoveredDevice? _selectedDevice;
    [ObservableProperty] private string _editName = "";
    [ObservableProperty] private string _editNotes = "";
    [ObservableProperty] private int _topologyVersion;
    [ObservableProperty] private string _countText = "";

    partial void OnFilterTextChanged(string value) => DevicesView.Refresh();
    partial void OnShowOfflineChanged(bool value) => DevicesView.Refresh();

    partial void OnSelectedDeviceChanged(DiscoveredDevice? value)
    {
        EditName = value?.CustomName ?? "";
        EditNotes = value?.Notes ?? "";
    }

    [RelayCommand]
    private void LoadAdapters()
    {
        var list = _adapters.GetAdapters().Where(a => a.IsUp && a.IPv4Addresses.Count > 0).ToList();
        Adapters.Clear();
        foreach (var a in list) Adapters.Add(a);
        SelectedAdapter = list.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId)
                          ?? list.FirstOrDefault(a => a.Gateways.Count > 0) ?? list.FirstOrDefault();
    }

    private bool CanScan() => !IsScanning && SelectedAdapter is not null;
    partial void OnSelectedAdapterChanged(NetworkAdapterInfo? value) => ScanCommand.NotifyCanExecuteChanged();

    [RelayCommand(CanExecute = nameof(CanScan))]
    private async Task ScanAsync()
    {
        if (SelectedAdapter is null) return;
        _cts = new CancellationTokenSource();
        IsScanning = true;
        Progress = 0;
        StatusText = $"Scanning {SelectedAdapter.Name}…";
        try
        {
            var adapter = SelectedAdapter;
            var progress = new Progress<double>(p => Progress = p); // created on the UI thread so reports marshal back to it
            var token = _cts.Token;
            var result = await Task.Run(() => _discovery.ScanSubnetAsync(adapter, progress, token));
            FlushPending();
            StatusText = $"{result.Count(d => d.IsOnline)} device(s) online · last scan {DateTime.Now:HH:mm:ss}";
        }
        catch (OperationCanceledException) { StatusText = $"Scan cancelled · {Devices.Count} device(s) known."; }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.Sockets.SocketException or System.Net.NetworkInformation.NetworkInformationException)
        {
            StatusText = $"Scan failed: {ex.Message}";
        }
        finally
        {
            IsScanning = false;
            _cts.Dispose();
            _cts = null;
        }
    }

    [RelayCommand(CanExecute = nameof(IsScanning))]
    private void Cancel() => _cts?.Cancel();

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private void SaveUserInfo()
    {
        if (SelectedDevice is not { } d) return;
        _discovery.SetUserInfo(d, EditName, EditNotes);
        FlushPending();
    }

    private bool HasSelection() => SelectedDevice is not null;

    [RelayCommand]
    private async Task ExportAsync()
    {
        var path = _dialogs.SaveFile("Export devices", FileFilters.CsvJson, $"netscope-devices-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        if (path is null) return;
        var rows = DevicesView.Cast<DiscoveredDevice>().ToList();
        try
        {
            if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                await _export.ExportJsonAsync(path, rows.Select(d => new
                {
                    d.IpAddress, d.MacAddress, d.Hostname, d.CustomName, d.Notes, d.Vendor, DeviceType = d.DeviceType.ToString(), d.OsGuess,
                    d.IsOnline, d.ResponseTimeMs, d.Ttl, OpenPorts = d.OpenPorts.ToArray(), Services = d.Services.ToArray(), Sources = d.Sources.ToString(), d.FirstSeen, d.LastSeen,
                }));
            else
                await _export.ExportCsvAsync(path, rows,
                [
                    new("IP", d => d.IpAddress), new("MAC", d => d.MacAddress), new("Hostname", d => d.Hostname), new("Name", d => d.CustomName),
                    new("Vendor", d => d.Vendor), new("Type", d => d.DeviceType), new("OS guess", d => d.OsGuess), new("Online", d => d.IsOnline),
                    new("Latency ms", d => d.ResponseTimeMs), new("Open ports", d => d.OpenPortsText), new("Sources", d => d.Sources),
                    new("First seen", d => d.FirstSeen), new("Last seen", d => d.LastSeen), new("Notes", d => d.Notes),
                ]);
            StatusText = $"Exported {rows.Count} device(s) to {Path.GetFileName(path)}.";
        }
        catch (IOException ex) { _dialogs.Error("Export failed", ex.Message); }
        catch (UnauthorizedAccessException ex) { _dialogs.Error("Export failed", ex.Message); }
    }

    private void FlushPending()
    {
        if (_pending.IsEmpty) return;
        var batch = _pending.Keys.ToList();
        foreach (var d in batch) _pending.TryRemove(d, out _);
        var selected = SelectedDevice;
        foreach (var d in batch)
        {
            int i = Devices.IndexOf(d);
            if (i >= 0) Devices[i] = d; // Replace notification refreshes the row
            else Devices.Add(d);
        }
        if (selected is not null && !ReferenceEquals(SelectedDevice, selected)) SelectedDevice = selected;
        TopologyVersion++;
        UpdateCounts();
    }

    private void UpdateCounts() => CountText = $"{Devices.Count(d => d.IsOnline)} online · {Devices.Count} known";
}
