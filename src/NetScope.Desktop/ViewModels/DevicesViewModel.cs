using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.DeviceDiscovery;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class DevicesViewModel : ObservableObject
{
    private readonly IDeviceDiscoveryService _discovery;
    private readonly INetworkAdapterService _adapters;
    private readonly ISettingsStore _settings;
    private CancellationTokenSource? _cts;

    public DevicesViewModel(IDeviceDiscoveryService discovery, INetworkAdapterService adapters, ISettingsStore settings)
    {
        _discovery = discovery;
        _adapters = adapters;
        _settings = settings;
        DevicesView = CollectionViewSource.GetDefaultView(Devices);
        DevicesView.Filter = o => o is DiscoveredDevice d && DeviceFilter.Matches(d, FilterText);
        _discovery.DeviceDiscovered += (_, d) => System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => Upsert(d));
        LoadAdapters();
        _settings.Changed += (_, _) =>
        {
            if (IsScanning || SelectedAdapter?.Id == _settings.Current.SelectedAdapterId) return;
            var match = Adapters.FirstOrDefault(a => a.Id == _settings.Current.SelectedAdapterId);
            if (match is not null) SelectedAdapter = match;
        };
    }

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public ObservableCollection<DiscoveredDevice> Devices { get; } = [];
    public ICollectionView DevicesView { get; }

    [ObservableProperty] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _filterText = "";
    [ObservableProperty] private double _progress;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(ScanCommand), nameof(CancelCommand))] private bool _isScanning;
    [ObservableProperty] private string _statusText = "Press \"Scan network\" to find devices on your local network.";

    partial void OnFilterTextChanged(string value) => DevicesView.Refresh();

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
            var result = await _discovery.ScanSubnetAsync(SelectedAdapter, new Progress<double>(p => Progress = p), _cts.Token);
            Devices.Clear();
            foreach (var d in result) Devices.Add(d);
            StatusText = $"{result.Count(d => d.IsOnline)} device(s) online · last scan {DateTime.Now:HH:mm:ss}";
        }
        catch (OperationCanceledException) { StatusText = $"Scan cancelled · {Devices.Count} device(s) found so far."; }
        catch (Exception ex) { StatusText = $"Scan failed: {ex.Message}"; }
        finally
        {
            IsScanning = false;
            _cts.Dispose();
            _cts = null;
        }
    }

    [RelayCommand(CanExecute = nameof(IsScanning))]
    private void Cancel() => _cts?.Cancel();

    private void Upsert(DiscoveredDevice d)
    {
        int i = Devices.IndexOf(d);
        if (i >= 0) Devices[i] = d; // Replace notification refreshes the row
        else Devices.Add(d);
    }
}
