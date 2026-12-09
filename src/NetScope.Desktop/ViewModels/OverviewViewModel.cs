using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class OverviewViewModel : ObservableObject
{
    private readonly INetworkAdapterService _adapters;
    private readonly ISettingsStore _settings;

    public OverviewViewModel(INetworkAdapterService adapters, ISettingsStore settings, CompatibilityViewModel compat)
    {
        _adapters = adapters;
        _settings = settings;
        Compatibility = compat;
        Refresh();
    }

    public CompatibilityViewModel Compatibility { get; }
    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];

    [ObservableProperty] private NetworkAdapterInfo? _selectedAdapter;
    [ObservableProperty] private string _connectionSummary = "";

    partial void OnSelectedAdapterChanged(NetworkAdapterInfo? value)
    {
        if (value is null) return;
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
}
