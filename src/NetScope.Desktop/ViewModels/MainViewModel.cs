using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using MaterialDesignThemes.Wpf;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed record NavItem(string Title, PackIconKind Icon, object Page);

public sealed partial class MainViewModel : ObservableObject
{
    private readonly ISettingsStore _settings;
    private readonly ThemeService _theme;

    public MainViewModel(ISettingsStore settings, ThemeService theme, OverviewViewModel overview, SettingsViewModel settingsPage, CompatibilityViewModel compat)
    {
        _settings = settings;
        _theme = theme;
        Compatibility = compat;
        _isExpert = settings.Current.Mode == UiMode.Expert;
        _isDark = settings.Current.Theme == AppTheme.Dark;

        NavItems =
        [
            new("Overview", PackIconKind.ViewDashboard, overview),
            new("Devices", PackIconKind.Devices, new ComingSoonViewModel("Devices", 4, "Lists every device seen on your network with its name, manufacturer, addresses and data usage.")),
            new("Live Packets", PackIconKind.FormatListBulleted, new ComingSoonViewModel("Live Packets", 3, "A live, filterable table of captured packets with a protocol tree and hex view.")),
            new("Connections", PackIconKind.TransitConnectionVariant, new ComingSoonViewModel("Connections", 5, "Active conversations between devices and remote servers, and whether they are encrypted.")),
            new("Traffic Analytics", PackIconKind.ChartLine, new ComingSoonViewModel("Traffic Analytics", 5, "Bandwidth over time, upload vs download, protocol mix and top talkers.")),
            new("Network Topology", PackIconKind.Graph, new ComingSoonViewModel("Network Topology", 9, "A map of your router, this computer and discovered devices, drawn only from observed traffic.")),
            new("Wi-Fi Analysis", PackIconKind.Wifi, new ComingSoonViewModel("Wi-Fi Analysis", 7, "802.11 frames, access points and signal levels — requires a monitor-mode capable adapter.")),
            new("Security Alerts", PackIconKind.ShieldAlert, new ComingSoonViewModel("Security Alerts", 9, "Explained alerts for new devices, duplicate IPs, traffic spikes and unusual activity.")),
            new("Capture Sessions", PackIconKind.History, new ComingSoonViewModel("Capture Sessions", 10, "History of past capture sessions with their scope and statistics.")),
            new("PCAP Explorer", PackIconKind.FolderOpen, new ComingSoonViewModel("PCAP Explorer", 3, "Open and analyse saved PCAP / PCAPNG files.")),
            new("Settings", PackIconKind.Cog, settingsPage),
        ];
        _selectedNav = NavItems[0];
    }

    public ObservableCollection<NavItem> NavItems { get; }
    public CompatibilityViewModel Compatibility { get; }

    [ObservableProperty] private NavItem _selectedNav;
    [ObservableProperty] private bool _isExpert;
    [ObservableProperty] private bool _isDark;

    // Phase 1: no capture provider is active yet, so visibility is honestly "None".
    [ObservableProperty] private VisibilityLevel _visibility = VisibilityLevel.None;
    public string VisibilityTitle => VisibilityInfo.Title(Visibility);
    public string VisibilityExplanation => VisibilityInfo.Explanation(Visibility);
    partial void OnVisibilityChanged(VisibilityLevel value)
    {
        OnPropertyChanged(nameof(VisibilityTitle));
        OnPropertyChanged(nameof(VisibilityExplanation));
    }

    public string ModeLabel => IsExpert ? "Expert mode" : "Simple mode";

    partial void OnIsExpertChanged(bool value)
    {
        _settings.Current.Mode = value ? UiMode.Expert : UiMode.Simple;
        _settings.Save();
        OnPropertyChanged(nameof(ModeLabel));
    }

    partial void OnIsDarkChanged(bool value)
    {
        _settings.Current.Theme = value ? AppTheme.Dark : AppTheme.Light;
        _settings.Save();
        _theme.Apply(_settings.Current.Theme);
    }

    [RelayCommand] private void ToggleMode() => IsExpert = !IsExpert;
}
