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
    private readonly NavItem _packetsNav;
    private readonly PacketsViewModel _packets;

    public MainViewModel(ISettingsStore settings, ThemeService theme, CompatibilityViewModel compat, CaptureControlViewModel capture,
        OverviewViewModel overview, DevicesViewModel devices, PacketsViewModel packets, ConnectionsViewModel connections,
        AnalyticsViewModel analytics, SecurityViewModel security, SettingsViewModel settingsPage)
    {
        _settings = settings;
        _theme = theme;
        _packets = packets;
        Compatibility = compat;
        Capture = capture;
        _isExpert = settings.Current.Mode == UiMode.Expert;
        _isDark = settings.Current.Theme == AppTheme.Dark;
        _packetsNav = new("Live Packets", PackIconKind.FormatListBulleted, packets);

        NavItems =
        [
            new("Overview", PackIconKind.ViewDashboard, overview),
            new("Devices & Map", PackIconKind.Devices, devices),
            _packetsNav,
            new("Connections", PackIconKind.TransitConnectionVariant, connections),
            new("Traffic Analytics", PackIconKind.ChartLine, analytics),
            new("Security Alerts", PackIconKind.ShieldAlert, security),
            new("Settings", PackIconKind.Cog, settingsPage),
        ];
        _selectedNav = NavItems[0];
        security.EvidenceRequested += (_, n) => ShowPacket(n);
        capture.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(CaptureControlViewModel.Visibility) or nameof(CaptureControlViewModel.Limitations)) RaiseCoverage();
        };
        compat.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName != nameof(CompatibilityViewModel.Report)) return;
            capture.RefreshReadiness();
            RaiseCoverage();
        };
        settings.Changed += (_, _) =>
        {
            if (IsDark != (settings.Current.Theme == AppTheme.Dark)) IsDark = settings.Current.Theme == AppTheme.Dark;
        };
        UpdateActive(null, _selectedNav);
    }

    public ObservableCollection<NavItem> NavItems { get; }
    public CompatibilityViewModel Compatibility { get; }
    public CaptureControlViewModel Capture { get; }

    [ObservableProperty] private NavItem _selectedNav;
    [ObservableProperty] private bool _isExpert;
    [ObservableProperty] private bool _isDark;
    [ObservableProperty] private string? _notice;

    public VisibilityLevel Visibility => Capture.Visibility;
    public string VisibilityTitle => VisibilityInfo.Title(Visibility);
    public string VisibilityExplanation => Visibility == VisibilityLevel.None ? $"{VisibilityInfo.Explanation(Visibility)} {Capture.ReadinessText}" : VisibilityInfo.Explanation(Visibility);
    public string CoverageLimitations => Capture.Limitations;

    private void RaiseCoverage()
    {
        OnPropertyChanged(nameof(Visibility));
        OnPropertyChanged(nameof(VisibilityTitle));
        OnPropertyChanged(nameof(VisibilityExplanation));
        OnPropertyChanged(nameof(CoverageLimitations));
    }

    public string ModeLabel => IsExpert ? "Expert mode" : "Simple mode";

    partial void OnSelectedNavChanged(NavItem? oldValue, NavItem newValue) => UpdateActive(oldValue, newValue);

    private static void UpdateActive(NavItem? oldValue, NavItem? newValue)
    {
        if (oldValue?.Page is IActivatable o) o.IsActive = false;
        if (newValue?.Page is IActivatable n) n.IsActive = true;
    }

    private void ShowPacket(long number)
    {
        SelectedNav = _packetsNav;
        Notice = _packets.GoTo(number) ? null : $"Packet {number} is no longer in the in-memory buffer.";
    }

    [RelayCommand] private void DismissNotice() => Notice = null;

    partial void OnIsExpertChanged(bool value)
    {
        _settings.Current.Mode = value ? UiMode.Expert : UiMode.Simple;
        _settings.Save();
        OnPropertyChanged(nameof(ModeLabel));
    }

    partial void OnIsDarkChanged(bool value)
    {
        var theme = value ? AppTheme.Dark : AppTheme.Light;
        if (_settings.Current.Theme != theme)
        {
            _settings.Current.Theme = theme;
            _settings.Save();
        }
        _theme.Apply(theme);
    }

    [RelayCommand] private void ToggleMode() => IsExpert = !IsExpert;
}
