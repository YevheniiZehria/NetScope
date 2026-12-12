using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ISettingsStore _store;
    private readonly IOuiLookup _oui;
    private readonly ThemeService _theme;
    private readonly INetworkAdapterService _adapters;

    public SettingsViewModel(ISettingsStore store, CompatibilityViewModel compat, IOuiLookup oui, ThemeService theme, INetworkAdapterService adapters)
    {
        _store = store;
        _oui = oui;
        _theme = theme;
        _adapters = adapters;
        Compatibility = compat;
        Load();
        _store.Changed += (_, _) => { if (SelectedTheme != _store.Current.Theme) SelectedTheme = _store.Current.Theme; };
    }

    public CompatibilityViewModel Compatibility { get; }
    public string DataFolder => Infrastructure.AppPaths.Root;
    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public IReadOnlyList<AppTheme> Themes { get; } = Enum.GetValues<AppTheme>();

    [ObservableProperty] private int _packetBufferSize;
    [ObservableProperty] private int _snapLength;
    [ObservableProperty] private int _retentionDays;
    [ObservableProperty] private int _maxCaptureFileMb;
    [ObservableProperty] private int _maxStorageMb;
    [ObservableProperty] private string _status = "";

    [ObservableProperty] private NetworkAdapterInfo? _defaultAdapter;
    [ObservableProperty] private bool _promiscuous;
    [ObservableProperty] private string _defaultBpfFilter = "";
    [ObservableProperty] private bool _autoStartCapture;
    [ObservableProperty] private bool _recordToFile;
    [ObservableProperty] private bool _activeScanTcpProbe;
    [ObservableProperty] private string _tcpProbePorts = "";

    [ObservableProperty] private bool _ruleArpSpoof;
    [ObservableProperty] private bool _rulePortScan;
    [ObservableProperty] private bool _ruleNewDevice;
    [ObservableProperty] private bool _ruleCleartext;
    [ObservableProperty] private bool _ruleDnsTunnel;
    [ObservableProperty] private int _portScanThreshold;
    [ObservableProperty] private int _portScanWindowSeconds;
    [ObservableProperty] private int _synFloodThreshold;
    [ObservableProperty] private int _dnsLabelMaxLength;
    [ObservableProperty] private double _dnsEntropyThreshold;
    [ObservableProperty] private int _dnsTxtPerMinuteThreshold;

    [ObservableProperty] private AppTheme _selectedTheme;
    [ObservableProperty] private string _ouiStatus = "";
    [ObservableProperty] private bool _isUpdatingOui;

    partial void OnSelectedThemeChanged(AppTheme value)
    {
        _theme.Apply(value);
        if (_store.Current.Theme == value) return;
        _store.Current.Theme = value;
        _store.Save();
    }

    private void Load()
    {
        var s = _store.Current;
        PacketBufferSize = s.PacketBufferSize;
        SnapLength = s.SnapLength;
        RetentionDays = s.RetentionDays;
        MaxCaptureFileMb = (int)(s.MaxCaptureFileBytes / 1048576);
        MaxStorageMb = (int)(s.MaxStorageBytes / 1048576);
        Adapters.Clear();
        foreach (var a in _adapters.GetAdapters()) Adapters.Add(a);
        DefaultAdapter = Adapters.FirstOrDefault(a => a.Id == s.SelectedAdapterId);
        Promiscuous = s.Promiscuous;
        DefaultBpfFilter = s.DefaultBpfFilter;
        AutoStartCapture = s.AutoStartCapture;
        RecordToFile = s.RecordToFile;
        ActiveScanTcpProbe = s.ActiveScanTcpProbe;
        TcpProbePorts = string.Join(", ", s.TcpProbePorts);
        RuleArpSpoof = s.RuleArpSpoof;
        RulePortScan = s.RulePortScan;
        RuleNewDevice = s.RuleNewDevice;
        RuleCleartext = s.RuleCleartext;
        RuleDnsTunnel = s.RuleDnsTunnel;
        PortScanThreshold = s.PortScanThreshold;
        PortScanWindowSeconds = s.PortScanWindowSeconds;
        SynFloodThreshold = s.SynFloodThreshold;
        DnsLabelMaxLength = s.DnsLabelMaxLength;
        DnsEntropyThreshold = s.DnsEntropyThreshold;
        DnsTxtPerMinuteThreshold = s.DnsTxtPerMinuteThreshold;
        SelectedTheme = s.Theme;
        OuiStatus = $"{_oui.EntryCount:N0} vendors · {_oui.SourceDescription}";
    }

    [RelayCommand]
    private void Save()
    {
        var s = _store.Current;
        s.PacketBufferSize = Math.Clamp(PacketBufferSize, 1_000, 1_000_000);
        s.SnapLength = Math.Clamp(SnapLength, 64, 65535);
        s.RetentionDays = Math.Clamp(RetentionDays, 1, 365);
        s.MaxCaptureFileBytes = Math.Clamp(MaxCaptureFileMb, 1, 4096) * 1048576L;
        s.MaxStorageBytes = Math.Clamp(MaxStorageMb, 100, 1_000_000) * 1048576L;
        if (DefaultAdapter is not null) s.SelectedAdapterId = DefaultAdapter.Id;
        s.Promiscuous = Promiscuous;
        s.DefaultBpfFilter = DefaultBpfFilter.Trim();
        s.AutoStartCapture = AutoStartCapture;
        s.RecordToFile = RecordToFile;
        s.ActiveScanTcpProbe = ActiveScanTcpProbe;
        var ports = TcpProbePorts.Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries)
            .Select(p => int.TryParse(p, out int v) ? v : 0).Where(v => v is > 0 and < 65536).Distinct().Take(32).ToList();
        if (ports.Count > 0) s.TcpProbePorts = ports;
        s.RuleArpSpoof = RuleArpSpoof;
        s.RulePortScan = RulePortScan;
        s.RuleNewDevice = RuleNewDevice;
        s.RuleCleartext = RuleCleartext;
        s.RuleDnsTunnel = RuleDnsTunnel;
        s.PortScanThreshold = Math.Clamp(PortScanThreshold, 3, 10_000);
        s.PortScanWindowSeconds = Math.Clamp(PortScanWindowSeconds, 1, 3600);
        s.SynFloodThreshold = Math.Clamp(SynFloodThreshold, 10, 1_000_000);
        s.DnsLabelMaxLength = Math.Clamp(DnsLabelMaxLength, 16, 63);
        s.DnsEntropyThreshold = Math.Clamp(DnsEntropyThreshold, 2.0, 5.0);
        s.DnsTxtPerMinuteThreshold = Math.Clamp(DnsTxtPerMinuteThreshold, 1, 10_000);
        _store.Save();
        Load();
        Status = "Settings saved. Buffer size, snap length and promiscuous mode apply to the next capture.";
    }

    [RelayCommand]
    private void ResetOnboarding()
    {
        _store.Current.OnboardingCompleted = false;
        _store.Save();
        Status = "The welcome wizard will show on next launch.";
    }

    [RelayCommand]
    private async Task UpdateOuiAsync()
    {
        IsUpdatingOui = true;
        OuiStatus = $"Downloading the IEEE registry from {Infrastructure.OuiLookup.RegistryUrl}…";
        try
        {
            int n = await _oui.UpdateAsync();
            OuiStatus = $"{n:N0} vendors · {_oui.SourceDescription}";
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or InvalidDataException or UnauthorizedAccessException)
        {
            OuiStatus = $"Update failed: {ex.Message}. Still using {_oui.EntryCount:N0} vendors ({_oui.SourceDescription}).";
        }
        finally { IsUpdatingOui = false; }
    }
}
