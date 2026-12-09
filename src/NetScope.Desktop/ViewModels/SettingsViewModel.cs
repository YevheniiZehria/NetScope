using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;

namespace NetScope.Desktop.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly ISettingsStore _store;

    public SettingsViewModel(ISettingsStore store, CompatibilityViewModel compat)
    {
        _store = store;
        Compatibility = compat;
        Load();
    }

    public CompatibilityViewModel Compatibility { get; }
    public string DataFolder => Infrastructure.AppPaths.Root;

    [ObservableProperty] private int _packetBufferSize;
    [ObservableProperty] private int _snapLength;
    [ObservableProperty] private int _retentionDays;
    [ObservableProperty] private int _maxCaptureFileMb;
    [ObservableProperty] private int _maxStorageMb;
    [ObservableProperty] private string _status = "";

    private void Load()
    {
        var s = _store.Current;
        PacketBufferSize = s.PacketBufferSize;
        SnapLength = s.SnapLength;
        RetentionDays = s.RetentionDays;
        MaxCaptureFileMb = (int)(s.MaxCaptureFileBytes / 1048576);
        MaxStorageMb = (int)(s.MaxStorageBytes / 1048576);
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
        _store.Save();
        Load();
        Status = "Settings saved.";
    }

    [RelayCommand]
    private void ResetOnboarding()
    {
        _store.Current.OnboardingCompleted = false;
        _store.Save();
        Status = "The welcome wizard will show on next launch.";
    }
}
