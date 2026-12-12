using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed record SourceAvailability(string Name, bool Available, string Explanation);

public sealed partial class OnboardingViewModel(ISettingsStore settings, INetworkAdapterService adapters, CompatibilityViewModel compat) : ObservableObject
{
    public const int StepCount = 7;
    public static readonly string[] StepTitles =
    [
        "Welcome to NetScope",
        "What is network monitoring?",
        "Your network connections",
        "Checking capture tools",
        "What NetScope can see",
        "Ready to explore",
        "You're all set",
    ];

    public CompatibilityViewModel Compatibility { get; } = compat;
    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public ObservableCollection<SourceAvailability> Sources { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Title), nameof(StepText), nameof(IsFirst), nameof(IsLast), nameof(NextLabel))]
    private int _step;

    public string Title => StepTitles[Step];
    public string StepText => $"Step {Step + 1} of {StepCount}";
    public bool IsFirst => Step == 0;
    public bool IsLast => Step == StepCount - 1;
    public string NextLabel => IsLast ? "Open dashboard" : "Next";

    public event EventHandler? Finished;

    private bool _subscribed;

    partial void OnStepChanged(int value)
    {
        if (!_subscribed)
        {
            // The check started on step 3 may still be running; refresh the summary when it completes.
            _subscribed = true;
            Compatibility.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(CompatibilityViewModel.Report) && Step == 4) BuildSources();
            };
        }
        if (value == 2 && Adapters.Count == 0)
            foreach (var a in adapters.GetAdapters().Where(a => a.IsUp)) Adapters.Add(a);
        if (value == 3 && Compatibility.Report is null)
            _ = Compatibility.RunCommand.ExecuteAsync(null);
        if (value == 4) BuildSources();
    }

    private void BuildSources()
    {
        Sources.Clear();
        var r = Compatibility.Report;
        bool Ok(string name) => r?.Checks.Any(c => c.Name == name && c.Status == CheckStatus.Ok) == true;

        Sources.Add(new("This computer's traffic", r?.CanCaptureLocally == true,
            r?.CanCaptureLocally == true
                ? "Available. NetScope can see everything this PC sends and receives, plus announcements other devices broadcast."
                : "Not available until Npcap is installed and running."));
        Sources.Add(new("Devices on your Wi-Fi (list only)", true,
            "Available. Devices that talk on your network appear in Windows' neighbour table and in broadcast traffic. Their private traffic is not visible from this PC over Wi-Fi."));
        Sources.Add(new("Devices joined to this PC's hotspot", Ok(CheckNames.Hotspot),
            Ok(CheckNames.Hotspot)
                ? "Hotspot is active: traffic of devices connected to it passes through this PC."
                : "Turn on Mobile Hotspot to see full traffic of devices that connect to this PC."));
        Sources.Add(new("Raw Wi-Fi frames (monitor mode)", Ok(CheckNames.MonitorMode),
            Ok(CheckNames.MonitorMode)
                ? "Your adapter reports monitor mode. Encrypted Wi-Fi data still stays encrypted."
                : "Needs a compatible Wi-Fi adapter and Npcap raw 802.11 support."));
        Sources.Add(new("Your router", false,
            "Optional. If your router supports packet capture over SSH (e.g. OpenWrt) or flow export, you can connect it later in Settings."));
        Sources.Add(new("Saved capture files", true, "Always available: open PCAP / PCAPNG files from Wireshark or other tools."));
    }

    [RelayCommand]
    private void Next()
    {
        if (IsLast)
        {
            settings.Current.OnboardingCompleted = true;
            settings.Save();
            Finished?.Invoke(this, EventArgs.Empty);
            return;
        }
        Step++;
    }

    [RelayCommand] private void Back() { if (Step > 0) Step--; }
}
