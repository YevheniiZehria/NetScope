using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Last-resort mode (no Npcap, no administrator rights): no packets, but the socket table still drives Connections.</summary>
public sealed class ConnectionTableProvider(NetworkAdapterInfo adapter) : CaptureProviderBase
{
    public override string Name => "Connection monitor";
    public override string SourceDescription => $"Windows connection table ({adapter.Name})";
    public override CaptureCapabilities Capabilities => CaptureCapabilities.FlowStatisticsOnly;
    public override VisibilityLevel Visibility => VisibilityLevel.LocalComputerOnly;
    public override IReadOnlyList<string> Limitations =>
    [
        "No packet capture: Npcap is not installed and NetScope is not running as administrator.",
        "Only this computer's open connections and their processes are shown; no packets, protocols or byte counts.",
        "Install Npcap (or run as administrator) for full visibility.",
    ];

    public override Task StartAsync(string? bpfFilter, CancellationToken ct = default)
    {
        State = CaptureState.Running;
        return Task.CompletedTask;
    }

    public override Task StopAsync()
    {
        State = CaptureState.Stopped;
        return Task.CompletedTask;
    }
}
