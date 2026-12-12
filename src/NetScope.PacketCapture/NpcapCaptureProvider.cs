using NetScope.Application;
using NetScope.Domain;
using SharpPcap;
using SharpPcap.LibPcap;

namespace NetScope.PacketCapture;

/// <summary>Full capture through Npcap (SharpPcap), with BPF filters and optional promiscuous mode.</summary>
public sealed class NpcapCaptureProvider(NetworkAdapterInfo adapter, AppSettings settings) : CaptureProviderBase
{
    private LibPcapLiveDevice? _device;

    public override string Name => "Npcap";
    public override string SourceDescription => $"{adapter.Name} ({adapter.Description})";
    public override CaptureCapabilities Capabilities =>
        CaptureCapabilities.LiveCapture | CaptureCapabilities.BpfFilter | CaptureCapabilities.PauseResume
        | (settings.Promiscuous && !adapter.IsWireless ? CaptureCapabilities.OtherDevicesUnicast : CaptureCapabilities.None);

    public override VisibilityLevel Visibility => settings.Promiscuous && !adapter.IsWireless ? VisibilityLevel.PartialNetwork : VisibilityLevel.LocalComputerOnly;

    public override IReadOnlyList<string> Limitations => adapter.IsWireless
        ? ["On Wi-Fi only this computer's traffic and broadcast/multicast from other devices are visible."]
        : settings.Promiscuous ? ["Other devices' unicast traffic is only visible on a hub, mirror port or shared segment."] : ["Promiscuous mode is off: only this computer's traffic and broadcasts are captured."];

    public override CaptureStatistics Statistics
    {
        get
        {
            var b = base.Statistics;
            try
            {
                if (_device?.Opened == true && _device.Statistics is { } s)
                    return b with { Dropped = s.DroppedPackets, InterfaceDropped = s.InterfaceDroppedPackets };
            }
            catch (PcapException) { /* device closing */ }
            return b;
        }
    }

    /// <summary>True when wpcap.dll loads and lists at least one device.</summary>
    public static bool IsAvailable()
    {
        try { return LibPcapLiveDeviceList.Instance.Count > 0; }
        catch (Exception ex) when (ex is DllNotFoundException or PcapException or TypeInitializationException or BadImageFormatException) { return false; }
    }

    public static LibPcapLiveDevice? FindDevice(NetworkAdapterInfo adapter)
    {
        try
        {
            return LibPcapLiveDeviceList.Instance.FirstOrDefault(d => d.Name.Contains(adapter.Id, StringComparison.OrdinalIgnoreCase));
        }
        catch (Exception ex) when (ex is DllNotFoundException or PcapException or TypeInitializationException) { return null; }
    }

    public override Task StartAsync(string? bpfFilter, CancellationToken ct = default)
    {
        State = CaptureState.Starting;
        try
        {
            _device = FindDevice(adapter) ?? throw new InvalidOperationException($"Npcap does not list adapter \"{adapter.Name}\".");
            _device.Open(new DeviceConfiguration
            {
                Mode = settings.Promiscuous ? DeviceModes.Promiscuous : DeviceModes.None,
                Snaplen = Math.Clamp(settings.SnapLength, 64, 65535),
                ReadTimeout = 100,
                BufferSize = 8 * 1024 * 1024,
            });
            if (!string.IsNullOrWhiteSpace(bpfFilter)) _device.Filter = bpfFilter.Trim();
            _device.OnPacketArrival += OnArrival;
            _device.StartCapture();
            State = CaptureState.Running;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            CloseDevice();
            State = CaptureState.Faulted;
            throw new InvalidOperationException($"Npcap capture failed: {ex.Message}", ex);
        }
        return Task.CompletedTask;
    }

    private void OnArrival(object sender, SharpPcap.PacketCapture e)
    {
        var raw = e.GetPacket();
        Emit(new RawFrame(raw.Timeval.Date.ToUniversalTime(), (int)raw.LinkLayerType, raw.Data, raw.PacketLength, adapter.Name));
    }

    public override Task StopAsync()
    {
        State = CaptureState.Stopping;
        CloseDevice();
        State = CaptureState.Stopped;
        return Task.CompletedTask;
    }

    private void CloseDevice()
    {
        if (_device is null) return;
        try
        {
            _device.OnPacketArrival -= OnArrival;
            if (_device.Started) _device.StopCapture();
            _device.Close();
        }
        catch (PcapException) { /* already closed */ }
        _device = null;
    }

    /// <summary>Validates a BPF expression without starting a capture. Returns null when valid.</summary>
    public static string? ValidateFilter(NetworkAdapterInfo adapter, string filter)
    {
        if (string.IsNullOrWhiteSpace(filter)) return null;
        var dev = FindDevice(adapter);
        if (dev is null) return null;
        return PcapDevice.CheckFilter(filter, out string? error) ? null : error ?? "Invalid filter.";
    }
}
