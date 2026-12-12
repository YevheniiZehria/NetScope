using System.Net;
using System.Net.Sockets;
using NetScope.Application;
using NetScope.Domain;

namespace NetScope.PacketCapture;

/// <summary>Fallback without Npcap: a raw IPv4 socket in SIO_RCVALL mode (administrator only). Frames are raw IP (link type 101).</summary>
public sealed class RawSocketCaptureProvider(NetworkAdapterInfo adapter) : CaptureProviderBase
{
    private Socket? _socket;
    private CancellationTokenSource? _cts;
    private Task? _loop;

    public override string Name => "Raw socket";
    public override string SourceDescription => $"{adapter.Name} ({adapter.IPv4Addresses.FirstOrDefault()})";
    public override CaptureCapabilities Capabilities => CaptureCapabilities.LiveCapture | CaptureCapabilities.PauseResume;
    public override VisibilityLevel Visibility => VisibilityLevel.LocalComputerOnly;
    public override IReadOnlyList<string> Limitations =>
    [
        "Npcap is not available: using a Windows raw socket.",
        "Only IPv4 traffic of this computer is visible; no Ethernet/ARP layer, no IPv6.",
        "BPF capture filters are not supported; use the display filter instead.",
    ];

    public override Task StartAsync(string? bpfFilter, CancellationToken ct = default)
    {
        State = CaptureState.Starting;
        try
        {
            var ip = IPAddress.Parse(adapter.IPv4Addresses.FirstOrDefault() ?? throw new InvalidOperationException("The adapter has no IPv4 address."));
            _socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.IP) { ReceiveBufferSize = 4 * 1024 * 1024 };
            _socket.Bind(new IPEndPoint(ip, 0));
            _socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.HeaderIncluded, true);
            _socket.IOControl(IOControlCode.ReceiveAll, BitConverter.GetBytes(1), new byte[4]);
            _cts = new CancellationTokenSource();
            _loop = Task.Run(() => ReceiveLoop(_socket, _cts.Token));
            State = CaptureState.Running;
        }
        catch (Exception ex) when (ex is SocketException or InvalidOperationException or FormatException)
        {
            LastError = ex.Message;
            _socket?.Dispose();
            _socket = null;
            State = CaptureState.Faulted;
            throw new InvalidOperationException($"Raw socket capture failed: {ex.Message}", ex);
        }
        return Task.CompletedTask;
    }

    private async Task ReceiveLoop(Socket s, CancellationToken ct)
    {
        var buf = new byte[65535];
        while (!ct.IsCancellationRequested)
        {
            int n;
            try { n = await s.ReceiveAsync(buf, SocketFlags.None, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException ex)
            {
                LastError = ex.Message;
                State = CaptureState.Faulted;
                break;
            }
            if (n > 0) Emit(new RawFrame(DateTime.UtcNow, PcapFileService.LinkTypeRawIp, buf.AsSpan(0, n).ToArray(), n, adapter.Name));
        }
    }

    public override async Task StopAsync()
    {
        State = CaptureState.Stopping;
        _cts?.Cancel();
        _socket?.Dispose();
        if (_loop is not null) await _loop.ConfigureAwait(false);
        _cts?.Dispose();
        _cts = null;
        _socket = null;
        _loop = null;
        State = CaptureState.Stopped;
    }
}
