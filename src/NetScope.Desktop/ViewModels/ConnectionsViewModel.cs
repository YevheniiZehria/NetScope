using System.Net;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.Domain;
using NetScope.PacketCapture;

namespace NetScope.Desktop.ViewModels;

public sealed partial class ConnectionsViewModel : ObservableObject, IActivatable
{
    private readonly IConnectionMonitor _monitor;
    private readonly IConnectionTable _table;
    private readonly IWhoisClient _whois;
    private readonly IExportService _export;
    private readonly IDialogService _dialogs;
    private readonly DispatcherTimer _timer;
    private IReadOnlyList<ConnectionRow> _all = [];
    private bool _refreshing;

    public ConnectionsViewModel(IConnectionMonitor monitor, IConnectionTable table, IWhoisClient whois, IExportService export, IDialogService dialogs)
    {
        _monitor = monitor;
        _table = table;
        _whois = whois;
        _export = export;
        _dialogs = dialogs;
        IsAdmin = CaptureProviderFactory.CheckAdministrator();
        _timer = new DispatcherTimer(TimeSpan.FromSeconds(2), DispatcherPriority.Background, async (_, _) => await RefreshAsync(), Dispatcher.CurrentDispatcher);
        _timer.Start();
    }

    public BulkObservableCollection<ConnectionRow> Rows { get; } = [];
    public bool IsAdmin { get; }

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private string _filterText = "";
    [ObservableProperty] private bool _showListening = true;
    [ObservableProperty] private bool _showUdp = true;
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(CloseConnectionCommand), nameof(WhoisCommand))] private ConnectionRow? _selected;
    [ObservableProperty] private string _whoisText = "";
    [ObservableProperty] private bool _isLookingUp;
    [ObservableProperty] private string _statusText = "";

    partial void OnIsActiveChanged(bool value) { if (value) _ = RefreshAsync(); }
    partial void OnFilterTextChanged(string value) => ApplyFilter();
    partial void OnShowListeningChanged(bool value) => ApplyFilter();
    partial void OnShowUdpChanged(bool value) => ApplyFilter();

    [RelayCommand]
    private async Task RefreshAsync()
    {
        if (!IsActive || _refreshing) return;
        _refreshing = true;
        try
        {
            _all = await Task.Run(_monitor.GetConnections);
            ApplyFilter();
        }
        finally { _refreshing = false; }
    }

    private void ApplyFilter()
    {
        string f = FilterText.Trim();
        var rows = _all.Where(r =>
            (ShowListening || r.Connection.State != TcpState.Listen && r.Connection.RemoteAddress is not null) &&
            (ShowUdp || r.Connection.Protocol == TransportProtocol.Tcp) &&
            (f.Length == 0 || r.Connection.ProcessName.Contains(f, StringComparison.OrdinalIgnoreCase) || r.Connection.LocalEndpoint.Contains(f)
             || r.Connection.RemoteEndpoint.Contains(f) || r.Connection.StateText.Contains(f, StringComparison.OrdinalIgnoreCase)
             || r.RemoteName?.Contains(f, StringComparison.OrdinalIgnoreCase) == true || r.Connection.ProcessId.ToString() == f))
            .OrderByDescending(r => r.BytesSent + r.BytesReceived).ThenBy(r => r.Connection.ProcessName).ToList();
        var key = Selected?.Connection;
        Rows.ReplaceAll(rows);
        if (key is not null) Selected = Rows.FirstOrDefault(r => r.Connection == key);
        int est = _all.Count(r => r.Connection.State == TcpState.Established);
        StatusText = $"{rows.Count} shown · {est} established TCP · {_all.Count(r => r.Connection.State == TcpState.Listen)} listening · {_all.Count(r => r.Connection.Protocol == TransportProtocol.Udp)} UDP · {_all.Select(r => r.Connection.ProcessId).Distinct().Count()} processes";
    }

    private bool CanClose() => IsAdmin && Selected is { Connection: { Protocol: TransportProtocol.Tcp, RemoteAddress: not null } c } && c.LocalAddress.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && c.State == TcpState.Established;

    [RelayCommand(CanExecute = nameof(CanClose))]
    private async Task CloseConnectionAsync()
    {
        if (Selected is not { } r) return;
        var c = r.Connection;
        if (!_dialogs.Confirm("Close connection", $"Close the connection {c.LocalEndpoint} → {c.RemoteEndpoint} of {c.ProcessName} (PID {c.ProcessId})?")) return;
        if (_table.TryClose(c, out var error)) StatusText = $"Closed {c.LocalEndpoint} → {c.RemoteEndpoint}.";
        else _dialogs.Error("Could not close the connection", error ?? "Unknown error.");
        await RefreshAsync();
    }

    private bool CanWhois() => Selected?.Connection.RemoteAddress is { } a && !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any) && !IsLookingUp;

    [RelayCommand(CanExecute = nameof(CanWhois))]
    private async Task WhoisAsync()
    {
        if (Selected?.Connection.RemoteAddress is not { } ip) return;
        IsLookingUp = true;
        WhoisText = $"Looking up {ip} at rdap.org (this sends the address to the public RDAP service)…";
        try { WhoisText = $"{ip}{(Selected?.RemoteName is { } n ? $" ({n})" : "")}\n\n" + await _whois.LookupAsync(ip); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException) { WhoisText = $"Lookup failed: {ex.Message}"; }
        finally
        {
            IsLookingUp = false;
            WhoisCommand.NotifyCanExecuteChanged();
        }
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        var path = _dialogs.SaveFile("Export connections", FileFilters.CsvJson, $"netscope-connections-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        if (path is null) return;
        var rows = Rows.ToList();
        try
        {
            if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                await _export.ExportJsonAsync(path, rows.Select(r => new
                {
                    Protocol = r.Connection.Protocol.ToString(), r.Connection.LocalEndpoint, r.Connection.RemoteEndpoint, State = r.Connection.StateText,
                    r.Connection.ProcessId, r.Connection.ProcessName, r.Connection.ProcessPath, r.BytesSent, r.BytesReceived, r.RemoteName,
                }));
            else
                await _export.ExportCsvAsync(path, rows,
                [
                    new("Protocol", r => r.Connection.Protocol), new("Local", r => r.Connection.LocalEndpoint), new("Remote", r => r.Connection.RemoteEndpoint),
                    new("Remote name", r => r.RemoteName), new("State", r => r.Connection.StateText), new("PID", r => r.Connection.ProcessId),
                    new("Process", r => r.Connection.ProcessName), new("Path", r => r.Connection.ProcessPath), new("Bytes sent", r => r.BytesSent),
                    new("Bytes received", r => r.BytesReceived),
                ]);
            StatusText = $"Exported {rows.Count} connection(s).";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _dialogs.Error("Export failed", ex.Message); }
    }
}
