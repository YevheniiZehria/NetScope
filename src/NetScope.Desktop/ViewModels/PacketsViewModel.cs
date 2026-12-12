using System.Collections.ObjectModel;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.Domain;
using NetScope.Infrastructure;
using NetScope.Protocols;

namespace NetScope.Desktop.ViewModels;

public sealed partial class PacketsViewModel : ObservableObject, IActivatable
{
    private const int MaxPerTick = 20_000;
    private readonly IPacketStore _store;
    private readonly IPacketDecoder _decoder;
    private readonly IPcapFileService _files;
    private readonly ICaptureSessionRepository _sessions;
    private readonly IDialogService _dialogs;
    private readonly DispatcherTimer _timer;
    private long _lastNumber;
    private DisplayFilter _filter = DisplayFilter.Empty;

    public PacketsViewModel(IPacketStore store, IPacketDecoder decoder, IPcapFileService files, ICaptureSessionRepository sessions,
        IDialogService dialogs, CaptureControlViewModel capture)
    {
        _store = store;
        _decoder = decoder;
        _files = files;
        _sessions = sessions;
        _dialogs = dialogs;
        Capture = capture;
        _timer = new DispatcherTimer(TimeSpan.FromMilliseconds(200), DispatcherPriority.Background, (_, _) => Pull(), Dispatcher.CurrentDispatcher);
        _timer.Start();
    }

    public CaptureControlViewModel Capture { get; }
    public BulkObservableCollection<PacketRecord> Packets { get; } = [];
    public ObservableCollection<ProtocolLayerNode> Tree { get; } = [];
    public ObservableCollection<CaptureSession> RecentSessions { get; } = [];

    /// <summary>Raised after rows were appended so the view can auto-scroll.</summary>
    public event EventHandler? RowsAppended;
    /// <summary>Raised when a packet should be scrolled into view (evidence navigation).</summary>
    public event EventHandler<PacketRecord>? ScrollRequested;

    [ObservableProperty] private bool _isActive;
    [ObservableProperty] private bool _autoScroll = true;
    [ObservableProperty] private string _displayFilterText = "";
    [ObservableProperty] private PacketRecord? _selectedPacket;
    [ObservableProperty] private byte[]? _hexData;
    [ObservableProperty] private int _hexSelectionStart = -1;
    [ObservableProperty] private int _hexSelectionLength;
    [ObservableProperty] private int _hexClickedOffset = -1;
    [ObservableProperty] private object? _selectedTreeItem;
    [ObservableProperty] private string _selectionText = "";
    [ObservableProperty] private string _countText = "No packets";
    [ObservableProperty] private bool _showSessions;

    partial void OnIsActiveChanged(bool value)
    {
        if (value) Pull();
    }

    partial void OnDisplayFilterTextChanged(string value) => ApplyFilter();

    [RelayCommand]
    private void ApplyFilter()
    {
        _filter = new DisplayFilter(DisplayFilterText);
        var all = _store.Snapshot();
        Packets.ReplaceAll(_filter.IsEmpty ? all : all.Where(_filter.Matches));
        _lastNumber = all.Count > 0 ? all[^1].Number : 0;
        UpdateCount();
    }

    [RelayCommand]
    private void ClearFilter() => DisplayFilterText = "";

    partial void OnSelectedPacketChanged(PacketRecord? value)
    {
        Tree.Clear();
        HexSelectionStart = -1;
        HexSelectionLength = 0;
        SelectionText = "";
        if (value is null) { HexData = null; return; }
        Tree.Add(_decoder.BuildTree(value));
        HexData = value.Data;
    }

    partial void OnSelectedTreeItemChanged(object? value)
    {
        switch (value)
        {
            case ProtocolField f:
                HexSelectionStart = f.Length > 0 ? f.Offset : -1;
                HexSelectionLength = f.Length;
                SelectionText = $"{f.Name}: {f.Value}  (bytes {f.Offset}–{f.Offset + Math.Max(f.Length, 1) - 1})";
                break;
            case ProtocolLayerNode n:
                HexSelectionStart = n.Length > 0 ? n.Offset : -1;
                HexSelectionLength = n.Length;
                SelectionText = $"{n.Name}  ({n.Length} bytes at offset {n.Offset})";
                break;
        }
    }

    partial void OnHexClickedOffsetChanged(int value)
    {
        if (value < 0 || Tree.Count == 0) return;
        // Deepest field covering the clicked byte.
        ProtocolField? best = null;
        void Walk(ProtocolLayerNode n)
        {
            foreach (var f in n.Fields)
                if (f.Length > 0 && value >= f.Offset && value < f.Offset + f.Length && (best is null || f.Length <= best.Length)) best = f;
            foreach (var c in n.Children) Walk(c);
        }
        Walk(Tree[0]);
        if (best is not null) SelectedTreeItem = best;
        else { HexSelectionStart = value; HexSelectionLength = 1; SelectionText = $"Byte {value}: 0x{HexData![value]:X2}"; }
    }

    /// <summary>Selects a packet by number (from a security alert's evidence).</summary>
    public bool GoTo(long number)
    {
        if (!_store.TryGet(number, out var p) || p is null) return false;
        if (!_filter.IsEmpty && !_filter.Matches(p)) DisplayFilterText = "";
        Pull();
        AutoScroll = false;
        var row = Packets.FirstOrDefault(x => x.Number == number) ?? p;
        SelectedPacket = row;
        ScrollRequested?.Invoke(this, row);
        return true;
    }

    [RelayCommand]
    private void Clear()
    {
        Packets.ReplaceAll([]);
        _lastNumber = _store.LastNumber;
        SelectedPacket = null;
        UpdateCount();
    }

    [RelayCommand]
    private void Save()
    {
        var path = _dialogs.SaveFile("Save packets", FileFilters.PcapSave, $"netscope-{DateTime.Now:yyyyMMdd-HHmmss}.pcap");
        if (path is null) return;
        try
        {
            var rows = _filter.IsEmpty ? _store.Snapshot() : Packets.ToList();
            int n = _files.Save(path, rows);
            CountText = $"Saved {n:N0} packet(s) to {Path.GetFileName(path)}";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _dialogs.Error("Save failed", ex.Message); }
    }

    [RelayCommand]
    private async Task LoadSessionsAsync()
    {
        ShowSessions = true;
        RecentSessions.Clear();
        try
        {
            foreach (var s in await _sessions.GetRecentAsync(50)) RecentSessions.Add(s);
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException) { CountText = $"Session history unavailable: {ex.Message}"; }
        // Capture files not tied to a stored session (e.g. copied into the folder).
        if (Directory.Exists(AppPaths.Captures))
            foreach (var f in new DirectoryInfo(AppPaths.Captures).GetFiles("*.pcap*").OrderByDescending(f => f.LastWriteTime).Take(50))
                if (RecentSessions.All(s => !string.Equals(s.FilePath, f.FullName, StringComparison.OrdinalIgnoreCase)))
                    RecentSessions.Add(new CaptureSession(Guid.Empty, f.LastWriteTime, f.LastWriteTime, "File", f.Name, f.FullName, 0, f.Length));
    }

    [RelayCommand]
    private async Task OpenSessionAsync(CaptureSession? s)
    {
        if (s?.FilePath is not { } path || !File.Exists(path))
        {
            _dialogs.Error("Capture not available", "This session was not recorded to a file, or the file was deleted.");
            return;
        }
        ShowSessions = false;
        await Capture.OpenPathAsync(path);
    }

    private void Pull()
    {
        if (_store.LastNumber < _lastNumber) // new capture started: numbering restarted
        {
            Packets.ReplaceAll([]);
            _lastNumber = 0;
            SelectedPacket = null;
        }
        if (!IsActive) { UpdateCount(); return; }
        var batch = _store.GetAfter(_lastNumber, MaxPerTick);
        if (batch.Count == 0) return;
        _lastNumber = batch[^1].Number;
        var rows = _filter.IsEmpty ? batch : batch.Where(_filter.Matches).ToList();
        Packets.AddRange(rows);
        int over = Packets.Count - _store.Capacity;
        if (over > _store.Capacity / 10) Packets.RemoveFirst(over);
        UpdateCount();
        if (AutoScroll && rows.Count > 0) RowsAppended?.Invoke(this, EventArgs.Empty);
    }

    private void UpdateCount() =>
        CountText = _filter.IsEmpty
            ? $"{Packets.Count:N0} packets shown · {_store.Count:N0} in buffer (max {_store.Capacity:N0})"
            : $"{Packets.Count:N0} of {_store.Count:N0} packets match \"{_filter.Expression}\"";
}
