using System.ComponentModel;
using System.Windows.Data;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.Domain;

namespace NetScope.Desktop.ViewModels;

public sealed partial class SecurityViewModel : ObservableObject
{
    private readonly ISecurityEngine _engine;
    private readonly IExportService _export;
    private readonly IDialogService _dialogs;
    private int _pending = 1;

    public SecurityViewModel(ISecurityEngine engine, IExportService export, IDialogService dialogs)
    {
        _engine = engine;
        _export = export;
        _dialogs = dialogs;
        AlertsView = CollectionViewSource.GetDefaultView(Alerts);
        AlertsView.Filter = o => o is SecurityAlert a && a.Severity >= MinSeverity && (ShowAcknowledged || !a.IsAcknowledged)
                                 && (string.IsNullOrWhiteSpace(FilterText) || a.Title.Contains(FilterText, StringComparison.OrdinalIgnoreCase)
                                     || a.Description.Contains(FilterText, StringComparison.OrdinalIgnoreCase) || a.SourceIp?.Contains(FilterText) == true);
        _engine.AlertRaised += (_, _) => Interlocked.Exchange(ref _pending, 1);
        var timer = new DispatcherTimer(TimeSpan.FromMilliseconds(500), DispatcherPriority.Background, (_, _) => Sync(), Dispatcher.CurrentDispatcher);
        timer.Start();
        Sync();
    }

    public BulkObservableCollection<SecurityAlert> Alerts { get; } = [];
    public ICollectionView AlertsView { get; }
    public IReadOnlyList<Severity> Severities { get; } = Enum.GetValues<Severity>();

    /// <summary>Raised when the user opens an evidence packet.</summary>
    public event EventHandler<long>? EvidenceRequested;

    [ObservableProperty] private Severity _minSeverity = Severity.Informational;
    [ObservableProperty] private bool _showAcknowledged = true;
    [ObservableProperty] private string _filterText = "";
    [ObservableProperty, NotifyCanExecuteChangedFor(nameof(AcknowledgeCommand), nameof(DismissCommand))] private SecurityAlert? _selected;
    [ObservableProperty] private string _countsText = "";

    partial void OnMinSeverityChanged(Severity value) => AlertsView.Refresh();
    partial void OnShowAcknowledgedChanged(bool value) => AlertsView.Refresh();
    partial void OnFilterTextChanged(string value) => AlertsView.Refresh();

    private void Sync()
    {
        if (Interlocked.Exchange(ref _pending, 0) == 0) return;
        var sel = Selected?.Id;
        Alerts.ReplaceAll(_engine.Alerts);
        if (sel is not null) Selected = Alerts.FirstOrDefault(a => a.Id == sel);
        var open = Alerts.Where(a => !a.IsAcknowledged).ToList();
        CountsText = Alerts.Count == 0
            ? "No alerts. NetScope analyses traffic while a capture is running and reports suspicious activity here."
            : $"{open.Count} open of {Alerts.Count} · critical {open.Count(a => a.Severity == Severity.Critical)} · high {open.Count(a => a.Severity == Severity.High)} · medium {open.Count(a => a.Severity == Severity.Medium)} · low/info {open.Count(a => a.Severity <= Severity.Low)}";
    }

    private bool HasSelection() => Selected is not null;

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private void Acknowledge()
    {
        if (Selected is null) return;
        _engine.Acknowledge(Selected.Id);
        _pending = 1;
        Sync();
    }

    [RelayCommand]
    private void AcknowledgeAll()
    {
        foreach (var a in Alerts.Where(a => !a.IsAcknowledged).ToList()) _engine.Acknowledge(a.Id);
        _pending = 1;
        Sync();
    }

    [RelayCommand(CanExecute = nameof(HasSelection))]
    private void Dismiss()
    {
        if (Selected is null) return;
        _engine.Dismiss(Selected.Id);
        Selected = null;
        _pending = 1;
        Sync();
    }

    [RelayCommand]
    private void OpenEvidence(long number) => EvidenceRequested?.Invoke(this, number);

    [RelayCommand]
    private async Task ExportAsync()
    {
        var path = _dialogs.SaveFile("Export security alerts", FileFilters.CsvJson, $"netscope-alerts-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        if (path is null) return;
        var rows = AlertsView.Cast<SecurityAlert>().ToList();
        try
        {
            if (path.EndsWith(".json", StringComparison.OrdinalIgnoreCase)) await _export.ExportJsonAsync(path, rows);
            else
                await _export.ExportCsvAsync(path, rows,
                [
                    new("Time", a => a.Timestamp), new("Severity", a => a.SeverityText), new("Rule", a => a.RuleId), new("Title", a => a.Title),
                    new("Source IP", a => a.SourceIp), new("Source MAC", a => a.SourceMac), new("Acknowledged", a => a.IsAcknowledged),
                    new("Description", a => a.Description), new("Evidence packets", a => string.Join(' ', a.EvidencePackets)),
                ]);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _dialogs.Error("Export failed", ex.Message); }
    }
}
