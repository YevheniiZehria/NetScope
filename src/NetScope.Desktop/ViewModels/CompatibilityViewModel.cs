using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetScope.Application;
using NetScope.Domain;
using Serilog;

namespace NetScope.Desktop.ViewModels;

public sealed partial class CompatibilityViewModel(ISystemDiagnostics diagnostics) : ObservableObject
{
    public ObservableCollection<CompatibilityCheck> Checks { get; } = [];

    [ObservableProperty] private bool _isRunning;
    [ObservableProperty] private CompatibilityReport? _report;
    [ObservableProperty] private string _summary = "Compatibility check has not run yet.";

    [RelayCommand]
    private async Task RunAsync()
    {
        if (IsRunning) return;
        IsRunning = true;
        try
        {
            var r = await diagnostics.RunAsync();
            Report = r;
            Checks.Clear();
            foreach (var c in r.Checks) Checks.Add(c);
            int bad = r.Checks.Count(c => c.Status == CheckStatus.Unavailable);
            int warn = r.Checks.Count(c => c.Status == CheckStatus.Warning);
            Summary = r.CanCaptureLocally
                ? $"Ready to capture this computer's traffic. {warn} warning(s), {bad} unavailable feature(s)."
                : "Live capture is not possible yet — see the items marked in red.";
            Log.Information("Compatibility report:\n{Report}", r.ToText());
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Compatibility check failed");
            Summary = $"Compatibility check failed: {ex.Message}";
        }
        finally { IsRunning = false; }
    }

    [RelayCommand]
    private void CopyReport()
    {
        if (Report is null) return;
        try { Clipboard.SetText(Report.ToText()); }
        catch (System.Runtime.InteropServices.COMException ex)
        {
            Log.Warning(ex, "Clipboard unavailable");
            Summary = "Could not copy the report: the clipboard is in use by another program. Try again.";
        }
    }
}
