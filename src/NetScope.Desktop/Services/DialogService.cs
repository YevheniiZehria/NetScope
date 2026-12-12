using System.Windows;
using Microsoft.Win32;

namespace NetScope.Desktop.Services;

public interface IDialogService
{
    string? OpenFile(string title, string filter);
    string? SaveFile(string title, string filter, string defaultName);
    bool Confirm(string title, string message);
    void Error(string title, string message);
}

public sealed class DialogService : IDialogService
{
    public string? OpenFile(string title, string filter)
    {
        var d = new OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
        return d.ShowDialog(System.Windows.Application.Current?.MainWindow) == true ? d.FileName : null;
    }

    public string? SaveFile(string title, string filter, string defaultName)
    {
        var d = new SaveFileDialog { Title = title, Filter = filter, FileName = defaultName, AddExtension = true, OverwritePrompt = true };
        return d.ShowDialog(System.Windows.Application.Current?.MainWindow) == true ? d.FileName : null;
    }

    public bool Confirm(string title, string message) =>
        MessageBox.Show(message, title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes;

    public void Error(string title, string message) =>
        MessageBox.Show(message, title, MessageBoxButton.OK, MessageBoxImage.Error);
}

public static class FileFilters
{
    public const string Pcap = "Capture files (*.pcap;*.pcapng;*.cap)|*.pcap;*.pcapng;*.cap|All files (*.*)|*.*";
    public const string PcapSave = "libpcap capture (*.pcap)|*.pcap";
    public const string CsvJson = "CSV (*.csv)|*.csv|JSON (*.json)|*.json";
}
