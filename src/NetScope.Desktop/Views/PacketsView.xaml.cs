using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NetScope.Desktop.ViewModels;
using NetScope.Domain;

namespace NetScope.Desktop.Views;

public partial class PacketsView : UserControl
{
    private PacketsViewModel? _vm;

    public PacketsView()
    {
        InitializeComponent();
        DataContextChanged += (_, e) =>
        {
            if (_vm is not null) { _vm.RowsAppended -= OnRowsAppended; _vm.ScrollRequested -= OnScrollRequested; }
            _vm = e.NewValue as PacketsViewModel;
            if (_vm is not null) { _vm.RowsAppended += OnRowsAppended; _vm.ScrollRequested += OnScrollRequested; }
        };
        Unloaded += (_, _) =>
        {
            if (_vm is not null) { _vm.RowsAppended -= OnRowsAppended; _vm.ScrollRequested -= OnScrollRequested; }
        };
        Loaded += (_, _) =>
        {
            if (_vm is not null) { _vm.RowsAppended -= OnRowsAppended; _vm.ScrollRequested -= OnScrollRequested; _vm.RowsAppended += OnRowsAppended; _vm.ScrollRequested += OnScrollRequested; }
        };
    }

    private void OnRowsAppended(object? sender, EventArgs e)
    {
        if (Grid.Items.Count > 0) Grid.ScrollIntoView(Grid.Items[^1]);
    }

    private void OnScrollRequested(object? sender, PacketRecord p) =>
        Dispatcher.BeginInvoke(() => Grid.ScrollIntoView(p), DispatcherPriority.Background);

    private void Tree_SelectedItemChanged(object sender, RoutedPropertyChangedEventArgs<object> e)
    {
        if (_vm is not null) _vm.SelectedTreeItem = e.NewValue;
    }

    private void CloseSessions_Click(object sender, RoutedEventArgs e)
    {
        if (_vm is not null) _vm.ShowSessions = false;
    }

    private void Sessions_DoubleClick(object sender, System.Windows.Input.MouseButtonEventArgs e)
    {
        if (_vm is not null && SessionsGrid.SelectedItem is CaptureSession s) _vm.OpenSessionCommand.Execute(s);
    }
}
