using System.Windows;
using NetScope.Desktop.ViewModels;

namespace NetScope.Desktop.Views;

public partial class OnboardingWindow : Window
{
    public OnboardingWindow()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not OnboardingViewModel vm) return;
            vm.Finished += (_, _) => { DialogResult = true; };
            vm.PropertyChanged += (_, e) => { if (e.PropertyName == nameof(OnboardingViewModel.Step)) ShowStep(vm.Step); };
            ShowStep(vm.Step);
        };
    }

    private void ShowStep(int step)
    {
        var panels = new FrameworkElement[] { S0, S1, S2, S3, S4, S5, S6 };
        for (int i = 0; i < panels.Length; i++) panels[i].Visibility = i == step ? Visibility.Visible : Visibility.Collapsed;
    }
}
