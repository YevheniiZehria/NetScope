using System.Windows;
using System.Windows.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NetScope.Application;
using NetScope.Desktop.ViewModels;
using NetScope.DeviceDiscovery;
using NetScope.Desktop.Views;
using NetScope.Infrastructure;
using Serilog;

namespace NetScope.Desktop;

public partial class App : System.Windows.Application
{
    private IHost? _host;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .WriteTo.File(System.IO.Path.Combine(AppPaths.Logs, "netscope-.log"), rollingInterval: RollingInterval.Day, retainedFileCountLimit: 14)
            .CreateLogger();

        DispatcherUnhandledException += OnDispatcherException;
        AppDomain.CurrentDomain.UnhandledException += (_, a) => Log.Fatal(a.ExceptionObject as Exception, "Unhandled exception");
        TaskScheduler.UnobservedTaskException += (_, a) => { Log.Error(a.Exception, "Unobserved task exception"); a.SetObserved(); };

        _host = Host.CreateDefaultBuilder()
            .UseSerilog()
            .ConfigureServices(s =>
            {
                s.AddSingleton<ISettingsStore>(_ => new JsonSettingsStore(AppPaths.Settings));
                s.AddSingleton<INetworkAdapterService, NetworkAdapterService>();
                s.AddSingleton<ISystemDiagnostics, SystemDiagnostics>();
                s.AddSingleton<IDeviceDiscoveryService, LocalNetworkDiscoveryService>();
                s.AddSingleton<ThemeService>();
                s.AddSingleton<CompatibilityViewModel>();
                s.AddSingleton<OverviewViewModel>();
                s.AddSingleton<SettingsViewModel>();
                s.AddSingleton<DevicesViewModel>();
                s.AddSingleton<MainViewModel>();
                s.AddTransient<OnboardingViewModel>();
            })
            .Build();
        await _host.StartAsync();

        var settings = _host.Services.GetRequiredService<ISettingsStore>();
        _host.Services.GetRequiredService<ThemeService>().Apply(settings.Current.Theme);
        Log.Information("NetScope starting. Admin={Admin}", SystemDiagnostics.IsAdministrator());

        var main = new MainWindow { DataContext = _host.Services.GetRequiredService<MainViewModel>() };
        MainWindow = main;
        main.Show();

        if (!settings.Current.OnboardingCompleted)
        {
            var wizard = new OnboardingWindow { Owner = main, DataContext = _host.Services.GetRequiredService<OnboardingViewModel>() };
            wizard.ShowDialog();
        }
        await _host.Services.GetRequiredService<CompatibilityViewModel>().RunCommand.ExecuteAsync(null);
    }

    private void OnDispatcherException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        Log.Error(e.Exception, "UI exception");
        MessageBox.Show(e.Exception.Message, "NetScope error", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_host is not null)
        {
            await _host.StopAsync(TimeSpan.FromSeconds(5));
            _host.Dispose();
        }
        await Log.CloseAndFlushAsync();
        base.OnExit(e);
    }
}
