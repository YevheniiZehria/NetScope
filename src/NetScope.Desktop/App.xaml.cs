using System.Windows;
using System.Windows.Threading;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using NetScope.Analytics;
using NetScope.Application;
using NetScope.Desktop.Services;
using NetScope.Desktop.ViewModels;
using NetScope.DeviceDiscovery;
using NetScope.Desktop.Views;
using NetScope.Infrastructure;
using NetScope.PacketCapture;
using NetScope.Persistence;
using NetScope.Protocols;
using NetScope.Security;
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
                s.AddSingleton(_ => new HttpClient { Timeout = TimeSpan.FromSeconds(30) });

                // Infrastructure
                s.AddSingleton<IOuiLookup>(sp => new OuiLookup(AppPaths.OuiOverride, sp.GetRequiredService<HttpClient>()));
                s.AddSingleton<IProcessResolver, ProcessResolver>();
                s.AddSingleton<IConnectionTable, IpHelperConnectionTable>();
                s.AddSingleton<IWhoisClient>(sp => new RdapClient(sp.GetRequiredService<HttpClient>()));

                // Persistence
                s.AddSingleton(_ => new SqliteDb(AppPaths.Database));
                s.AddSingleton<IDeviceRepository, SqliteDeviceRepository>();
                s.AddSingleton<IAlertRepository, SqliteAlertRepository>();
                s.AddSingleton<ITrafficHistoryRepository, SqliteTrafficHistoryRepository>();
                s.AddSingleton<ICaptureSessionRepository, SqliteCaptureSessionRepository>();
                s.AddSingleton<IExportService, ExportService>();

                // Capture pipeline
                s.AddSingleton<IPcapFileService, PcapFileService>();
                s.AddSingleton<IPacketDecoder>(_ => new PacketDecoder());
                s.AddSingleton<IPacketStore, RingPacketStore>();
                s.AddSingleton<IPacketPipeline, PacketPipeline>();
                s.AddSingleton<ICaptureProviderFactory, CaptureProviderFactory>();
                s.AddSingleton<ICaptureService>(sp => new CaptureService(
                    sp.GetRequiredService<ICaptureProviderFactory>(), sp.GetRequiredService<IPacketPipeline>(), sp.GetRequiredService<ISettingsStore>(),
                    sp.GetRequiredService<ICaptureSessionRepository>(), sp.GetRequiredService<ISystemDiagnostics>(), AppPaths.Captures,
                    sp.GetRequiredService<ILogger<CaptureService>>()));

                // Engines
                s.AddSingleton<IDeviceDiscoveryService, LocalNetworkDiscoveryService>();
                s.AddSingleton<PassiveDiscoveryObserver>();
                s.AddSingleton<ITrafficAnalytics, TrafficAnalyticsEngine>();
                s.AddSingleton<IConnectionMonitor, ConnectionMonitor>();
                s.AddSingleton<ISecurityEngine>(sp => new SecurityEngine(sp.GetRequiredService<ISettingsStore>(), sp.GetRequiredService<INetworkAdapterService>(),
                    sp.GetRequiredService<IAlertRepository>(), null, sp.GetRequiredService<ILogger<SecurityEngine>>()));
                s.AddSingleton<StartupCoordinator>();

                // Presentation
                s.AddSingleton<IDialogService, DialogService>();
                s.AddSingleton<ThemeService>();
                s.AddSingleton<CompatibilityViewModel>();
                s.AddSingleton<CaptureControlViewModel>();
                s.AddSingleton<OverviewViewModel>();
                s.AddSingleton<SettingsViewModel>();
                s.AddSingleton<DevicesViewModel>();
                s.AddSingleton<PacketsViewModel>();
                s.AddSingleton<ConnectionsViewModel>();
                s.AddSingleton<AnalyticsViewModel>();
                s.AddSingleton<SecurityViewModel>();
                s.AddSingleton<MainViewModel>();
                s.AddTransient<OnboardingViewModel>();
            })
            .Build();
        await _host.StartAsync();

        var settings = _host.Services.GetRequiredService<ISettingsStore>();
        _host.Services.GetRequiredService<ThemeService>().Apply(settings.Current.Theme);
        Log.Information("NetScope starting. Admin={Admin}", SystemDiagnostics.IsAdministrator());
        var coordinator = _host.Services.GetRequiredService<StartupCoordinator>();
        await coordinator.InitializeAsync();

        var main = new MainWindow { DataContext = _host.Services.GetRequiredService<MainViewModel>() };
        MainWindow = main;
        main.Show();

        if (!settings.Current.OnboardingCompleted)
        {
            var wizard = new OnboardingWindow { Owner = main, DataContext = _host.Services.GetRequiredService<OnboardingViewModel>() };
            wizard.ShowDialog();
        }
        var mainVm = (MainViewModel)main.DataContext;
        if (coordinator.DatabaseError is not null)
            mainVm.Notice = $"History database unavailable ({coordinator.DatabaseError}). Devices and alerts will not be saved this session.";
        await _host.Services.GetRequiredService<CompatibilityViewModel>().RunCommand.ExecuteAsync(null);
        if (settings.Current.AutoStartCapture)
        {
            var capture = _host.Services.GetRequiredService<CaptureControlViewModel>();
            if (capture.StartCommand.CanExecute(null)) await capture.StartCommand.ExecuteAsync(null);
        }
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
            try
            {
                (_host.Services.GetService<ICaptureService>() as IDisposable)?.Dispose();
                _host.Services.GetService<StartupCoordinator>()?.Dispose();
            }
            catch (Exception ex) { Log.Warning(ex, "Error while shutting down capture"); }
            await _host.StopAsync(TimeSpan.FromSeconds(5));
            _host.Dispose();
        }
        await Log.CloseAndFlushAsync();
        base.OnExit(e);
    }
}
