using System.IO;
using System.Windows;
using System.Windows.Threading;
using BioLock.Core.Constants;
using BioLock.Core.Interfaces;
using BioLock.Core.Services;
using BioLock.Desktop.Services;
using BioLock.Desktop.ViewModels;
using BioLock.Desktop.Views;
using BioLock.Security;
using BioLock.Storage;
using BioLock.Storage.Context;
using BioLock.Windows;
using BioLock.Windows.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.Desktop;

public partial class App : Application
{
    private IHost? _host;

    public static IHost BuildHost(string[] args, string? databasePathOverride = null)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);

        builder.Configuration.AddJsonFile("appsettings.desktop.json", optional: true, reloadOnChange: true);
        builder.Configuration.AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);

        builder.Logging.ClearProviders();
        builder.Logging.AddDebug();

        string? configuredPath = databasePathOverride ?? builder.Configuration["BioLock:DatabasePath"];
        string? companionDataDir = string.IsNullOrWhiteSpace(configuredPath)
            ? null
            : Path.GetDirectoryName(Path.GetFullPath(configuredPath));

        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddBioLockSecurity(companionDataDir);
        builder.Services.AddBioLockStorage(configuredPath);
        builder.Services.AddBioLockWindows();

        builder.Services.AddSingleton<IAgentIpcClient, AgentIpcClient>();
        builder.Services.AddSingleton<IPolicyChangeNotifier, AgentPolicyChangeNotifier>();
        builder.Services.AddSingleton<IFilePickerService, WpfFilePickerService>();
        builder.Services.AddSingleton<IConfirmationDialogService, WpfConfirmationDialogService>();
        builder.Services.AddScoped<WindowsLogonSetupHelper>();
        builder.Services.AddScoped<IApplicationManagementService, ApplicationManagementService>();
        builder.Services.AddScoped<IRelockConfigurationService, RelockConfigurationService>();
        builder.Services.AddTransient<IUnlockPromptService, WpfUnlockPromptService>();

        builder.Services.AddTransient<SetupWizardViewModel>();
        builder.Services.AddTransient<DashboardViewModel>();
        builder.Services.AddTransient<ApplicationsViewModel>();
        builder.Services.AddTransient<AddApplicationViewModel>();
        builder.Services.AddTransient<AuthenticationViewModel>();
        builder.Services.AddTransient<RelockSettingsViewModel>();
        builder.Services.AddTransient<RecoveryViewModel>();
        builder.Services.AddTransient<UnlockPromptViewModel>();
        builder.Services.AddTransient<SecurityViewModel>();
        builder.Services.AddTransient<SettingsViewModel>();
        builder.Services.AddTransient<MainWindowViewModel>();
        builder.Services.AddTransient<MainWindow>();

        return builder.Build();
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        string localDataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            BioLockConstants.LocalDataDirectoryName);
        WindowsDataDirectorySecurity.EnsureRestrictedUserDirectory(localDataDir);

        DispatcherUnhandledException += OnDispatcherUnhandledException;

        _host = BuildHost(e.Args);
        await _host.StartAsync().ConfigureAwait(true);

        if (TryGetUnlockAppId(e.Args, out Guid unlockAppId))
        {
            string displayName = "Protected Application";
            using (IServiceScope scope = _host.Services.CreateScope())
            {
                IProtectedApplicationRepository repo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
                Core.Entities.ProtectedApplication? app = await repo.GetByIdAsync(unlockAppId).ConfigureAwait(true);
                if (app is not null)
                {
                    displayName = app.DisplayName;
                }
            }

            UnlockPromptViewModel promptVm = _host.Services.GetRequiredService<UnlockPromptViewModel>();
            promptVm.TargetApplicationId = unlockAppId;
            promptVm.TargetDisplayName = displayName;
            var promptWindow = new UnlockPromptWindow(promptVm);
            promptWindow.ShowDialog();
            Shutdown();
            return;
        }

        using (IServiceScope scope = _host.Services.CreateScope())
        {
            BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
            await db.Database.MigrateAsync().ConfigureAwait(true);
        }

        MainWindow mainWindow = _host.Services.GetRequiredService<MainWindow>();
        mainWindow.Show();
    }

    private static bool TryGetUnlockAppId(string[] args, out Guid applicationId)
    {
        applicationId = Guid.Empty;
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], "--unlock", StringComparison.OrdinalIgnoreCase) &&
                Guid.TryParse(args[i + 1], out applicationId))
            {
                return true;
            }
        }

        return false;
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        ILogger<App>? logger = _host?.Services.GetService<ILogger<App>>();
        if (logger is not null)
        {
            LogUiUnhandledException(logger, e.Exception);
        }

        MessageBox.Show(
            $"BioLock encountered an unexpected error:\n\n{e.Exception.Message}",
            "BioLock Error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Unhandled UI dispatcher exception.")]
    private static partial void LogUiUnhandledException(ILogger logger, Exception ex);

    protected override async void OnExit(ExitEventArgs e)
    {
        if (_host is not null)
        {
            await _host.StopAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(true);
            _host.Dispose();
        }

        base.OnExit(e);
    }
}
