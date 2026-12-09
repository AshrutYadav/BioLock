using BioLock.Core.Interfaces;
using BioLock.Windows.Hello;
using BioLock.Windows.Input;
using BioLock.Windows.Notifications;
using BioLock.Windows.Processes;
using BioLock.Windows.Session;
using Microsoft.Extensions.DependencyInjection;

namespace BioLock.Windows;

public static class WindowsServiceCollectionExtensions
{
    public static IServiceCollection AddBioLockWindows(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<IProcessInspector, WindowsProcessInspector>();
        services.AddSingleton<IExecutableMetadataReader, WindowsExecutableMetadataReader>();
        services.AddScoped<IApplicationDiscoveryService, WindowsApplicationDiscoveryService>();
        services.AddSingleton<IWindowsInputMonitor, WindowsInputMonitor>();
        services.AddSingleton<INativeProcessController, NativeProcessController>();
        services.AddSingleton<IWindowsHelloService, WindowsHelloService>();
        services.AddSingleton<ISessionMonitor, WindowsSessionMonitor>();
        services.AddSingleton<IWindowFocusMonitor, WindowsWindowFocusMonitor>();
        services.AddSingleton<IProcessExitWatcher, WindowsProcessExitWatcher>();
        services.AddSingleton<ISecurityNotificationService, WindowsSecurityNotificationService>();
        services.AddSingleton<IStartupRegistrationService>(sp =>
            new WindowsStartupRegistrationService(sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<WindowsStartupRegistrationService>>()));

        return services;
    }
}
