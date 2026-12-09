using BioLock.Agent;
using BioLock.Core.Constants;
using BioLock.Core.Interfaces;
using BioLock.Windows.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

using var singleInstanceMutex = new Mutex(initiallyOwned: true, @"Local\BioLock.Agent.SingleInstance", out bool createdNew);
if (!createdNew)
{
    return;
}

string localDataDir = Path.Combine(
    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
    BioLockConstants.LocalDataDirectoryName);
WindowsDataDirectorySecurity.EnsureRestrictedUserDirectory(localDataDir);

using IHost host = AgentHost.BuildHost(args);
ILogger logger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("BioLock.Agent.CrashGuard");
IEnforcementEngine enforcementEngine = host.Services.GetRequiredService<IEnforcementEngine>();

AppDomain.CurrentDomain.UnhandledException += (_, eventArgs) =>
{
    CrashGuardLog.LogUnhandledException(logger, eventArgs.ExceptionObject as Exception);
    try
    {
        enforcementEngine.ResumeAllSuspendedAsync().GetAwaiter().GetResult();
    }
    catch (Exception ex) when (ex is not OutOfMemoryException)
    {
        CrashGuardLog.LogEmergencyResumeFailed(logger, ex);
    }
};

TaskScheduler.UnobservedTaskException += (_, eventArgs) =>
{
    CrashGuardLog.LogUnobservedTaskException(logger, eventArgs.Exception);
    eventArgs.SetObserved();
};

await AgentHost.InitializeDatabaseAsync(host.Services);
await host.RunAsync();

internal static partial class CrashGuardLog
{
    [LoggerMessage(Level = LogLevel.Critical, Message = "Unhandled exception in BioLock Agent; resuming suspended processes.")]
    public static partial void LogUnhandledException(ILogger logger, Exception? ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Emergency process resume during unhandled exception failed.")]
    public static partial void LogEmergencyResumeFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Unobserved task exception in BioLock Agent.")]
    public static partial void LogUnobservedTaskException(ILogger logger, Exception ex);
}
