using BioLock.Agent.Communication;
using BioLock.Agent.Enforcement;
using BioLock.Agent.RelockScheduler;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Enforcement;
using BioLock.Security;
using BioLock.Storage;
using BioLock.Storage.Context;
using BioLock.Windows;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.Agent;

public static class AgentHost
{
    public static IHost BuildHost(string[] args, string? databasePathOverride = null)
    {
        HostApplicationBuilder builder = Host.CreateApplicationBuilder(args);

        builder.Configuration.AddJsonFile("appsettings.agent.json", optional: true, reloadOnChange: true);
        builder.Configuration.AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);
        if (args.Length > 0)
        {
            builder.Configuration.AddCommandLine(args);
        }

        builder.Logging.ClearProviders();
        builder.Logging.AddConsole();
        builder.Logging.AddDebug();

        string? configuredPath = databasePathOverride ?? builder.Configuration["BioLock:DatabasePath"];
        string? companionDataDir = string.IsNullOrWhiteSpace(configuredPath)
            ? null
            : Path.GetDirectoryName(Path.GetFullPath(configuredPath));

        builder.Services.AddSingleton(TimeProvider.System);
        builder.Services.AddSingleton<IPolicyChangeNotifier, NoOpAgentPolicyChangeNotifier>();
        builder.Services.AddBioLockSecurity(companionDataDir);
        builder.Services.AddBioLockStorage(configuredPath);
        builder.Services.AddBioLockWindows();
        builder.Services.AddBioLockEnforcement();

        builder.Services.AddSingleton<RelockStateTracker>();
        builder.Services.AddSingleton<IDesktopUnlockLauncher, DesktopUnlockLauncher>();
        builder.Services.AddSingleton<ProtectionCoordinator>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<ProtectionCoordinator>());

        builder.Services.AddSingleton<IpcCommandDispatcher>();
        builder.Services.AddHostedService<AgentLifecycleWorker>();
        builder.Services.AddHostedService<NamedPipeIpcServer>();
        builder.Services.AddHostedService<CompanionTcpServer>();

        return builder.Build();
    }

    public static async Task InitializeDatabaseAsync(IServiceProvider services, CancellationToken cancellationToken = default)
    {
        using IServiceScope scope = services.CreateScope();
        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
        await db.Database.MigrateAsync(cancellationToken).ConfigureAwait(false);
    }
}

public sealed partial class AgentLifecycleWorker(
    IServiceScopeFactory scopeFactory,
    IEnforcementEngine enforcementEngine,
    TimeProvider timeProvider,
    ILogger<AgentLifecycleWorker> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await RecordLifecycleEventAsync(SecurityEventType.AgentStarted, "BioLock Agent started.", stoppingToken)
            .ConfigureAwait(false);
        LogAgentStarted(logger);

        try
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Expected shutdown
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        int resumed = await enforcementEngine.ResumeAllSuspendedAsync(cancellationToken).ConfigureAwait(false);
        LogAgentStopping(logger, resumed);

        await RecordLifecycleEventAsync(
            SecurityEventType.AgentStopped,
            $"BioLock Agent stopped cleanly (resumed {resumed} suspended processes).",
            cancellationToken).ConfigureAwait(false);

        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task RecordLifecycleEventAsync(SecurityEventType eventType, string summary, CancellationToken cancellationToken)
    {
        try
        {
            using IServiceScope scope = scopeFactory.CreateScope();
            ISecurityEventRepository repo = scope.ServiceProvider.GetRequiredService<ISecurityEventRepository>();
            await repo.AddAsync(new SecurityEvent
            {
                EventType = eventType,
                Summary = summary,
                Succeeded = true,
                OccurredAtUtc = timeProvider.GetUtcNow()
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogEventPersistError(logger, ex);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "BioLock Agent lifecycle worker active")]
    private static partial void LogAgentStarted(ILogger logger);

    [LoggerMessage(Level = LogLevel.Information, Message = "BioLock Agent stopping; resumed {ResumedCount} suspended process(es)")]
    private static partial void LogAgentStopping(ILogger logger, int resumedCount);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not persist agent lifecycle security event")]
    private static partial void LogEventPersistError(ILogger logger, Exception ex);
}

internal sealed class NoOpAgentPolicyChangeNotifier : IPolicyChangeNotifier
{
    public Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    public Task NotifyRelockAllAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}
