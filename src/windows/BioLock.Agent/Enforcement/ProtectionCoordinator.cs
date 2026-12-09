using System.Collections.Concurrent;
using System.Diagnostics;
using BioLock.Agent.RelockScheduler;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Enforcement.Recovery;
using BioLock.Protocol.Messages;
using BioLock.Windows.Processes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.Agent.Enforcement;

public interface IDesktopUnlockLauncher
{
    void TryLaunchUnlockPrompt(Guid applicationId);
}

public sealed partial class DesktopUnlockLauncher(ILogger<DesktopUnlockLauncher> logger) : IDesktopUnlockLauncher
{
    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, DateTimeOffset> _lastLaunchedUtc = [];
    private readonly Dictionary<Guid, Process> _activePrompts = [];

    public void TryLaunchUnlockPrompt(Guid applicationId)
    {
        string? desktopExe = ResolveDesktopExecutablePath();
        if (desktopExe is null)
        {
            return;
        }

        lock (_gate)
        {
            if (_activePrompts.TryGetValue(applicationId, out Process? existing))
            {
                if (!IsProcessExited(existing))
                {
                    return;
                }

                existing.Dispose();
                _activePrompts.Remove(applicationId);
            }

            DateTimeOffset now = DateTimeOffset.UtcNow;
            if (_lastLaunchedUtc.TryGetValue(applicationId, out DateTimeOffset last) && (now - last) < TimeSpan.FromSeconds(2))
            {
                return;
            }

            _lastLaunchedUtc[applicationId] = now;
            try
            {
                Process? started = Process.Start(new ProcessStartInfo(desktopExe, $"--unlock {applicationId}")
                {
                    UseShellExecute = false
                });
                if (started is not null)
                {
                    _activePrompts[applicationId] = started;
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or IOException)
            {
                LogPromptLaunchFailed(logger, applicationId, ex.Message);
            }
        }
    }

    private static bool IsProcessExited(Process process)
    {
        try
        {
            return process.HasExited;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            return true;
        }
    }

    private static string? ResolveDesktopExecutablePath()
    {
        string baseDir = AppContext.BaseDirectory;
        string sibling = Path.Combine(baseDir, "BioLock.Desktop.exe");
        if (File.Exists(sibling))
        {
            return sibling;
        }

        string releaseCandidate = Path.GetFullPath(Path.Combine(
            baseDir, "..", "..", "..", "..", "BioLock.Desktop", "bin", "Release", "net10.0-windows10.0.22621.0", "BioLock.Desktop.exe"));
        if (File.Exists(releaseCandidate))
        {
            return releaseCandidate;
        }

        string debugCandidate = Path.GetFullPath(Path.Combine(
            baseDir, "..", "..", "..", "..", "BioLock.Desktop", "bin", "Debug", "net10.0-windows10.0.22621.0", "BioLock.Desktop.exe"));
        return File.Exists(debugCandidate) ? debugCandidate : null;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to launch BioLock.Desktop unlock prompt for app {ApplicationId}: {Reason}")]
    private static partial void LogPromptLaunchFailed(ILogger logger, Guid applicationId, string reason);
}

/// <summary>
/// Coordinates hybrid process/window detection, enforcement suspension, session/exit/inactivity relocking, and crash recovery.
/// </summary>
public sealed partial class ProtectionCoordinator(
    IServiceScopeFactory scopeFactory,
    IProcessInspector processInspector,
    IEnforcementEngine enforcementEngine,
    INativeProcessController nativeController,
    CrashRecoveryStore crashRecoveryStore,
    ISessionMonitor sessionMonitor,
    IWindowFocusMonitor windowFocusMonitor,
    IProcessExitWatcher processExitWatcher,
    IWindowsInputMonitor inputMonitor,
    RelockStateTracker stateTracker,
    IDesktopUnlockLauncher promptLauncher,
    TimeProvider timeProvider,
    ILogger<ProtectionCoordinator> logger) : BackgroundService
{
    private readonly ConcurrentDictionary<int, DateTimeOffset> _lastHashMismatchLog = new();
    private readonly ConcurrentDictionary<(string Path, long LastWriteTicks), string?> _shaCache = new();
    private readonly ConcurrentDictionary<int, SemaphoreSlim> _pidEnforcementLocks = new();
    private CancellationToken _stoppingToken;

    public async Task ReloadPoliciesAsync(CancellationToken cancellationToken = default)
    {
        using IServiceScope scope = scopeFactory.CreateScope();
        IProtectedApplicationRepository repo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
        IReadOnlyList<ProtectedApplication> apps = await repo.GetAllAsync(cancellationToken).ConfigureAwait(false);

        IReadOnlyList<(int ProcessId, nint WindowHandle)> toRelease = stateTracker.SyncPolicies(apps);
        foreach ((int pid, nint hwnd) in toRelease)
        {
            await enforcementEngine.ReleaseLockAsync(pid, hwnd, cancellationToken).ConfigureAwait(false);
            crashRecoveryStore.Remove(pid);
        }

        LogPoliciesReloaded(logger, stateTracker.ActiveEnabledAppCount);
    }

    public async Task<bool> UnlockApplicationAsync(Guid applicationId, CancellationToken cancellationToken = default)
    {
        int? fgPid = windowFocusMonitor.GetForegroundProcessId();
        IReadOnlyList<(int ProcessId, nint WindowHandle)> suspended = stateTracker.MarkUnlocked(applicationId, fgPid);

        bool[] results = await Task.WhenAll(suspended.Select(async entry =>
        {
            bool ok = await enforcementEngine.ReleaseLockAsync(entry.ProcessId, entry.WindowHandle, cancellationToken).ConfigureAwait(false);
            crashRecoveryStore.Remove(entry.ProcessId);
            return ok;
        })).ConfigureAwait(false);

        bool allReleased = results.All(static ok => ok);

        await UpdateApplicationStatusAsync(applicationId, ProtectionStatus.Unlocked, isUnlocked: true, cancellationToken)
            .ConfigureAwait(false);
        await RecordSecurityEventAsync(
            SecurityEventType.ApplicationUnlocked,
            applicationId,
            "Protected application unlocked.",
            succeeded: allReleased,
            cancellationToken).ConfigureAwait(false);

        return allReleased;
    }

    public async Task LockApplicationAsync(Guid applicationId, RelockTriggerType? trigger = null, CancellationToken cancellationToken = default)
    {
        IReadOnlyList<int> activePids = stateTracker.MarkLocked(applicationId);
        if (activePids.Count > 0)
        {
            await Task.WhenAll(activePids.Select(pid =>
            {
                nint hwnd = nativeController.FindPrimaryVisibleWindow(pid);
                return EnforcePidAsync(applicationId, pid, windowHandle: hwnd, showPrompt: false, updateDbStatus: false, cancellationToken);
            })).ConfigureAwait(false);
        }

        ProtectionStatus status = activePids.Count > 0 ? ProtectionStatus.Suspended : ProtectionStatus.Locked;
        await UpdateApplicationStatusAsync(applicationId, status, isUnlocked: false, cancellationToken)
            .ConfigureAwait(false);

        string summary = trigger is { } t
            ? $"Protected application relocked ({t})."
            : "Protected application locked manually.";

        await RecordSecurityEventAsync(
            SecurityEventType.ApplicationLocked,
            applicationId,
            summary,
            succeeded: true,
            cancellationToken).ConfigureAwait(false);
    }

    public async Task RelockAllApplicationsAsync(CancellationToken cancellationToken = default)
    {
        using IServiceScope scope = scopeFactory.CreateScope();
        IProtectedApplicationRepository repo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
        IReadOnlyList<ProtectedApplication> apps = await repo.GetAllAsync(cancellationToken).ConfigureAwait(false);

        foreach (ProtectedApplication app in apps.Where(a => a.IsEnabled))
        {
            await LockApplicationAsync(app.Id, cancellationToken: cancellationToken).ConfigureAwait(false);
        }
    }

    public IReadOnlyList<PendingUnlockInfo> GetPendingUnlocks() =>
        stateTracker.GetPendingUnlocks()
            .Select(x => new PendingUnlockInfo(x.AppId, x.DisplayName, x.ExecutablePath, x.ProcessId))
            .ToList();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _stoppingToken = stoppingToken;

        int recovered = crashRecoveryStore.RecoverOrphanedProcesses(nativeController);
        if (recovered > 0)
        {
            await RecordSecurityEventAsync(
                SecurityEventType.CrashRecoveryResumedProcess,
                null,
                $"Startup crash recovery resumed {recovered} orphaned suspended process(es).",
                succeeded: true,
                stoppingToken).ConfigureAwait(false);
        }

        await ReloadPoliciesAsync(stoppingToken).ConfigureAwait(false);

        sessionMonitor.SessionLocked += OnSessionLocked;
        windowFocusMonitor.WindowShown += OnWindowActivated;
        windowFocusMonitor.ForegroundChanged += OnWindowActivated;
        processExitWatcher.ProcessExited += OnProcessExited;

        sessionMonitor.Start();
        windowFocusMonitor.Start();

        DateTimeOffset lastInactivityCheck = timeProvider.GetUtcNow();

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await ScanProcessesOnceAsync(stoppingToken).ConfigureAwait(false);

                DateTimeOffset now = timeProvider.GetUtcNow();
                if (now - lastInactivityCheck >= TimeSpan.FromMilliseconds(250))
                {
                    lastInactivityCheck = now;
                    await EvaluateInactivityAsync(stoppingToken).ConfigureAwait(false);
                }

                int delayMs = stateTracker.HasAnyLockedEnabledApp ? 100 : 250;
                await Task.Delay(delayMs, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogLoopError(logger, ex);
                await Task.Delay(250, stoppingToken).ConfigureAwait(false);
            }
        }
    }

    public override async Task StopAsync(CancellationToken cancellationToken)
    {
        sessionMonitor.SessionLocked -= OnSessionLocked;
        windowFocusMonitor.WindowShown -= OnWindowActivated;
        windowFocusMonitor.ForegroundChanged -= OnWindowActivated;
        processExitWatcher.ProcessExited -= OnProcessExited;

        sessionMonitor.Dispose();
        windowFocusMonitor.Dispose();
        processExitWatcher.Dispose();

        await enforcementEngine.ResumeAllSuspendedAsync(cancellationToken).ConfigureAwait(false);
        await base.StopAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task ScanProcessesOnceAsync(CancellationToken cancellationToken)
    {
        if (stateTracker.ActiveEnabledAppCount == 0)
        {
            return;
        }

        IReadOnlyList<ProcessIdentity> processes = processInspector.EnumerateProcesses();
        var livePids = new HashSet<int>(processes.Count);
        foreach (ProcessIdentity p in processes)
        {
            livePids.Add(p.ProcessId);
        }

        stateTracker.ReconcileActiveProcesses(livePids);

        foreach (ProcessIdentity proc in processes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(proc.ExecutablePath))
            {
                continue;
            }

            // Cache SHA-256 by (Path, LastWriteTimeUtc) so 20ms polling avoids repeated disk reads
            string? sha256 = GetCachedSha256(proc.ExecutablePath);
            ProcessIdentity withHash = proc with { Sha256Hash = sha256 };

            ProcessMatchResult? match = stateTracker.MatchProcess(withHash);
            if (match is null)
            {
                continue;
            }

            processExitWatcher.WatchProcess(proc.ProcessId);

            if (match.IsHashMismatch && _lastHashMismatchLog.TryAdd(proc.ProcessId, timeProvider.GetUtcNow()))
            {
                await RecordSecurityEventAsync(
                    SecurityEventType.ApplicationHashMismatch,
                    match.ApplicationId,
                    $"Executable hash mismatch detected for {match.DisplayName} (PID {proc.ProcessId}).",
                    succeeded: false,
                    cancellationToken).ConfigureAwait(false);
            }

            if (!match.IsCurrentlyUnlocked && !stateTracker.IsProcessSuspended(match.ApplicationId, proc.ProcessId))
            {
                nint visibleHwnd = nativeController.FindPrimaryVisibleWindow(proc.ProcessId, excludeMinimized: true);
                if (visibleHwnd != 0 || stateTracker.HasSuspendedProcesses(match.ApplicationId))
                {
                    await EnforcePidAsync(match.ApplicationId, proc.ProcessId, visibleHwnd, showPrompt: true, updateDbStatus: true, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
        }
    }

    private string? GetCachedSha256(string executablePath)
    {
        try
        {
            long ticks = File.GetLastWriteTimeUtc(executablePath).Ticks;
            return _shaCache.GetOrAdd((executablePath, ticks), key => processInspector.ComputeFileSha256(key.Path));
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
    }

    private async Task EvaluateInactivityAsync(CancellationToken cancellationToken)
    {
        int? fgPid = windowFocusMonitor.GetForegroundProcessId();
        TimeSpan systemIdle = inputMonitor.GetSystemIdleDuration();
        IReadOnlyList<RelockTriggerEvent> triggers = stateTracker.EvaluateInactivity(fgPid, systemIdle);

        foreach (RelockTriggerEvent ev in triggers)
        {
            await HandleRelockTriggerAsync(ev, cancellationToken).ConfigureAwait(false);
        }
    }

    private void OnSessionLocked(object? sender, EventArgs e)
    {
        IReadOnlyList<RelockTriggerEvent> triggers = stateTracker.OnSessionLocked();
        _ = Task.Run(async () =>
        {
            foreach (RelockTriggerEvent ev in triggers)
            {
                await HandleRelockTriggerAsync(ev, _stoppingToken).ConfigureAwait(false);
            }
        }, _stoppingToken);
    }

    private void OnWindowActivated(object? sender, (int ProcessId, nint WindowHandle) e)
    {
        if (e.WindowHandle != 0 && nativeController.IsWindowMinimized(e.WindowHandle))
        {
            return;
        }

        // Always verify live process identity to prevent stale PID / PID-reuse false matches.
        ProcessIdentity? identity = processInspector.GetProcessIdentity(e.ProcessId);
        if (identity is null)
        {
            return;
        }

        ProcessMatchResult? tracked = stateTracker.MatchProcess(identity);
        if (tracked is null || tracked.IsCurrentlyUnlocked)
        {
            return;
        }

        if (stateTracker.IsProcessSuspended(tracked.ApplicationId, e.ProcessId))
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            await EnforcePidAsync(tracked.ApplicationId, e.ProcessId, e.WindowHandle, showPrompt: true, updateDbStatus: true, _stoppingToken)
                .ConfigureAwait(false);
        }, _stoppingToken);
    }

    private void OnProcessExited(object? sender, int exitedPid)
    {
        _lastHashMismatchLog.TryRemove(exitedPid, out _);
        IReadOnlyList<RelockTriggerEvent> triggers = stateTracker.OnProcessExited(exitedPid);
        if (triggers.Count == 0)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            foreach (RelockTriggerEvent ev in triggers)
            {
                await HandleRelockTriggerAsync(ev, _stoppingToken).ConfigureAwait(false);
            }
        }, _stoppingToken);
    }

    private async Task HandleRelockTriggerAsync(RelockTriggerEvent ev, CancellationToken cancellationToken)
    {
        if (ev.ActiveProcessIds.Count > 0)
        {
            await Task.WhenAll(ev.ActiveProcessIds.Select(pid =>
            {
                nint hwnd = nativeController.FindPrimaryVisibleWindow(pid);
                return EnforcePidAsync(ev.ApplicationId, pid, hwnd, showPrompt: false, updateDbStatus: false, cancellationToken);
            })).ConfigureAwait(false);
        }

        await UpdateApplicationStatusAsync(ev.ApplicationId, ProtectionStatus.Locked, isUnlocked: false, cancellationToken)
            .ConfigureAwait(false);
        await RecordSecurityEventAsync(
            SecurityEventType.ApplicationLocked,
            ev.ApplicationId,
            $"{ev.DisplayName} automatically relocked ({ev.Trigger}).",
            succeeded: true,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task EnforcePidAsync(
        Guid applicationId,
        int processId,
        nint windowHandle,
        bool showPrompt,
        bool updateDbStatus,
        CancellationToken cancellationToken)
    {
        SemaphoreSlim pidLock = _pidEnforcementLocks.GetOrAdd(processId, static _ => new SemaphoreSlim(1, 1));
        await pidLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (stateTracker.IsProcessSuspended(applicationId, processId))
            {
                if (windowHandle != 0)
                {
                    nativeController.HideWindow(windowHandle);
                }

                return;
            }

            EnforcementResult result = await enforcementEngine
                .EnforceLockAsync(processId, windowHandle, cancellationToken)
                .ConfigureAwait(false);

            if (result.Succeeded)
            {
                stateTracker.RecordSuspended(applicationId, processId, windowHandle);
                crashRecoveryStore.RecordSuspended(processId, windowHandle, applicationId);

                if (showPrompt)
                {
                    // Launch the unlock prompt immediately before awaiting DB/notification I/O.
                    promptLauncher.TryLaunchUnlockPrompt(applicationId);
                }

                if (updateDbStatus)
                {
                    await UpdateApplicationStatusAsync(applicationId, ProtectionStatus.Suspended, isUnlocked: false, cancellationToken)
                        .ConfigureAwait(false);
                }

                if (showPrompt)
                {
                    await NotifyLockEventPrivacyAwareAsync(applicationId, cancellationToken).ConfigureAwait(false);
                }
                return;
            }

            if (result.IsElevationBlocked)
            {
                await UpdateApplicationStatusAsync(applicationId, ProtectionStatus.ElevationUnsupported, isUnlocked: false, cancellationToken)
                    .ConfigureAwait(false);
                await RecordSecurityEventAsync(
                    SecurityEventType.ElevationBoundaryBlocked,
                    applicationId,
                    result.FailureReason ?? $"Elevation boundary prevented locking PID {processId}.",
                    succeeded: false,
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await RecordSecurityEventAsync(
                    SecurityEventType.EnforcementFailure,
                    applicationId,
                    result.FailureReason ?? $"Failed to enforce lock on PID {processId}.",
                    succeeded: false,
                    cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            pidLock.Release();
        }
    }

    private async Task NotifyLockEventPrivacyAwareAsync(Guid applicationId, CancellationToken cancellationToken)
    {
        try
        {
            using IServiceScope scope = scopeFactory.CreateScope();
            IUserSettingsRepository settingsRepo = scope.ServiceProvider.GetRequiredService<IUserSettingsRepository>();
            UserSettings settings = await settingsRepo.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
            if (!settings.ShowSecurityNotifications)
            {
                return;
            }

            ISecurityNotificationService notifier = scope.ServiceProvider.GetRequiredService<ISecurityNotificationService>();
            if (settings.HideSensitiveAppNamesInNotifications)
            {
                await notifier.NotifyAsync(
                    "BioLock Protection Active",
                    "Authentication is required to open a protected application.",
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                IProtectedApplicationRepository appRepo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
                ProtectedApplication? app = await appRepo.GetByIdAsync(applicationId, cancellationToken).ConfigureAwait(false);
                string name = app?.DisplayName ?? "Protected application";
                await notifier.NotifyAsync(
                    "BioLock Protection Active",
                    $"Authentication is required to open {name}.",
                    cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            LogAuditError(logger, ex.Message);
        }
    }

    private async Task UpdateApplicationStatusAsync(
        Guid applicationId,
        ProtectionStatus status,
        bool isUnlocked,
        CancellationToken cancellationToken)
    {
        try
        {
            using IServiceScope scope = scopeFactory.CreateScope();
            IProtectedApplicationRepository repo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
            ProtectedApplication? app = await repo.GetByIdAsync(applicationId, cancellationToken).ConfigureAwait(false);
            if (app is null)
            {
                return;
            }

            DateTimeOffset now = timeProvider.GetUtcNow();
            app.CurrentStatus = status;
            app.UpdatedAtUtc = now;
            if (isUnlocked)
            {
                app.LastUnlockedAtUtc = now;
            }

            await repo.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            LogDbUpdateError(logger, applicationId, ex.Message);
        }
    }

    private async Task RecordSecurityEventAsync(
        SecurityEventType eventType,
        Guid? applicationId,
        string summary,
        bool succeeded,
        CancellationToken cancellationToken)
    {
        try
        {
            using IServiceScope scope = scopeFactory.CreateScope();
            ISecurityEventRepository repo = scope.ServiceProvider.GetRequiredService<ISecurityEventRepository>();
            await repo.AddAsync(new SecurityEvent
            {
                EventType = eventType,
                ProtectedApplicationId = applicationId,
                Summary = summary,
                Succeeded = succeeded,
                OccurredAtUtc = timeProvider.GetUtcNow()
            }, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            LogAuditError(logger, ex.Message);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Protection coordinator reloaded {Count} active application policy(ies)")]
    private static partial void LogPoliciesReloaded(ILogger logger, int count);

    [LoggerMessage(Level = LogLevel.Error, Message = "Error in protection coordinator loop")]
    private static partial void LogLoopError(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to update application status for {ApplicationId}: {Reason}")]
    private static partial void LogDbUpdateError(ILogger logger, Guid applicationId, string reason);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to write audit event: {Reason}")]
    private static partial void LogAuditError(ILogger logger, string reason);
}
