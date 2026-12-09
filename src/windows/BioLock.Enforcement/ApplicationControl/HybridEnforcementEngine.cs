using System.Collections.Concurrent;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Windows.Processes;
using Microsoft.Extensions.Logging;

namespace BioLock.Enforcement.ApplicationControl;

public sealed partial class HybridEnforcementEngine(
    INativeProcessController processController,
    ILogger<HybridEnforcementEngine> logger) : IEnforcementEngine
{
    private readonly ConcurrentDictionary<int, nint> _suspendedProcesses = new();
    private readonly ConcurrentDictionary<int, SemaphoreSlim> _pidLocks = new();

    public int SuspendedProcessCount => _suspendedProcesses.Count;

    public async Task<EnforcementResult> EnforceLockAsync(int processId, nint primaryWindowHandle, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        SemaphoreSlim pidLock = _pidLocks.GetOrAdd(processId, static _ => new SemaphoreSlim(1, 1));
        await pidLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (primaryWindowHandle != 0)
            {
                processController.HideWindow(primaryWindowHandle);
            }

            // Never call NtSuspendProcess twice on an already-suspended PID (Windows suspend count is reference-counted).
            if (_suspendedProcesses.ContainsKey(processId))
            {
                if (primaryWindowHandle != 0)
                {
                    _suspendedProcesses[processId] = primaryWindowHandle;
                }

                return new EnforcementResult(true, ProtectionStatus.Suspended);
            }

            (bool succeeded, int win32Error, int ntStatus, bool isAccessDenied) = processController.SuspendProcess(processId);
            if (!succeeded)
            {
                if (isAccessDenied)
                {
                    LogElevationBlocked(logger, processId, win32Error);
                    return new EnforcementResult(
                        Succeeded: false,
                        ResultingStatus: ProtectionStatus.ElevationUnsupported,
                        FailureReason: $"Access denied (Win32 {win32Error}) when attempting to enforce lock on process {processId}.",
                        IsElevationBlocked: true);
                }

                LogSuspendFailed(logger, processId, win32Error, ntStatus);
                return new EnforcementResult(
                    Succeeded: false,
                    ResultingStatus: ProtectionStatus.Locked,
                    FailureReason: $"Failed to suspend process {processId} (Win32={win32Error}, NtStatus=0x{ntStatus:X}).");
            }

            _suspendedProcesses.AddOrUpdate(processId, primaryWindowHandle, (_, existing) =>
                primaryWindowHandle != 0 ? primaryWindowHandle : existing);

            LogProcessSuspended(logger, processId);
            return new EnforcementResult(true, ProtectionStatus.Suspended);
        }
        finally
        {
            pidLock.Release();
        }
    }

    public async Task<bool> ReleaseLockAsync(int processId, nint primaryWindowHandle, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        SemaphoreSlim pidLock = _pidLocks.GetOrAdd(processId, static _ => new SemaphoreSlim(1, 1));
        await pidLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            _suspendedProcesses.TryRemove(processId, out nint trackedHandle);
            nint handleToRestore = primaryWindowHandle != 0 ? primaryWindowHandle : trackedHandle;

            (bool resumed, int win32Error, int ntStatus) = processController.ResumeProcess(processId);
            if (!resumed)
            {
                LogResumeFailed(logger, processId, win32Error, ntStatus);
                return false;
            }

            if (handleToRestore != 0)
            {
                processController.ShowWindowNormal(handleToRestore);
            }

            LogProcessResumed(logger, processId);
            return true;
        }
        finally
        {
            pidLock.Release();
        }
    }

    public async Task<int> ResumeAllSuspendedAsync(CancellationToken cancellationToken = default)
    {
        int resumedCount = 0;
        foreach (KeyValuePair<int, nint> entry in _suspendedProcesses.ToArray())
        {
            if (await ReleaseLockAsync(entry.Key, entry.Value, cancellationToken).ConfigureAwait(false))
            {
                resumedCount++;
            }
        }

        return resumedCount;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Elevation/UIPI boundary prevented lock enforcement on PID {ProcessId} (Win32={Win32Error})")]
    private static partial void LogElevationBlocked(ILogger logger, int processId, int win32Error);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to suspend PID {ProcessId} (Win32={Win32Error}, NtStatus={NtStatus})")]
    private static partial void LogSuspendFailed(ILogger logger, int processId, int win32Error, int ntStatus);

    [LoggerMessage(Level = LogLevel.Information, Message = "Suspended protected PID {ProcessId}")]
    private static partial void LogProcessSuspended(ILogger logger, int processId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Failed to resume PID {ProcessId} (Win32={Win32Error}, NtStatus={NtStatus})")]
    private static partial void LogResumeFailed(ILogger logger, int processId, int win32Error, int ntStatus);

    [LoggerMessage(Level = LogLevel.Information, Message = "Resumed protected PID {ProcessId}")]
    private static partial void LogProcessResumed(ILogger logger, int processId);
}
