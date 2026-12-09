using System.Collections.Concurrent;
using BioLock.Core.Interfaces;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.System.Threading;

namespace BioLock.Windows.Processes;

/// <summary>
/// Watches running PIDs via SYNCHRONIZE handles and ThreadPool wait registration for zero-polling exit notification.
/// </summary>
public sealed class WindowsProcessExitWatcher : IProcessExitWatcher
{
    private sealed class ProcessWaitHandle(SafeFileHandle processHandle) : WaitHandle
    {
        private readonly SafeWaitHandle _safeWaitHandle = new(processHandle.DangerousGetHandle(), ownsHandle: false);
        private readonly SafeFileHandle _ownerHandle = processHandle;

        public SafeWaitHandle HandleRef
        {
            get
            {
                SafeWaitHandle = _safeWaitHandle;
                return _safeWaitHandle;
            }
        }

        protected override void Dispose(bool explicitDisposing)
        {
            base.Dispose(explicitDisposing);
            if (explicitDisposing)
            {
                _safeWaitHandle.Dispose();
                _ownerHandle.Dispose();
            }
        }
    }

    private sealed record WatchedEntry(ProcessWaitHandle WaitHandle, RegisteredWaitHandle Registration);

    private readonly ConcurrentDictionary<int, WatchedEntry> _watched = new();
    private bool _disposed;

    public event EventHandler<int>? ProcessExited;

    public bool WatchProcess(int processId)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (processId <= 4)
        {
            return false;
        }

        if (_watched.ContainsKey(processId))
        {
            return true;
        }

        SafeFileHandle processHandle = PInvoke.OpenProcess_SafeHandle(
            PROCESS_ACCESS_RIGHTS.PROCESS_SYNCHRONIZE,
            false,
            (uint)processId);

        if (processHandle.IsInvalid)
        {
            processHandle.Dispose();
            return false;
        }

        var waitHandle = new ProcessWaitHandle(processHandle);
        _ = waitHandle.HandleRef;

        RegisteredWaitHandle registration = ThreadPool.RegisterWaitForSingleObject(
            waitHandle,
            (state, timedOut) =>
            {
                if (state is int exitedPid)
                {
                    UnwatchProcess(exitedPid);
                    ProcessExited?.Invoke(this, exitedPid);
                }
            },
            processId,
            Timeout.Infinite,
            executeOnlyOnce: true);

        var entry = new WatchedEntry(waitHandle, registration);
        if (!_watched.TryAdd(processId, entry))
        {
            registration.Unregister(null);
            waitHandle.Dispose();
        }

        return true;
    }

    public void UnwatchProcess(int processId)
    {
        if (_watched.TryRemove(processId, out WatchedEntry? entry))
        {
            entry.Registration.Unregister(null);
            entry.WaitHandle.Dispose();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (int pid in _watched.Keys.ToArray())
        {
            UnwatchProcess(pid);
        }
    }
}
