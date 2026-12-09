using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Models;
using BioLock.Core.Policies;

namespace BioLock.Agent.RelockScheduler;

public sealed record ProcessMatchResult(
    Guid ApplicationId,
    string DisplayName,
    string ExpectedPath,
    bool IsHashMismatch,
    bool IsCurrentlyUnlocked);

public sealed record RelockTriggerEvent(
    Guid ApplicationId,
    string DisplayName,
    RelockTriggerType Trigger,
    IReadOnlyList<int> ActiveProcessIds);

/// <summary>
/// Tracks per-application runtime lock states, PIDs, and independent relock timers.
/// </summary>
public sealed class RelockStateTracker(TimeProvider timeProvider)
{
    private sealed class TrackedAppState(ProtectedApplication entity)
    {
        public ProtectedApplication Entity { get; set; } = entity;
        public string NormalizedPath { get; set; } = NormalizePath(entity.ExecutablePath);
        public RelockPolicy Policy { get; set; } = ToPolicy(entity.RelockSettings);
        public bool IsUnlocked { get; set; }
        public HashSet<int> ActiveProcessIds { get; } = [];
        public Dictionary<int, nint> SuspendedProcesses { get; } = [];
        public DateTimeOffset? ForegroundEnteredAtUtc { get; set; }
        public DateTimeOffset? BackgroundSinceUtc { get; set; }
    }

    private readonly Lock _gate = new();
    private readonly Dictionary<Guid, TrackedAppState> _apps = [];

    public bool HasAnyLockedEnabledApp
    {
        get
        {
            lock (_gate)
            {
                return _apps.Values.Any(a => a.Entity.IsEnabled && !a.IsUnlocked);
            }
        }
    }

    public int ActiveEnabledAppCount
    {
        get
        {
            lock (_gate)
            {
                return _apps.Values.Count(a => a.Entity.IsEnabled);
            }
        }
    }

    public IReadOnlyList<(int ProcessId, nint WindowHandle)> SyncPolicies(IReadOnlyList<ProtectedApplication> latestApps)
    {
        ArgumentNullException.ThrowIfNull(latestApps);

        var toRelease = new List<(int, nint)>();
        lock (_gate)
        {
            var incomingIds = new HashSet<Guid>(latestApps.Select(a => a.Id));

            foreach (Guid removedId in _apps.Keys.Where(id => !incomingIds.Contains(id)).ToList())
            {
                TrackedAppState removed = _apps[removedId];
                toRelease.AddRange(removed.SuspendedProcesses.Select(kv => (kv.Key, kv.Value)));
                _apps.Remove(removedId);
            }

            RelockPolicy sharedPolicy = ToPolicy(latestApps.FirstOrDefault(a => a.RelockSettings is not null)?.RelockSettings);

            foreach (ProtectedApplication app in latestApps)
            {
                if (_apps.TryGetValue(app.Id, out TrackedAppState? existing))
                {
                    existing.Entity = app;
                    existing.NormalizedPath = NormalizePath(app.ExecutablePath);
                    existing.Policy = sharedPolicy;

                    if (!app.IsEnabled)
                    {
                        toRelease.AddRange(existing.SuspendedProcesses.Select(kv => (kv.Key, kv.Value)));
                        existing.SuspendedProcesses.Clear();
                        existing.IsUnlocked = false;
                        existing.ForegroundEnteredAtUtc = null;
                        existing.BackgroundSinceUtc = null;
                    }
                }
                else
                {
                    var created = new TrackedAppState(app)
                    {
                        Policy = sharedPolicy
                    };
                    _apps[app.Id] = created;
                }
            }
        }

        return toRelease;
    }

    public ProcessMatchResult? MatchProcess(ProcessIdentity process)
    {
        ArgumentNullException.ThrowIfNull(process);
        if (string.IsNullOrWhiteSpace(process.ExecutablePath))
        {
            return null;
        }

        string normalized = NormalizePath(process.ExecutablePath);
        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                if (!state.Entity.IsEnabled)
                {
                    continue;
                }

                bool pathMatch = string.Equals(state.NormalizedPath, normalized, StringComparison.OrdinalIgnoreCase);
                bool hashMatch = !string.IsNullOrWhiteSpace(state.Entity.ExecutableSha256)
                    && !string.IsNullOrWhiteSpace(process.Sha256Hash)
                    && string.Equals(state.Entity.ExecutableSha256, process.Sha256Hash, StringComparison.OrdinalIgnoreCase);

                if (pathMatch || hashMatch)
                {
                    bool hashMismatch = pathMatch
                        && !string.IsNullOrWhiteSpace(state.Entity.ExecutableSha256)
                        && !string.IsNullOrWhiteSpace(process.Sha256Hash)
                        && !string.Equals(state.Entity.ExecutableSha256, process.Sha256Hash, StringComparison.OrdinalIgnoreCase);

                    state.ActiveProcessIds.Add(process.ProcessId);
                    return new ProcessMatchResult(
                        state.Entity.Id,
                        state.Entity.DisplayName,
                        state.NormalizedPath,
                        hashMismatch,
                        state.IsUnlocked);
                }
            }
        }

        return null;
    }

    public ProcessMatchResult? MatchProcessId(int processId)
    {
        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                if (state.Entity.IsEnabled && state.ActiveProcessIds.Contains(processId))
                {
                    return new ProcessMatchResult(
                        state.Entity.Id,
                        state.Entity.DisplayName,
                        state.NormalizedPath,
                        IsHashMismatch: false,
                        state.IsUnlocked);
                }
            }
        }

        return null;
    }

    public bool IsProcessSuspended(Guid appId, int processId)
    {
        lock (_gate)
        {
            return _apps.TryGetValue(appId, out TrackedAppState? state) && state.SuspendedProcesses.ContainsKey(processId);
        }
    }

    public bool HasSuspendedProcesses(Guid appId)
    {
        lock (_gate)
        {
            return _apps.TryGetValue(appId, out TrackedAppState? state) && state.SuspendedProcesses.Count > 0;
        }
    }

    public void ReconcileActiveProcesses(IReadOnlySet<int> liveProcessIds)
    {
        ArgumentNullException.ThrowIfNull(liveProcessIds);

        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                state.ActiveProcessIds.RemoveWhere(pid => !liveProcessIds.Contains(pid));
                foreach (int deadPid in state.SuspendedProcesses.Keys.Where(pid => !liveProcessIds.Contains(pid)).ToList())
                {
                    state.SuspendedProcesses.Remove(deadPid);
                }
            }
        }
    }

    public void RecordSuspended(Guid appId, int processId, nint windowHandle)
    {
        lock (_gate)
        {
            if (_apps.TryGetValue(appId, out TrackedAppState? state))
            {
                state.ActiveProcessIds.Add(processId);
                state.SuspendedProcesses[processId] = windowHandle;
            }
        }
    }

    public IReadOnlyList<(int ProcessId, nint WindowHandle)> MarkUnlocked(Guid appId, int? foregroundProcessId)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (_gate)
        {
            if (!_apps.TryGetValue(appId, out TrackedAppState? state))
            {
                return [];
            }

            state.IsUnlocked = true;
            state.BackgroundSinceUtc = null;
            state.ForegroundEnteredAtUtc = foregroundProcessId is { } fg && state.ActiveProcessIds.Contains(fg)
                ? now
                : null;

            if (state.BackgroundSinceUtc is null && state.ForegroundEnteredAtUtc is null)
            {
                state.BackgroundSinceUtc = now;
            }

            List<(int, nint)> suspended = state.SuspendedProcesses.Select(kv => (kv.Key, kv.Value)).ToList();
            state.SuspendedProcesses.Clear();
            return suspended;
        }
    }

    public IReadOnlyList<int> MarkLocked(Guid appId)
    {
        lock (_gate)
        {
            if (!_apps.TryGetValue(appId, out TrackedAppState? state))
            {
                return [];
            }

            state.IsUnlocked = false;
            state.ForegroundEnteredAtUtc = null;
            state.BackgroundSinceUtc = null;
            return state.ActiveProcessIds.ToList();
        }
    }

    public IReadOnlyList<RelockTriggerEvent> OnProcessExited(int processId)
    {
        var triggered = new List<RelockTriggerEvent>();
        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                bool removed = state.ActiveProcessIds.Remove(processId);
                state.SuspendedProcesses.Remove(processId);

                if (removed &&
                    state.IsUnlocked &&
                    state.Policy.RelockOnAppExit &&
                    state.ActiveProcessIds.Count == 0)
                {
                    state.IsUnlocked = false;
                    state.ForegroundEnteredAtUtc = null;
                    state.BackgroundSinceUtc = null;
                    triggered.Add(new RelockTriggerEvent(
                        state.Entity.Id,
                        state.Entity.DisplayName,
                        RelockTriggerType.ApplicationExit,
                        []));
                }
            }
        }

        return triggered;
    }

    public IReadOnlyList<RelockTriggerEvent> OnSessionLocked()
    {
        var triggered = new List<RelockTriggerEvent>();
        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                if (state.Entity.IsEnabled && state.IsUnlocked && state.Policy.RelockOnSessionLock)
                {
                    state.IsUnlocked = false;
                    state.ForegroundEnteredAtUtc = null;
                    state.BackgroundSinceUtc = null;
                    triggered.Add(new RelockTriggerEvent(
                        state.Entity.Id,
                        state.Entity.DisplayName,
                        RelockTriggerType.SessionLock,
                        state.ActiveProcessIds.ToList()));
                }
            }
        }

        return triggered;
    }

    public IReadOnlyList<RelockTriggerEvent> EvaluateInactivity(int? foregroundProcessId, TimeSpan systemIdleDuration)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        var triggered = new List<RelockTriggerEvent>();

        lock (_gate)
        {
            foreach (TrackedAppState state in _apps.Values)
            {
                if (!state.Entity.IsEnabled || !state.IsUnlocked)
                {
                    continue;
                }

                if (state.Policy.ShouldRelockOnSystemInactivity(systemIdleDuration))
                {
                    triggered.Add(RelockAndBuildEvent(state, RelockTriggerType.SystemInactivity));
                    continue;
                }

                bool isForeground = foregroundProcessId is { } fg && state.ActiveProcessIds.Contains(fg);
                if (isForeground)
                {
                    state.BackgroundSinceUtc = null;
                    state.ForegroundEnteredAtUtc ??= now;

                    TimeSpan focusDuration = now - state.ForegroundEnteredAtUtc.Value;
                    TimeSpan inAppIdle = systemIdleDuration < focusDuration ? systemIdleDuration : focusDuration;

                    if (state.Policy.ShouldRelockOnInAppInactivity(inAppIdle))
                    {
                        triggered.Add(RelockAndBuildEvent(state, RelockTriggerType.InAppInactivity));
                    }
                }
                else
                {
                    state.ForegroundEnteredAtUtc = null;
                    state.BackgroundSinceUtc ??= now;

                    TimeSpan backgroundDuration = now - state.BackgroundSinceUtc.Value;
                    if (state.Policy.ShouldRelockOnBackgroundDuration(backgroundDuration))
                    {
                        triggered.Add(RelockAndBuildEvent(state, RelockTriggerType.BackgroundInactivity));
                    }
                }
            }
        }

        return triggered;
    }

    public IReadOnlyList<(Guid AppId, string DisplayName, string ExecutablePath, int ProcessId)> GetPendingUnlocks()
    {
        lock (_gate)
        {
            var results = new List<(Guid, string, string, int)>();
            foreach (TrackedAppState state in _apps.Values)
            {
                if (!state.IsUnlocked && state.SuspendedProcesses.Count > 0)
                {
                    int firstPid = state.SuspendedProcesses.Keys.First();
                    results.Add((state.Entity.Id, state.Entity.DisplayName, state.Entity.ExecutablePath, firstPid));
                }
            }

            return results;
        }
    }

    private static RelockTriggerEvent RelockAndBuildEvent(TrackedAppState state, RelockTriggerType trigger)
    {
        state.IsUnlocked = false;
        state.ForegroundEnteredAtUtc = null;
        state.BackgroundSinceUtc = null;
        return new RelockTriggerEvent(
            state.Entity.Id,
            state.Entity.DisplayName,
            trigger,
            state.ActiveProcessIds.ToList());
    }

    private static RelockPolicy ToPolicy(ApplicationRelockSettings? s) =>
        s is null
            ? RelockPolicy.Default
            : new RelockPolicy(
                s.RelockOnSessionLock,
                s.RelockOnAppExit,
                s.InAppInactivitySeconds is > 0 ? TimeSpan.FromSeconds(s.InAppInactivitySeconds.Value) : null,
                s.BackgroundInactivitySeconds is > 0 ? TimeSpan.FromSeconds(s.BackgroundInactivitySeconds.Value) : null,
                s.SystemInactivitySeconds is > 0 ? TimeSpan.FromSeconds(s.SystemInactivitySeconds.Value) : null);

    private static string NormalizePath(string path)
    {
        try
        {
            return Path.GetFullPath(path);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return path;
        }
    }
}
