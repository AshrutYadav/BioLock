using BioLock.Agent.RelockScheduler;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Models;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace BioLock.Agent.Tests;

public sealed class RelockStateTrackerTests
{
    private static ProtectedApplication CreateApp(
        string path = @"C:\Apps\Demo.exe",
        string sha = "AABBCC",
        bool relockSession = true,
        bool relockExit = true,
        int? inAppSec = 60,
        int? bgSec = 120,
        int? sysSec = 300)
    {
        var id = Guid.NewGuid();
        return new ProtectedApplication
        {
            Id = id,
            DisplayName = "Demo",
            ExecutablePath = path,
            ExecutableSha256 = sha,
            IsEnabled = true,
            RelockSettings = new ApplicationRelockSettings
            {
                ProtectedApplicationId = id,
                RelockOnSessionLock = relockSession,
                RelockOnAppExit = relockExit,
                InAppInactivitySeconds = inAppSec,
                BackgroundInactivitySeconds = bgSec,
                SystemInactivitySeconds = sysSec
            }
        };
    }

    [Fact]
    public void InAppInactivity_ResetsOnFocusSwitchAndRelocksAfterInAppIdleLimit()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var tracker = new RelockStateTracker(time);
        ProtectedApplication app = CreateApp(inAppSec: 60, bgSec: null, sysSec: null);
        tracker.SyncPolicies([app]);

        tracker.MatchProcess(new ProcessIdentity(1001, 1, "Demo.exe", app.ExecutablePath, app.ExecutableSha256, false));
        tracker.MarkUnlocked(app.Id, foregroundProcessId: 9999);

        // User was idle in another app for 5 minutes, then Alt-Tabs into Demo at t=5m
        time.Advance(TimeSpan.FromMinutes(5));
        IReadOnlyList<RelockTriggerEvent> onSwitch = tracker.EvaluateInactivity(foregroundProcessId: 1001, TimeSpan.FromMinutes(5));
        Assert.Empty(onSwitch);

        // After 59s in-app, still unlocked
        time.Advance(TimeSpan.FromSeconds(59));
        Assert.Empty(tracker.EvaluateInactivity(foregroundProcessId: 1001, TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(59)));

        // At 60s in-app idle, relocks!
        time.Advance(TimeSpan.FromSeconds(1));
        RelockTriggerEvent ev = Assert.Single(tracker.EvaluateInactivity(foregroundProcessId: 1001, TimeSpan.FromMinutes(6)));
        Assert.Equal(RelockTriggerType.InAppInactivity, ev.Trigger);
    }

    [Fact]
    public void BackgroundInactivity_RelocksEvenWhenUserIsActiveElsewhere()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var tracker = new RelockStateTracker(time);
        ProtectedApplication app = CreateApp(inAppSec: null, bgSec: 120, sysSec: null);
        tracker.SyncPolicies([app]);

        tracker.MatchProcess(new ProcessIdentity(2001, 1, "Demo.exe", app.ExecutablePath, app.ExecutableSha256, false));
        tracker.MarkUnlocked(app.Id, foregroundProcessId: 2001);

        // Switch away to another active app (systemIdle = 0s)
        Assert.Empty(tracker.EvaluateInactivity(foregroundProcessId: 8888, systemIdleDuration: TimeSpan.Zero));
        time.Advance(TimeSpan.FromSeconds(119));
        Assert.Empty(tracker.EvaluateInactivity(foregroundProcessId: 8888, systemIdleDuration: TimeSpan.Zero));

        time.Advance(TimeSpan.FromSeconds(1));
        RelockTriggerEvent ev = Assert.Single(tracker.EvaluateInactivity(foregroundProcessId: 8888, systemIdleDuration: TimeSpan.Zero));
        Assert.Equal(RelockTriggerType.BackgroundInactivity, ev.Trigger);
    }

    [Fact]
    public void SystemInactivity_SessionLock_And_AppExit_TriggerIndependently()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var tracker = new RelockStateTracker(time);
        ProtectedApplication app = CreateApp(inAppSec: null, bgSec: null, sysSec: 300);
        tracker.SyncPolicies([app]);

        // System inactivity
        tracker.MatchProcess(new ProcessIdentity(3001, 1, "Demo.exe", app.ExecutablePath, app.ExecutableSha256, false));
        tracker.MarkUnlocked(app.Id, foregroundProcessId: 3001);
        RelockTriggerEvent sysEv = Assert.Single(tracker.EvaluateInactivity(3001, TimeSpan.FromMinutes(5)));
        Assert.Equal(RelockTriggerType.SystemInactivity, sysEv.Trigger);

        // Session lock
        tracker.MarkUnlocked(app.Id, foregroundProcessId: 3001);
        RelockTriggerEvent lockEv = Assert.Single(tracker.OnSessionLocked());
        Assert.Equal(RelockTriggerType.SessionLock, lockEv.Trigger);

        // App exit with 2 instances: first exit keeps unlocked, second exit relocks
        tracker.MatchProcess(new ProcessIdentity(3002, 1, "Demo.exe", app.ExecutablePath, app.ExecutableSha256, false));
        tracker.MarkUnlocked(app.Id, foregroundProcessId: 3001);
        Assert.Empty(tracker.OnProcessExited(3001));
        RelockTriggerEvent exitEv = Assert.Single(tracker.OnProcessExited(3002));
        Assert.Equal(RelockTriggerType.ApplicationExit, exitEv.Trigger);
    }

    [Fact]
    public void MatchProcess_DetectsRenamedCopyBySha256AndFlagsHashMismatch()
    {
        var tracker = new RelockStateTracker(TimeProvider.System);
        ProtectedApplication app = CreateApp(path: @"C:\Apps\Demo.exe", sha: "DEAD1234");
        tracker.SyncPolicies([app]);

        ProcessMatchResult? renamedCopy = tracker.MatchProcess(
            new ProcessIdentity(4001, 1, "Copy.exe", @"C:\Temp\Copy.exe", "DEAD1234", false));
        Assert.NotNull(renamedCopy);
        Assert.Equal(app.Id, renamedCopy.ApplicationId);
        Assert.False(renamedCopy.IsHashMismatch);

        ProcessMatchResult? swappedBinary = tracker.MatchProcess(
            new ProcessIdentity(4002, 1, "Demo.exe", @"C:\Apps\Demo.exe", "BADBEEF", false));
        Assert.NotNull(swappedBinary);
        Assert.True(swappedBinary.IsHashMismatch);
    }

    [Fact]
    public void ReconcileActiveProcesses_RemovesExitedPids()
    {
        var tracker = new RelockStateTracker(TimeProvider.System);
        ProtectedApplication app = CreateApp();
        tracker.SyncPolicies([app]);

        tracker.MatchProcess(new ProcessIdentity(5001, 1, "Demo.exe", app.ExecutablePath, app.ExecutableSha256, false));
        tracker.RecordSuspended(app.Id, 5001, windowHandle: 123);
        Assert.True(tracker.IsProcessSuspended(app.Id, 5001));

        tracker.ReconcileActiveProcesses(new HashSet<int> { 9999 });

        Assert.False(tracker.IsProcessSuspended(app.Id, 5001));
        Assert.Null(tracker.MatchProcessId(5001));
    }

    [Fact]
    public void SyncPolicies_AppliesSameRelockPolicyToAllApps()
    {
        var time = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var tracker = new RelockStateTracker(time);
        ProtectedApplication app1 = CreateApp(path: @"C:\Apps\App1.exe", sha: "AAA", inAppSec: null, bgSec: 60, sysSec: null);
        ProtectedApplication app2 = CreateApp(path: @"C:\Apps\App2.exe", sha: "BBB", inAppSec: null, bgSec: 600, sysSec: null);
        tracker.SyncPolicies([app1, app2]);

        tracker.MatchProcess(new ProcessIdentity(6001, 1, "App1.exe", app1.ExecutablePath, app1.ExecutableSha256, false));
        tracker.MatchProcess(new ProcessIdentity(6002, 1, "App2.exe", app2.ExecutablePath, app2.ExecutableSha256, false));
        tracker.MarkUnlocked(app1.Id, foregroundProcessId: 6001);
        tracker.MarkUnlocked(app2.Id, foregroundProcessId: 6002);

        // Switch away to another app to start background inactivity timer for both apps
        Assert.Empty(tracker.EvaluateInactivity(foregroundProcessId: 9999, systemIdleDuration: TimeSpan.Zero));

        time.Advance(TimeSpan.FromSeconds(60));
        IReadOnlyList<RelockTriggerEvent> triggers = tracker.EvaluateInactivity(foregroundProcessId: 9999, systemIdleDuration: TimeSpan.Zero);

        Assert.Equal(2, triggers.Count);
        Assert.All(triggers, t => Assert.Equal(RelockTriggerType.BackgroundInactivity, t.Trigger));
    }
}
