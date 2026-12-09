using System.Diagnostics;
using BioLock.Core.Enums;
using BioLock.Core.Models;
using BioLock.Enforcement.ApplicationControl;
using BioLock.Enforcement.Recovery;
using BioLock.Windows.Processes;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace BioLock.Enforcement.Tests;

public sealed class EnforcementFoundationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _recoveryPath;

    public EnforcementFoundationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_EnfTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _recoveryPath = Path.Combine(_tempDir, "suspended-recovery.json");
    }

    [Fact]
    public async Task EnforceLockAsync_OnSystemProcess_ReportsElevationUnsupportedInsteadOfThrowing()
    {
        var controller = new NativeProcessController();
        var engine = new HybridEnforcementEngine(controller, NullLogger<HybridEnforcementEngine>.Instance);

        EnforcementResult result = await engine.EnforceLockAsync(processId: 4, primaryWindowHandle: 0);

        Assert.False(result.Succeeded);
        Assert.True(result.IsElevationBlocked);
        Assert.Equal(ProtectionStatus.ElevationUnsupported, result.ResultingStatus);
        Assert.Equal(0, engine.SuspendedProcessCount);
    }

    [Fact]
    public async Task HybridEngine_And_CrashRecoveryStore_SuspendAndRecoverRealChildProcess()
    {
        var controller = new NativeProcessController();
        var engine = new HybridEnforcementEngine(controller, NullLogger<HybridEnforcementEngine>.Instance);
        var storeWriter = new CrashRecoveryStore(NullLogger<CrashRecoveryStore>.Instance, _recoveryPath);

        using var child = Process.Start(new ProcessStartInfo(
            "powershell.exe",
            "-NoProfile -NonInteractive -Command \"Start-Sleep -Seconds 15\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false
        })!;

        try
        {
            await Task.Delay(250);
            EnforcementResult locked = await engine.EnforceLockAsync(child.Id, 0);
            Assert.True(locked.Succeeded);
            Assert.Equal(ProtectionStatus.Suspended, locked.ResultingStatus);

            storeWriter.RecordSuspended(child.Id, 0, Guid.NewGuid());
            Assert.True(File.Exists(_recoveryPath));

            child.Refresh();
            Assert.Contains(child.Threads.Cast<ProcessThread>(), t =>
                t.ThreadState == System.Diagnostics.ThreadState.Wait &&
                t.WaitReason == ThreadWaitReason.Suspended);

            // Simulate a fresh agent process restarting after crash and resuming orphaned suspended PIDs
            var storeOnRestart = new CrashRecoveryStore(NullLogger<CrashRecoveryStore>.Instance, _recoveryPath);
            int recovered = storeOnRestart.RecoverOrphanedProcesses(controller);
            Assert.Equal(1, recovered);
            Assert.False(File.Exists(_recoveryPath));

            await Task.Delay(150);
            child.Refresh();
            Assert.False(child.HasExited);
            Assert.DoesNotContain(child.Threads.Cast<ProcessThread>(), t =>
                t.ThreadState == System.Diagnostics.ThreadState.Wait &&
                t.WaitReason == ThreadWaitReason.Suspended);
        }
        finally
        {
            try
            {
                controller.ResumeProcess(child.Id);
                if (!child.HasExited)
                {
                    child.Kill(entireProcessTree: true);
                    child.WaitForExit(3000);
                }
            }
            catch { }
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class CountingProcessController : INativeProcessController
    {
        public int SuspendCount { get; private set; }
        public int ResumeCount { get; private set; }

        public (bool Succeeded, int Win32Error, int NtStatus, bool IsAccessDenied) SuspendProcess(int processId)
        {
            SuspendCount++;
            return (true, 0, 0, false);
        }

        public (bool Succeeded, int Win32Error, int NtStatus) ResumeProcess(int processId)
        {
            ResumeCount++;
            return (true, 0, 0);
        }

        public bool HideWindow(nint windowHandle) => windowHandle != 0;
        public bool ShowWindowNormal(nint windowHandle) => windowHandle != 0;
        public bool IsWindowMinimized(nint windowHandle) => false;
        public nint FindPrimaryVisibleWindow(int processId, bool excludeMinimized = false) => 0;
    }

    [Fact]
    public async Task EnforceLockAsync_CalledMultipleTimesOnSamePid_SuspendsOnlyOnce()
    {
        var controller = new CountingProcessController();
        var engine = new HybridEnforcementEngine(controller, NullLogger<HybridEnforcementEngine>.Instance);

        EnforcementResult first = await engine.EnforceLockAsync(processId: 12345, primaryWindowHandle: 0);
        EnforcementResult second = await engine.EnforceLockAsync(processId: 12345, primaryWindowHandle: 999);
        EnforcementResult third = await engine.EnforceLockAsync(processId: 12345, primaryWindowHandle: 999);

        Assert.True(first.Succeeded);
        Assert.True(second.Succeeded);
        Assert.True(third.Succeeded);
        Assert.Equal(1, controller.SuspendCount);
        Assert.Equal(1, engine.SuspendedProcessCount);

        bool released = await engine.ReleaseLockAsync(processId: 12345, primaryWindowHandle: 0);
        Assert.True(released);
        Assert.Equal(1, controller.ResumeCount);
        Assert.Equal(0, engine.SuspendedProcessCount);
    }
}
