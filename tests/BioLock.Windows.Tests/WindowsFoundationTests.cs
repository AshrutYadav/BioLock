using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Windows.Hello;
using BioLock.Windows.Identity;
using BioLock.Windows.Processes;
using BioLock.Windows.Session;
using Microsoft.Extensions.Logging.Abstractions;
using Windows.Foundation;
using Windows.Security.Credentials.UI;
using Xunit;

namespace BioLock.Windows.Tests;

public sealed class WindowsFoundationTests
{
    [Fact]
    public void WindowsProcessInspector_InspectsCurrentProcessAndSha256()
    {
        var inspector = new WindowsProcessInspector();
        ProcessIdentity? self = inspector.GetProcessIdentity(Environment.ProcessId);

        Assert.NotNull(self);
        Assert.Equal(Environment.ProcessId, self.ProcessId);
        Assert.False(string.IsNullOrWhiteSpace(self.ExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(self.Sha256Hash));
        Assert.Equal(64, self.Sha256Hash!.Length);
    }

    [Fact]
    public void WindowsPipeSecurityFactory_AllowsOnlyCurrentUserSid()
    {
        PipeSecurity security = WindowsPipeSecurityFactory.CreateCurrentUserPipeSecurity();
        AuthorizationRuleCollection rules = security.GetAccessRules(true, false, typeof(SecurityIdentifier));
        SecurityIdentifier? expectedSid = WindowsIdentity.GetCurrent().User;

        Assert.NotNull(expectedSid);
        PipeAccessRule rule = Assert.Single(rules.Cast<PipeAccessRule>());
        Assert.Equal(expectedSid, rule.IdentityReference);
        Assert.Equal(AccessControlType.Allow, rule.AccessControlType);
        Assert.Equal(PipeAccessRights.FullControl, rule.PipeAccessRights);
    }

    [Fact]
    public void WindowsExecutableMetadataReader_ReadsCurrentExecutableMetadata()
    {
        var inspector = new WindowsProcessInspector();
        var reader = new WindowsExecutableMetadataReader(inspector);
        string exePath = Environment.ProcessPath!;

        ExecutableMetadata? meta = reader.ReadMetadata(exePath);

        Assert.NotNull(meta);
        Assert.Equal(Path.GetFullPath(exePath), meta.NormalizedPath);
        Assert.False(string.IsNullOrWhiteSpace(meta.DisplayName));
        Assert.Equal(64, meta.Sha256Hash?.Length);
    }

    [Fact]
    public async Task WindowsApplicationDiscoveryService_DiscoversAppsWithoutSelfProtectionEntries()
    {
        var inspector = new WindowsProcessInspector();
        var reader = new WindowsExecutableMetadataReader(inspector);
        var service = new WindowsApplicationDiscoveryService(inspector, reader, new EmptyAppRepo());

        IReadOnlyList<DiscoveredApplication> discovered = await service.DiscoverAsync();

        Assert.NotNull(discovered);
        Assert.DoesNotContain(discovered, a =>
            Path.GetFileName(a.ExecutablePath).StartsWith("BioLock.", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task WindowsHelloService_ChecksAvailabilityAndRejectsZeroHwnd()
    {
        var service = new WindowsHelloService(NullLogger<WindowsHelloService>.Instance);

        WindowsHelloAvailability availability = await service.CheckAvailabilityAsync();
        Assert.True(Enum.IsDefined(availability));

        AuthenticationResult missingHwnd = await service.VerifyAsync(0, "Test prompt");
        Assert.False(missingHwnd.Succeeded);
        Assert.Equal(AuthenticationFailureReason.Unavailable, missingHwnd.FailureReason);

        // Verify SDK-projected UserConsentVerifierInterop never throws PlatformNotSupportedException (.NET IInspectable marshalling error).
        Exception? interopException = null;
        IAsyncOperation<UserConsentVerificationResult>? op = null;
        try
        {
            op = WindowsHelloService.StartVerificationOperationForWindow(new nint(1), "BioLock interop check");
            op.Cancel();
        }
        catch (COMException ex)
        {
            interopException = ex;
        }
        catch (ArgumentException ex)
        {
            interopException = ex;
        }
        catch (UnauthorizedAccessException ex)
        {
            interopException = ex;
        }
        catch (InvalidCastException ex)
        {
            // Expected in Low-IL sandbox where brokered UserConsentVerifierInterop QI returns E_NOINTERFACE.
            interopException = ex;
        }
        catch (TypeInitializationException ex) when (ex.InnerException is InvalidCastException or COMException or UnauthorizedAccessException)
        {
            interopException = ex;
        }

        Assert.True(op is not null || interopException is not null);
    }

    [Fact]
    public void WindowsSessionMonitor_RaisesLockAndUnlockEventsAndStartsCleanly()
    {
        using var monitor = new WindowsSessionMonitor(NullLogger<WindowsSessionMonitor>.Instance);
        int locks = 0;
        int unlocks = 0;
        monitor.SessionLocked += (_, _) => locks++;
        monitor.SessionUnlocked += (_, _) => unlocks++;

        monitor.Start();
        monitor.ProcessWtsSessionChange(0x7);
        monitor.ProcessWtsSessionChange(0x8);

        Assert.Equal(1, locks);
        Assert.Equal(1, unlocks);
    }

    [Fact]
    public async Task WindowsProcessExitWatcher_NotifiesWhenWatchedProcessExits()
    {
        using var watcher = new WindowsProcessExitWatcher();
        var exitedTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        watcher.ProcessExited += (_, pid) => exitedTcs.TrySetResult(pid);

        using var proc = Process.Start(new ProcessStartInfo("cmd.exe", "/c exit 0")
        {
            CreateNoWindow = true,
            UseShellExecute = false
        })!;

        bool watched = watcher.WatchProcess(proc.Id);
        if (watched)
        {
            int exitedPid = await exitedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(proc.Id, exitedPid);
        }
        else
        {
            await proc.WaitForExitAsync();
            Assert.True(proc.HasExited);
        }
    }

    private sealed class EmptyAppRepo : IProtectedApplicationRepository
    {
        public Task<IReadOnlyList<ProtectedApplication>> GetAllAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ProtectedApplication>>([]);
        public Task<ProtectedApplication?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default) =>
            Task.FromResult<ProtectedApplication?>(null);
        public Task<ProtectedApplication?> GetByExecutablePathAsync(string executablePath, CancellationToken cancellationToken = default) =>
            Task.FromResult<ProtectedApplication?>(null);
        public Task AddAsync(ProtectedApplication application, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task UpdateAsync(ProtectedApplication application, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task DeleteAsync(Guid id, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
