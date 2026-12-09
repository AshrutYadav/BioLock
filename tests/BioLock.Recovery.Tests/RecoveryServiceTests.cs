using System.Text;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Security;
using BioLock.Storage;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace BioLock.Recovery.Tests;

public sealed class RecoveryServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public RecoveryServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_RecoveryTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "recovery_test.db");
    }

    [Fact]
    public async Task GenerateRecoveryMaterial_Creates256BitKeyAndTenUniqueCodesWithoutPlaintext()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var notifier = new RecordingPolicyNotifier();
        var notifications = new RecordingNotificationService();
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, notifier, notifications);
        using IServiceScope scope = provider.CreateScope();

        IRecoveryService recovery = scope.ServiceProvider.GetRequiredService<IRecoveryService>();
        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();

        GeneratedRecoveryMaterial generated = await recovery.GenerateRecoveryMaterialAsync();

        string rawMaster = generated.MasterRecoveryKey.Replace("-", string.Empty, StringComparison.Ordinal);
        Assert.Equal(52, rawMaster.Length); // ceil(256 / 5) Base32 chars
        Assert.Equal(10, generated.BackupCodes.Count);
        Assert.Equal(10, generated.BackupCodes.Distinct(StringComparer.Ordinal).Count());

        RecoveryKeyVerifier storedKey = await db.RecoveryKeyVerifiers.SingleAsync(x => x.IsActive);
        Assert.False(storedKey.UserConfirmedStorage);
        Assert.DoesNotContain(rawMaster, Encoding.UTF8.GetString(storedKey.ProtectedPayload), StringComparison.Ordinal);

        await recovery.ConfirmRecoveryMaterialStoredAsync(generated.RecoveryKeyId);
        RecoveryStatusSummary status = await recovery.GetStatusAsync();
        Assert.True(status.IsRecoveryKeyConfigured);
        Assert.True(status.IsRecoveryKeyConfirmed);
        Assert.Equal(10, status.RemainingBackupCodesCount);
    }

    [Fact]
    public async Task RecoveryKeyReset_SeparatesAuthReplacesPasswordClearsPinRelocksAppsAndNotifies()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var notifier = new RecordingPolicyNotifier();
        var notifications = new RecordingNotificationService();
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, notifier, notifications);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        IRecoveryService recovery = scope.ServiceProvider.GetRequiredService<IRecoveryService>();
        IProtectedApplicationRepository appRepo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();

        await auth.SetPasswordAsync("InitialPassword!1");
        await auth.SetPinAsync("4829", "InitialPassword!1");
        GeneratedRecoveryMaterial material = await recovery.GenerateRecoveryMaterialAsync("InitialPassword!1");

        var unlockedApp = new ProtectedApplication
        {
            DisplayName = "Unlocked App",
            ExecutablePath = @"C:\Apps\Unlocked.exe",
            IsEnabled = true,
            CurrentStatus = ProtectionStatus.Unlocked,
            CreatedAtUtc = fakeTime.GetUtcNow(),
            UpdatedAtUtc = fakeTime.GetUtcNow()
        };
        await appRepo.AddAsync(unlockedApp);

        // Cannot reset without valid token
        await Assert.ThrowsAsync<BioLockSecurityException>(() =>
            recovery.CompletePasswordResetAsync(Guid.NewGuid(), "NewRecoveredPass!2"));

        // Authorize with lowercase, space-separated key to verify normalization
        string normalizedInput = material.MasterRecoveryKey.ToLowerInvariant().Replace("-", " ", StringComparison.Ordinal);
        RecoveryAuthorizationResult authz = await recovery.AuthorizeWithRecoveryKeyAsync(normalizedInput);
        Assert.True(authz.Succeeded);
        Assert.NotNull(authz.AuthorizationToken);

        RecoveryCompletionResult completion = await recovery.CompletePasswordResetAsync(
            authz.AuthorizationToken.Value,
            "NewRecoveredPass!2",
            rotateRecoveryMaterial: true);

        Assert.True(completion.Succeeded);
        Assert.NotNull(completion.RotatedRecoveryMaterial);

        // Token cannot be reused
        await Assert.ThrowsAsync<BioLockSecurityException>(() =>
            recovery.CompletePasswordResetAsync(authz.AuthorizationToken.Value, "AnotherPass!3"));

        // Old password & old PIN no longer work; new password works
        Assert.False((await auth.VerifyPasswordAsync("InitialPassword!1")).Succeeded);
        Assert.True((await auth.VerifyPasswordAsync("NewRecoveredPass!2")).Succeeded);
        AuthenticationResult pinAfterReset = await auth.VerifyPinAsync("4829");
        Assert.False(pinAfterReset.Succeeded);
        Assert.Equal(AuthenticationFailureReason.MethodDisabled, pinAfterReset.FailureReason);

        // App relocked & notified
        ProtectedApplication? reloadedApp = await appRepo.GetByIdAsync(unlockedApp.Id);
        Assert.Equal(ProtectionStatus.Locked, reloadedApp?.CurrentStatus);
        Assert.Equal(1, notifier.RelockAllCount);
        Assert.Single(notifications.Messages);
    }

    [Fact]
    public async Task BackupCode_IsStrictlySingleUseAndCannotBeReplayed()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, new RecordingPolicyNotifier(), new RecordingNotificationService());
        using IServiceScope scope = provider.CreateScope();

        IRecoveryService recovery = scope.ServiceProvider.GetRequiredService<IRecoveryService>();
        GeneratedRecoveryMaterial material = await recovery.GenerateRecoveryMaterialAsync();

        string thirdCode = material.BackupCodes[2];
        RecoveryAuthorizationResult firstUse = await recovery.AuthorizeWithBackupCodeAsync(thirdCode);
        Assert.True(firstUse.Succeeded);
        Assert.Equal(9, (await recovery.GetStatusAsync()).RemainingBackupCodesCount);

        RecoveryAuthorizationResult replayUse = await recovery.AuthorizeWithBackupCodeAsync(thirdCode);
        Assert.False(replayUse.Succeeded);
        Assert.Null(replayUse.AuthorizationToken);
    }

    [Fact]
    public async Task RecoveryRateLimiter_And_TicketExpiration_EnforceSecurityLimits()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, new RecordingPolicyNotifier(), new RecordingNotificationService());
        using IServiceScope scope = provider.CreateScope();

        IRecoveryService recovery = scope.ServiceProvider.GetRequiredService<IRecoveryService>();
        GeneratedRecoveryMaterial material = await recovery.GenerateRecoveryMaterialAsync();

        for (int i = 0; i < 4; i++)
        {
            Assert.False((await recovery.AuthorizeWithBackupCodeAsync("AAAA-BBBB-CCCC-DDDD")).Succeeded);
        }

        RecoveryAuthorizationResult fifth = await recovery.AuthorizeWithBackupCodeAsync("AAAA-BBBB-CCCC-DDDD");
        Assert.False(fifth.Succeeded);
        Assert.False(fifth.RateLimit?.IsAllowed ?? true);

        // Even valid code is blocked during cooldown
        RecoveryAuthorizationResult blockedValid = await recovery.AuthorizeWithRecoveryKeyAsync(material.MasterRecoveryKey);
        Assert.False(blockedValid.Succeeded);

        // Advance past cooldown, authorize, then expire the ticket after 6 minutes
        fakeTime.Advance(TimeSpan.FromSeconds(35));
        RecoveryAuthorizationResult validAuthz = await recovery.AuthorizeWithRecoveryKeyAsync(material.MasterRecoveryKey);
        Assert.True(validAuthz.Succeeded);

        fakeTime.Advance(TimeSpan.FromMinutes(6));
        await Assert.ThrowsAsync<BioLockSecurityException>(() =>
            recovery.CompletePasswordResetAsync(validAuthz.AuthorizationToken!.Value, "ExpiredAttempt!99"));
    }

    private async Task<ServiceProvider> BuildProviderAsync(
        FakeTimeProvider fakeTime,
        IPolicyChangeNotifier notifier,
        ISecurityNotificationService notificationService)
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddSingleton<IWindowsHelloService>(new StubHelloService());
        services.AddSingleton(notifier);
        services.AddSingleton(notificationService);
        services.AddBioLockStorage(_dbPath);
        services.AddBioLockSecurity();

        ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
        await db.Database.MigrateAsync();
        return provider;
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class StubHelloService : IWindowsHelloService
    {
        public Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(WindowsHelloAvailability.NotConfiguredForUser);
        public Task<AuthenticationResult> VerifyAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default) =>
            Task.FromResult(AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.Unavailable, "Unavailable"));
    }

    private sealed class RecordingPolicyNotifier : IPolicyChangeNotifier
    {
        public int RelockAllCount { get; private set; }
        public Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task NotifyRelockAllAsync(CancellationToken cancellationToken = default)
        {
            RelockAllCount++;
            return Task.CompletedTask;
        }
    }

    private sealed class RecordingNotificationService : ISecurityNotificationService
    {
        public List<(string Title, string Message)> Messages { get; } = [];
        public Task NotifyAsync(string title, string message, CancellationToken cancellationToken = default)
        {
            Messages.Add((title, message));
            return Task.CompletedTask;
        }
    }
}
