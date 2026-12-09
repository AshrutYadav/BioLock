using System.Text;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Security.Authentication;
using BioLock.Storage;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace BioLock.Security.Tests;

public sealed class AuthenticationSecurityTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public AuthenticationSecurityTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_AuthTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "auth_test.db");
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("        ")]
    [InlineData("short7")]
    public void ValidatePassword_RejectsInvalidPasswords(string? candidate)
    {
        Assert.Throws<BioLockSecurityException>(() => CredentialPolicyValidator.ValidatePassword(candidate));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("123")]
    [InlineData("1234567890123")]
    [InlineData("12ab")]
    [InlineData("0000")]
    [InlineData("777777")]
    [InlineData("1234")]
    [InlineData("654321")]
    [InlineData("1212")]
    public void ValidatePin_RejectsWeakAndMalformedPins(string? candidate)
    {
        Assert.Throws<BioLockSecurityException>(() => CredentialPolicyValidator.ValidatePin(candidate));
    }

    [Theory]
    [InlineData("4829")]
    [InlineData("839201")]
    [InlineData("90471528")]
    public void ValidatePin_AcceptsStrongNumericPins(string candidate)
    {
        CredentialPolicyValidator.ValidatePin(candidate);
    }

    [Fact]
    public async Task PasswordLifecycle_ProtectsVerifierAtRestAndRotatesCleanly()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero));
        var fakeHello = new StubWindowsHelloService(WindowsHelloAvailability.Available);
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, fakeHello);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();

        const string initialSecret = "StrongPassphrase!91";
        await auth.SetPasswordAsync(initialSecret);

        CredentialVerifier stored = await db.CredentialVerifiers.SingleAsync(x => x.IsActive);
        Assert.DoesNotContain(initialSecret, Encoding.UTF8.GetString(stored.ProtectedPayload), StringComparison.Ordinal);

        Assert.True((await auth.VerifyPasswordAsync(initialSecret)).Succeeded);
        Assert.False((await auth.VerifyPasswordAsync("WrongPassword!91")).Succeeded);

        await Assert.ThrowsAsync<BioLockSecurityException>(() => auth.SetPasswordAsync("RotatedPass!92", "WrongCurrent!91"));

        await auth.SetPasswordAsync("RotatedPass!92", initialSecret);
        Assert.False((await auth.VerifyPasswordAsync(initialSecret)).Succeeded);
        Assert.True((await auth.VerifyPasswordAsync("RotatedPass!92")).Succeeded);
    }

    [Fact]
    public async Task PinLifecycle_VerifiesAndRequiresPasswordFallbackToDisable()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero));
        var fakeHello = new StubWindowsHelloService(WindowsHelloAvailability.NotConfiguredForUser);
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, fakeHello);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        await auth.SetPinAsync("4829");

        Assert.True((await auth.VerifyPinAsync("4829")).Succeeded);
        await Assert.ThrowsAsync<BioLockSecurityException>(() => auth.DisablePinAsync("4829"));

        await auth.SetPasswordAsync("BackupPassword!88");
        await auth.DisablePinAsync("BackupPassword!88");

        AuthenticationResult disabledResult = await auth.VerifyPinAsync("4829");
        Assert.False(disabledResult.Succeeded);
        Assert.Equal(AuthenticationFailureReason.MethodDisabled, disabledResult.FailureReason);
    }

    [Fact]
    public async Task RateLimiter_AppliesExponentialLockoutAndResetsOnSuccess()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero));
        var fakeHello = new StubWindowsHelloService(WindowsHelloAvailability.Available);
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, fakeHello);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        await auth.SetPasswordAsync("MasterSecret!2026");

        for (int i = 0; i < 4; i++)
        {
            AuthenticationResult fail = await auth.VerifyPasswordAsync("BadAttempt");
            Assert.False(fail.Succeeded);
            Assert.Equal(AuthenticationFailureReason.InvalidCredentials, fail.FailureReason);
        }

        AuthenticationResult fifthFail = await auth.VerifyPasswordAsync("BadAttempt");
        Assert.Equal(AuthenticationFailureReason.RateLimited, fifthFail.FailureReason);
        Assert.Equal(fakeTime.GetUtcNow().AddSeconds(30), fifthFail.RateLimit?.RetryAfterUtc);

        fakeTime.Advance(TimeSpan.FromSeconds(10));
        AuthenticationResult blockedDuringCooldown = await auth.VerifyPasswordAsync("MasterSecret!2026");
        Assert.False(blockedDuringCooldown.Succeeded);
        Assert.Equal(AuthenticationFailureReason.RateLimited, blockedDuringCooldown.FailureReason);

        fakeTime.Advance(TimeSpan.FromSeconds(21));
        AuthenticationResult sixthFail = await auth.VerifyPasswordAsync("BadAttempt");
        Assert.Equal(AuthenticationFailureReason.RateLimited, sixthFail.FailureReason);
        Assert.Equal(fakeTime.GetUtcNow().AddSeconds(60), sixthFail.RateLimit?.RetryAfterUtc);

        fakeTime.Advance(TimeSpan.FromSeconds(61));
        AuthenticationResult unlocked = await auth.VerifyPasswordAsync("MasterSecret!2026");
        Assert.True(unlocked.Succeeded);

        AuthenticationStatusSummary status = await auth.GetStatusAsync();
        Assert.Equal(0, status.FailedAttempts);
        Assert.Null(status.LockoutUntilUtc);
    }

    [Fact]
    public async Task WindowsHello_RequiresPasswordFallbackAndDoesNotPenalizeCancel()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 10, 0, 0, TimeSpan.Zero));
        var fakeHello = new StubWindowsHelloService(WindowsHelloAvailability.Available);
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime, fakeHello);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();

        await Assert.ThrowsAsync<BioLockSecurityException>(() => auth.SetWindowsHelloEnabledAsync(true));

        await auth.SetPasswordAsync("FallbackPass!2026");
        await auth.SetWindowsHelloEnabledAsync(true);

        fakeHello.NextVerifyResult = AuthenticationResult.Failure(
            AuthenticationMethodType.WindowsHello,
            AuthenticationFailureReason.Canceled,
            "Canceled");
        AuthenticationResult cancelRes = await auth.VerifyWindowsHelloAsync(1234, "Unlock");
        Assert.Equal(AuthenticationFailureReason.Canceled, cancelRes.FailureReason);
        Assert.Equal(0, (await auth.GetStatusAsync()).FailedAttempts);

        fakeHello.NextVerifyResult = AuthenticationResult.Success(AuthenticationMethodType.WindowsHello);
        AuthenticationResult okRes = await auth.VerifyWindowsHelloAsync(1234, "Unlock");
        Assert.True(okRes.Succeeded);
    }

    private async Task<ServiceProvider> BuildProviderAsync(FakeTimeProvider fakeTime, IWindowsHelloService helloService)
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddSingleton(helloService);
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

    private sealed class StubWindowsHelloService(WindowsHelloAvailability availability) : IWindowsHelloService
    {
        public AuthenticationResult NextVerifyResult { get; set; } =
            AuthenticationResult.Success(AuthenticationMethodType.WindowsHello);

        public Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(availability);

        public Task<AuthenticationResult> VerifyAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default) =>
            Task.FromResult(NextVerifyResult);
    }
}
