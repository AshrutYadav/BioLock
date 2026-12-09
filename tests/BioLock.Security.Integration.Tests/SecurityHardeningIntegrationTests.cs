using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using BioLock.Agent;
using BioLock.Agent.Communication;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Desktop.Services;
using BioLock.Protocol.Messages;
using BioLock.Security;
using BioLock.Storage;
using BioLock.Storage.Context;
using BioLock.Windows.Identity;
using BioLock.Windows.Session;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Microsoft.Win32;
using Xunit;

namespace BioLock.Security.Integration.Tests;

public sealed class SecurityHardeningIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public SecurityHardeningIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_SecInt_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "sec_int.db");
    }

    [Fact]
    public async Task RateLimitState_PersistsAcrossSeparateScopesAndDatabaseReopen()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 14, 0, 0, TimeSpan.Zero));

        await using (ServiceProvider p1 = await BuildSecurityProviderAsync(fakeTime, new InMemoryLoggerProvider()))
        {
            using IServiceScope s1 = p1.CreateScope();
            IAuthenticationService auth1 = s1.ServiceProvider.GetRequiredService<IAuthenticationService>();
            await auth1.SetPasswordAsync("HardenedSecret!2026");

            for (int i = 0; i < 5; i++)
            {
                _ = await auth1.VerifyPasswordAsync("WrongAttempt");
            }
        }

        // Reopen DB in a brand-new DI container to verify persistent lockout enforcement
        await using (ServiceProvider p2 = await BuildSecurityProviderAsync(fakeTime, new InMemoryLoggerProvider()))
        {
            using IServiceScope s2 = p2.CreateScope();
            IAuthenticationService auth2 = s2.ServiceProvider.GetRequiredService<IAuthenticationService>();
            AuthenticationResult blocked = await auth2.VerifyPasswordAsync("HardenedSecret!2026");
            Assert.False(blocked.Succeeded);
            Assert.Equal(AuthenticationFailureReason.RateLimited, blocked.FailureReason);
        }
    }

    [Fact]
    public async Task IpcSecurity_RejectsOversizedFramesMalformedJsonAndUnauthorizedCallers()
    {
        using IHost agentHost = AgentHost.BuildHost([], _dbPath);
        await AgentHost.InitializeDatabaseAsync(agentHost.Services);
        IpcCommandDispatcher dispatcher = agentHost.Services.GetRequiredService<IpcCommandDispatcher>();

        // 1. Oversized frame (> 64 KB)
        string hugeLine = new string('A', IpcCommandDispatcher.MaxIpcLineLength + 100) + "\n";
        IpcResponse oversizedResp = await SendRawAsync(dispatcher, hugeLine, callerPid: null);
        Assert.False(oversizedResp.Succeeded);
        Assert.Equal("PAYLOAD_TOO_LARGE", oversizedResp.ErrorCode);

        // 2. Malformed JSON
        IpcResponse malformedResp = await SendRawAsync(dispatcher, "{not-valid-json\n", callerPid: null);
        Assert.False(malformedResp.Succeeded);
        Assert.Equal("INVALID_JSON", malformedResp.ErrorCode);

        // 3. Unauthorized ShutdownAgent from non-Desktop caller PID
        using var serverToClient = new AnonymousPipeServerStream(PipeDirection.Out);
        using var clientToServer = new AnonymousPipeServerStream(PipeDirection.In);
        using var clientIn = new AnonymousPipeClientStream(PipeDirection.In, serverToClient.ClientSafePipeHandle);
        using var clientOut = new AnonymousPipeClientStream(PipeDirection.Out, clientToServer.ClientSafePipeHandle);

        Task serverTask = dispatcher.HandleStreamsAsync(clientToServer, serverToClient, Environment.ProcessId, CancellationToken.None);
        IpcResponse unauthShutdown = await AgentIpcClient.SendOverStreamsAsync(
            clientIn,
            clientOut,
            IpcRequest.Create(IpcCommandType.ShutdownAgent));
        await serverTask;

        Assert.False(unauthShutdown.Succeeded);
        Assert.Equal("UNAUTHORIZED_IPC_CALLER", unauthShutdown.ErrorCode);
    }

    [Fact]
    public async Task ZeroSecretLogging_NeverEmitsPasswordsPinsRecoveryKeysOrBackupCodes()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 14, 0, 0, TimeSpan.Zero));
        var logSpy = new InMemoryLoggerProvider();
        await using ServiceProvider provider = await BuildSecurityProviderAsync(fakeTime, logSpy);
        using IServiceScope scope = provider.CreateScope();

        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        IRecoveryService recovery = scope.ServiceProvider.GetRequiredService<IRecoveryService>();
        ISecurityEventRepository eventRepo = scope.ServiceProvider.GetRequiredService<ISecurityEventRepository>();

        const string initialPassword = "UltraSecretPassword!111";
        const string newPassword = "RotatedUltraPassword!222";
        const string pin = "7391";

        await auth.SetPasswordAsync(initialPassword);
        _ = await auth.VerifyPasswordAsync(initialPassword);
        _ = await auth.VerifyPasswordAsync("WrongGuess!000");
        await auth.SetPinAsync(pin, initialPassword);
        _ = await auth.VerifyPinAsync(pin);

        GeneratedRecoveryMaterial material = await recovery.GenerateRecoveryMaterialAsync(initialPassword);
        RecoveryAuthorizationResult authz = await recovery.AuthorizeWithBackupCodeAsync(material.BackupCodes[0]);
        Assert.True(authz.Succeeded);
        await recovery.CompletePasswordResetAsync(authz.AuthorizationToken!.Value, newPassword, rotateRecoveryMaterial: false);

        var forbiddenSecrets = new List<string>
        {
            initialPassword,
            newPassword,
            pin,
            material.MasterRecoveryKey,
            material.MasterRecoveryKey.Replace("-", string.Empty, StringComparison.Ordinal)
        };
        forbiddenSecrets.AddRange(material.BackupCodes);
        forbiddenSecrets.AddRange(material.BackupCodes.Select(c => c.Replace("-", string.Empty, StringComparison.Ordinal)));

        IReadOnlyList<SecurityEvent> events = await eventRepo.GetRecentAsync(500);
        Assert.NotEmpty(events);

        foreach (string secret in forbiddenSecrets)
        {
            foreach (string logLine in logSpy.Messages)
            {
                Assert.DoesNotContain(secret, logLine, StringComparison.OrdinalIgnoreCase);
            }

            foreach (SecurityEvent ev in events)
            {
                Assert.DoesNotContain(secret, ev.Summary, StringComparison.OrdinalIgnoreCase);
                if (ev.Details is not null)
                {
                    Assert.DoesNotContain(secret, ev.Details, StringComparison.OrdinalIgnoreCase);
                }
            }
        }
    }

    [Fact]
    public void DataDirectorySecurity_And_StartupRegistration_ExecuteSafely()
    {
        string restrictedDir = Path.Combine(_tempDir, "RestrictedData");
        WindowsDataDirectorySecurity.EnsureRestrictedUserDirectory(restrictedDir);
        Assert.True(Directory.Exists(restrictedDir));

        string testRunSubKey = $@"Software\BioLock_TestRun_{Guid.NewGuid():N}";
        var startup = new WindowsStartupRegistrationService(
            NullLogger<WindowsStartupRegistrationService>.Instance,
            testRunSubKey,
            "BioLockAgentTest");

        try
        {
            startup.SetEnabled(true, Path.Combine(_tempDir, "BioLock.Agent.exe"));
            startup.SetEnabled(false);
            Assert.False(startup.IsEnabled());
        }
        finally
        {
            try { Registry.CurrentUser.DeleteSubKeyTree(testRunSubKey, throwOnMissingSubKey: false); } catch { }
        }
    }

    private static async Task<IpcResponse> SendRawAsync(IpcCommandDispatcher dispatcher, string rawPayload, int? callerPid)
    {
        using var serverToClient = new AnonymousPipeServerStream(PipeDirection.Out);
        using var clientToServer = new AnonymousPipeServerStream(PipeDirection.In);
        using var clientIn = new AnonymousPipeClientStream(PipeDirection.In, serverToClient.ClientSafePipeHandle);
        using var clientOut = new AnonymousPipeClientStream(PipeDirection.Out, clientToServer.ClientSafePipeHandle);

        Task serverTask = dispatcher.HandleStreamsAsync(clientToServer, serverToClient, callerPid, CancellationToken.None);

        await using (var writer = new StreamWriter(clientOut, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true })
        {
            await writer.WriteAsync(rawPayload);
        }

        using var reader = new StreamReader(clientIn, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        string? respLine = await reader.ReadLineAsync();
        await serverTask;

        return JsonSerializer.Deserialize<IpcResponse>(respLine!)!;
    }

    private async Task<ServiceProvider> BuildSecurityProviderAsync(FakeTimeProvider fakeTime, ILoggerProvider loggerProvider)
    {
        var services = new ServiceCollection();
        services.AddLogging(b => b.AddProvider(loggerProvider));
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddSingleton<IWindowsHelloService>(new StubHello());
        services.AddSingleton<IPolicyChangeNotifier>(new StubNotifier());
        services.AddSingleton<ISecurityNotificationService>(new StubNotification());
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

    private sealed class InMemoryLoggerProvider : ILoggerProvider
    {
        public ConcurrentQueue<string> Messages { get; } = new();
        public ILogger CreateLogger(string categoryName) => new RecordingLogger(Messages);
        public void Dispose() { }

        private sealed class RecordingLogger(ConcurrentQueue<string> messages) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                messages.Enqueue(formatter(state, exception));
            }
        }
    }

    private sealed class StubHello : IWindowsHelloService
    {
        public Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(WindowsHelloAvailability.NotConfiguredForUser);
        public Task<AuthenticationResult> VerifyAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default) =>
            Task.FromResult(AuthenticationResult.Failure(AuthenticationMethodType.WindowsHello, AuthenticationFailureReason.Unavailable, "Unavailable"));
    }

    private sealed class StubNotifier : IPolicyChangeNotifier
    {
        public Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task NotifyRelockAllAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class StubNotification : ISecurityNotificationService
    {
        public Task NotifyAsync(string title, string message, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
