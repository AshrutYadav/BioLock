using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace BioLock.Storage.Tests;

public sealed class StorageFoundationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public StorageFoundationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_StorageTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "biolock_test.db");
    }

    [Fact]
    public async Task MigrateAsync_EnablesWalModeAndSupportsRepositories()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddBioLockStorage(_dbPath);

        await using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
        await db.Database.MigrateAsync();

        var conn = (SqliteConnection)db.Database.GetDbConnection();
        await conn.OpenAsync();
        await using (SqliteCommand cmd = conn.CreateCommand())
        {
            cmd.CommandText = "PRAGMA journal_mode;";
            string? mode = (await cmd.ExecuteScalarAsync())?.ToString();
            Assert.Equal("wal", mode, ignoreCase: true);
        }

        IProtectedApplicationRepository appRepo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
        var app = new ProtectedApplication
        {
            DisplayName = "Notepad",
            ExecutablePath = @"C:\Windows\System32\notepad.exe",
            ExecutableSha256 = "ABC123",
            CreatedAtUtc = fakeTime.GetUtcNow(),
            UpdatedAtUtc = fakeTime.GetUtcNow(),
            RelockSettings = new ApplicationRelockSettings()
        };

        await appRepo.AddAsync(app);
        IReadOnlyList<ProtectedApplication> loaded = await appRepo.GetAllAsync();
        ProtectedApplication single = Assert.Single(loaded);
        Assert.Equal("Notepad", single.DisplayName);
        Assert.NotNull(single.RelockSettings);
    }

    [Fact]
    public async Task CredentialRepository_ConsumesBackupCodeAtomicallyOnlyOnce()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(fakeTime);
        services.AddBioLockStorage(_dbPath);

        await using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        BioLockDbContext db = scope.ServiceProvider.GetRequiredService<BioLockDbContext>();
        await db.Database.MigrateAsync();

        ICredentialRepository credRepo = scope.ServiceProvider.GetRequiredService<ICredentialRepository>();
        var code = new BackupCodeVerifier
        {
            CodeIndex = 1,
            ProtectedPayload = [1, 2, 3],
            Salt = [4, 5, 6],
            Iterations = 600_000,
            IsConsumed = false,
            CreatedAtUtc = fakeTime.GetUtcNow()
        };

        await credRepo.ReplaceBackupCodesAsync([code]);

        bool first = await credRepo.TryConsumeBackupCodeAsync(code.Id, fakeTime.GetUtcNow());
        bool second = await credRepo.TryConsumeBackupCodeAsync(code.Id, fakeTime.GetUtcNow().AddSeconds(1));

        Assert.True(first);
        Assert.False(second);
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }
}
