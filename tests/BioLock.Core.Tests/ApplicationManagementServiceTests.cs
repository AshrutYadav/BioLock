using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Core.Services;
using Xunit;

namespace BioLock.Core.Tests;

public sealed class ApplicationManagementServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _exePath;
    private readonly string _relocatedExePath;

    public ApplicationManagementServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_CoreTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _exePath = Path.Combine(_tempDir, "SampleApp.exe");
        _relocatedExePath = Path.Combine(_tempDir, "MovedApp.exe");
        File.WriteAllBytes(_exePath, [0x4D, 0x5A, 0x90, 0x00]);
        File.WriteAllBytes(_relocatedExePath, [0x4D, 0x5A, 0x90, 0x01]);
    }

    [Fact]
    public async Task RegisterApplicationAsync_ValidExecutable_PersistsAndNotifies()
    {
        var (service, appRepo, eventRepo, notifier) = CreateSut();

        ProtectedApplication created = await service.RegisterApplicationAsync(_exePath, "Sample App");

        Assert.Equal("Sample App", created.DisplayName);
        Assert.Equal(Path.GetFullPath(_exePath), created.ExecutablePath);
        Assert.True(created.IsEnabled);
        Assert.Equal(ProtectionStatus.Locked, created.CurrentStatus);
        Assert.NotNull(created.RelockSettings);
        Assert.Single(appRepo.Items);
        Assert.Single(eventRepo.Events);
        Assert.Equal(1, notifier.NotificationCount);
    }

    [Fact]
    public async Task RegisterApplicationAsync_RejectsSelfProtectionAndNonExeAndDuplicates()
    {
        var (service, _, _, _) = CreateSut();

        string selfExe = Path.Combine(_tempDir, "BioLock.Desktop.exe");
        File.WriteAllBytes(selfExe, [0x4D, 0x5A]);
        await Assert.ThrowsAsync<BioLockException>(() => service.RegisterApplicationAsync(selfExe));

        string txtFile = Path.Combine(_tempDir, "notes.txt");
        File.WriteAllText(txtFile, "hello");
        await Assert.ThrowsAsync<BioLockException>(() => service.RegisterApplicationAsync(txtFile));

        await service.RegisterApplicationAsync(_exePath);
        await Assert.ThrowsAsync<BioLockException>(() => service.RegisterApplicationAsync(_exePath));
    }

    [Fact]
    public async Task HealthCheckAndRelocation_DetectsMissingExecutableAndRecoversOnRelocate()
    {
        var (service, _, _, notifier) = CreateSut();
        ProtectedApplication created = await service.RegisterApplicationAsync(_exePath);

        File.Delete(_exePath);
        IReadOnlyList<ProtectedApplication> afterDelete = await service.GetApplicationsWithHealthCheckAsync();
        Assert.Equal(ProtectionStatus.MissingExecutable, Assert.Single(afterDelete).CurrentStatus);

        await service.RelocateApplicationAsync(created.Id, _relocatedExePath);
        IReadOnlyList<ProtectedApplication> afterRelocate = await service.GetApplicationsWithHealthCheckAsync();
        ProtectedApplication updated = Assert.Single(afterRelocate);
        Assert.Equal(Path.GetFullPath(_relocatedExePath), updated.ExecutablePath);
        Assert.Equal(ProtectionStatus.Locked, updated.CurrentStatus);
        Assert.Equal(2, notifier.NotificationCount);
    }

    [Fact]
    public async Task SetProtectionEnabledAndRemove_UpdatesStatusAndDeletesRecord()
    {
        var (service, appRepo, _, notifier) = CreateSut();
        ProtectedApplication created = await service.RegisterApplicationAsync(_exePath);

        await service.SetProtectionEnabledAsync(created.Id, isEnabled: false);
        Assert.Equal(ProtectionStatus.Disabled, (await appRepo.GetByIdAsync(created.Id))!.CurrentStatus);

        await service.RemoveApplicationAsync(created.Id);
        Assert.Empty(appRepo.Items);
        Assert.Equal(3, notifier.NotificationCount);
    }

    private static (
        ApplicationManagementService Service,
        InMemoryAppRepo AppRepo,
        InMemoryEventRepo EventRepo,
        FakePolicyNotifier Notifier) CreateSut()
    {
        var appRepo = new InMemoryAppRepo();
        var userRepo = new InMemoryUserSettingsRepo();
        var eventRepo = new InMemoryEventRepo();
        var metadataReader = new FakeMetadataReader();
        var notifier = new FakePolicyNotifier();
        var service = new ApplicationManagementService(
            appRepo,
            userRepo,
            eventRepo,
            metadataReader,
            notifier,
            TimeProvider.System);
        return (service, appRepo, eventRepo, notifier);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class InMemoryAppRepo : IProtectedApplicationRepository
    {
        public List<ProtectedApplication> Items { get; } = [];

        public Task<IReadOnlyList<ProtectedApplication>> GetAllAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ProtectedApplication>>(Items.ToList());

        public Task<ProtectedApplication?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default) =>
            Task.FromResult(Items.FirstOrDefault(x => x.Id == id));

        public Task<ProtectedApplication?> GetByExecutablePathAsync(string executablePath, CancellationToken cancellationToken = default) =>
            Task.FromResult(Items.FirstOrDefault(x => string.Equals(x.ExecutablePath, Path.GetFullPath(executablePath), StringComparison.OrdinalIgnoreCase)));

        public Task AddAsync(ProtectedApplication application, CancellationToken cancellationToken = default)
        {
            Items.Add(application);
            return Task.CompletedTask;
        }

        public Task UpdateAsync(ProtectedApplication application, CancellationToken cancellationToken = default) =>
            Task.CompletedTask;

        public Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
        {
            Items.RemoveAll(x => x.Id == id);
            return Task.CompletedTask;
        }
    }

    private sealed class InMemoryUserSettingsRepo : IUserSettingsRepository
    {
        private readonly UserSettings _settings = new();
        public Task<UserSettings> GetOrCreateAsync(CancellationToken cancellationToken = default) => Task.FromResult(_settings);
        public Task SaveAsync(UserSettings settings, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }

    private sealed class InMemoryEventRepo : ISecurityEventRepository
    {
        public List<SecurityEvent> Events { get; } = [];
        public Task AddAsync(SecurityEvent securityEvent, CancellationToken cancellationToken = default)
        {
            Events.Add(securityEvent);
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<SecurityEvent>> GetRecentAsync(int count = 100, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<SecurityEvent>>(Events.Take(count).ToList());
    }

    private sealed class FakeMetadataReader : IExecutableMetadataReader
    {
        public ExecutableMetadata? ReadMetadata(string executablePath)
        {
            string full = Path.GetFullPath(executablePath);
            return File.Exists(full)
                ? new ExecutableMetadata(Path.GetFileNameWithoutExtension(full), full, "Test Publisher", "DEADBEEF")
                : null;
        }
    }

    private sealed class FakePolicyNotifier : IPolicyChangeNotifier
    {
        public int NotificationCount { get; private set; }
        public Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default)
        {
            NotificationCount++;
            return Task.CompletedTask;
        }

        public Task NotifyRelockAllAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
