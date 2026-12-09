using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Core.Services;

public sealed class ApplicationManagementService(
    IProtectedApplicationRepository applicationRepository,
    IUserSettingsRepository userSettingsRepository,
    ISecurityEventRepository securityEventRepository,
    IExecutableMetadataReader metadataReader,
    IPolicyChangeNotifier policyChangeNotifier,
    TimeProvider timeProvider) : IApplicationManagementService
{
    public async Task<IReadOnlyList<ProtectedApplication>> GetApplicationsWithHealthCheckAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<ProtectedApplication> apps = await applicationRepository.GetAllAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = timeProvider.GetUtcNow();

        foreach (ProtectedApplication app in apps)
        {
            bool exists = File.Exists(app.ExecutablePath);
            if (!exists && app.CurrentStatus != ProtectionStatus.MissingExecutable)
            {
                app.CurrentStatus = ProtectionStatus.MissingExecutable;
                app.UpdatedAtUtc = now;
                await applicationRepository.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
            }
            else if (exists && app.CurrentStatus == ProtectionStatus.MissingExecutable)
            {
                app.CurrentStatus = app.IsEnabled ? ProtectionStatus.Locked : ProtectionStatus.Disabled;
                app.UpdatedAtUtc = now;
                await applicationRepository.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
            }
        }

        return apps;
    }

    public async Task<ProtectedApplication> RegisterApplicationAsync(
        string executablePath,
        string? customDisplayName = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new BioLockException("Executable path cannot be empty.");
        }

        string normalizedPath = Path.GetFullPath(executablePath);
        if (!normalizedPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            throw new BioLockException("Only Windows executable (.exe) files can be protected.");
        }

        string fileName = Path.GetFileName(normalizedPath);
        if (fileName.StartsWith("BioLock.", StringComparison.OrdinalIgnoreCase))
        {
            throw new BioLockException("BioLock cannot protect its own executables.");
        }

        ExecutableMetadata metadata = metadataReader.ReadMetadata(normalizedPath)
            ?? throw new BioLockException($"The executable '{normalizedPath}' could not be found or inspected.");

        ProtectedApplication? existing = await applicationRepository
            .GetByExecutablePathAsync(metadata.NormalizedPath, cancellationToken)
            .ConfigureAwait(false);
        if (existing is not null)
        {
            throw new BioLockException($"'{existing.DisplayName}' is already registered.");
        }

        UserSettings defaults = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ProtectedApplication> allApps = await applicationRepository.GetAllAsync(cancellationToken).ConfigureAwait(false);
        ApplicationRelockSettings? sharedRelock = allApps.FirstOrDefault(a => a.RelockSettings is not null)?.RelockSettings;

        DateTimeOffset now = timeProvider.GetUtcNow();
        string displayName = string.IsNullOrWhiteSpace(customDisplayName)
            ? metadata.DisplayName
            : customDisplayName.Trim();

        var application = new ProtectedApplication
        {
            DisplayName = displayName,
            ExecutablePath = metadata.NormalizedPath,
            ExecutableSha256 = metadata.Sha256Hash,
            PublisherName = metadata.PublisherName,
            IsEnabled = true,
            CurrentStatus = ProtectionStatus.Locked,
            CreatedAtUtc = now,
            UpdatedAtUtc = now,
            RelockSettings = new ApplicationRelockSettings
            {
                RelockOnSessionLock = sharedRelock?.RelockOnSessionLock ?? true,
                RelockOnAppExit = sharedRelock?.RelockOnAppExit ?? true,
                InAppInactivitySeconds = sharedRelock is not null ? sharedRelock.InAppInactivitySeconds : defaults.DefaultInAppInactivitySeconds,
                BackgroundInactivitySeconds = sharedRelock is not null ? sharedRelock.BackgroundInactivitySeconds : defaults.DefaultBackgroundInactivitySeconds,
                SystemInactivitySeconds = sharedRelock is not null ? sharedRelock.SystemInactivitySeconds : defaults.DefaultSystemInactivitySeconds
            }
        };

        await applicationRepository.AddAsync(application, cancellationToken).ConfigureAwait(false);
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.ApplicationAdded,
            ProtectedApplicationId = application.Id,
            Summary = $"Protected application added: {application.DisplayName}",
            Details = $"Path={application.ExecutablePath}; Sha256={application.ExecutableSha256 ?? "unavailable"}",
            Succeeded = true,
            OccurredAtUtc = now
        }, cancellationToken).ConfigureAwait(false);

        await policyChangeNotifier.NotifyPoliciesChangedAsync(cancellationToken).ConfigureAwait(false);
        return application;
    }

    public async Task SetProtectionEnabledAsync(Guid applicationId, bool isEnabled, CancellationToken cancellationToken = default)
    {
        ProtectedApplication app = await applicationRepository.GetByIdAsync(applicationId, cancellationToken).ConfigureAwait(false)
            ?? throw new BioLockException("Protected application record was not found.");

        DateTimeOffset now = timeProvider.GetUtcNow();
        app.IsEnabled = isEnabled;
        app.CurrentStatus = !File.Exists(app.ExecutablePath)
            ? ProtectionStatus.MissingExecutable
            : isEnabled ? ProtectionStatus.Locked : ProtectionStatus.Disabled;
        app.UpdatedAtUtc = now;

        await applicationRepository.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = isEnabled ? SecurityEventType.ApplicationLocked : SecurityEventType.ApplicationUnlocked,
            ProtectedApplicationId = app.Id,
            Summary = isEnabled
                ? $"Protection enabled for {app.DisplayName}"
                : $"Protection disabled for {app.DisplayName}",
            Succeeded = true,
            OccurredAtUtc = now
        }, cancellationToken).ConfigureAwait(false);

        await policyChangeNotifier.NotifyPoliciesChangedAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RelocateApplicationAsync(Guid applicationId, string newExecutablePath, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newExecutablePath))
        {
            throw new BioLockException("New executable path cannot be empty.");
        }

        ProtectedApplication app = await applicationRepository.GetByIdAsync(applicationId, cancellationToken).ConfigureAwait(false)
            ?? throw new BioLockException("Protected application record was not found.");

        ExecutableMetadata metadata = metadataReader.ReadMetadata(newExecutablePath)
            ?? throw new BioLockException($"The executable '{newExecutablePath}' could not be found.");

        ProtectedApplication? duplicate = await applicationRepository
            .GetByExecutablePathAsync(metadata.NormalizedPath, cancellationToken)
            .ConfigureAwait(false);
        if (duplicate is not null && duplicate.Id != app.Id)
        {
            throw new BioLockException($"'{duplicate.DisplayName}' is already registered at that path.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        app.ExecutablePath = metadata.NormalizedPath;
        app.ExecutableSha256 = metadata.Sha256Hash;
        app.PublisherName = metadata.PublisherName;
        app.CurrentStatus = app.IsEnabled ? ProtectionStatus.Locked : ProtectionStatus.Disabled;
        app.UpdatedAtUtc = now;

        await applicationRepository.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
        await policyChangeNotifier.NotifyPoliciesChangedAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task RemoveApplicationAsync(Guid applicationId, CancellationToken cancellationToken = default)
    {
        ProtectedApplication? app = await applicationRepository.GetByIdAsync(applicationId, cancellationToken).ConfigureAwait(false);
        if (app is null)
        {
            return;
        }

        await applicationRepository.DeleteAsync(applicationId, cancellationToken).ConfigureAwait(false);
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.ApplicationRemoved,
            ProtectedApplicationId = applicationId,
            Summary = $"Protected application removed: {app.DisplayName}",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);

        await policyChangeNotifier.NotifyPoliciesChangedAsync(cancellationToken).ConfigureAwait(false);
    }
}
