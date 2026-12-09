using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Storage.Context;
using Microsoft.EntityFrameworkCore;

namespace BioLock.Storage.Repositories;

public sealed class ProtectedApplicationRepository(BioLockDbContext dbContext) : IProtectedApplicationRepository
{
    public async Task<IReadOnlyList<ProtectedApplication>> GetAllAsync(CancellationToken cancellationToken = default) =>
        await dbContext.ProtectedApplications
            .AsNoTracking()
            .Include(x => x.RelockSettings)
            .OrderBy(x => x.DisplayName)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task<ProtectedApplication?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default) =>
        await dbContext.ProtectedApplications
            .AsNoTracking()
            .Include(x => x.RelockSettings)
            .FirstOrDefaultAsync(x => x.Id == id, cancellationToken)
            .ConfigureAwait(false);

    public async Task<ProtectedApplication?> GetByExecutablePathAsync(string executablePath, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        string normalized = Path.GetFullPath(executablePath);
        return await dbContext.ProtectedApplications
            .AsNoTracking()
            .Include(x => x.RelockSettings)
            .FirstOrDefaultAsync(x => EF.Functions.Like(x.ExecutablePath, normalized), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task AddAsync(ProtectedApplication application, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(application);
        dbContext.ProtectedApplications.Add(application);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        DetachGraph(application);
    }

    public async Task UpdateAsync(ProtectedApplication application, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(application);
        dbContext.ProtectedApplications.Update(application);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        DetachGraph(application);
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        ProtectedApplication? entity = await dbContext.ProtectedApplications
            .FirstOrDefaultAsync(x => x.Id == id, cancellationToken)
            .ConfigureAwait(false);

        if (entity is not null)
        {
            dbContext.ProtectedApplications.Remove(entity);
            await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private void DetachGraph(ProtectedApplication application)
    {
        if (application.RelockSettings is not null)
        {
            dbContext.Entry(application.RelockSettings).State = EntityState.Detached;
        }

        dbContext.Entry(application).State = EntityState.Detached;
    }
}

public sealed class AuthenticationSettingsRepository(BioLockDbContext dbContext, TimeProvider timeProvider) : IAuthenticationSettingsRepository
{
    public async Task<AuthenticationSettings> GetOrCreateAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationSettings? existing = await dbContext.AuthenticationSettings
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (existing is not null)
        {
            return existing;
        }

        var created = new AuthenticationSettings { UpdatedAtUtc = timeProvider.GetUtcNow() };
        dbContext.AuthenticationSettings.Add(created);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return created;
    }

    public async Task SaveAsync(AuthenticationSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.UpdatedAtUtc = timeProvider.GetUtcNow();
        if (dbContext.Entry(settings).State == EntityState.Detached)
        {
            dbContext.AuthenticationSettings.Update(settings);
        }
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}

public sealed class CredentialRepository(BioLockDbContext dbContext) : ICredentialRepository
{
    public async Task<CredentialVerifier?> GetActiveVerifierAsync(AuthenticationMethodType methodType, CancellationToken cancellationToken = default) =>
        await dbContext.CredentialVerifiers
            .AsNoTracking()
            .Where(x => x.MethodType == methodType && x.IsActive)
            .OrderByDescending(x => x.CreatedAtUtc)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task SaveVerifierAsync(CredentialVerifier verifier, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        await using var tx = await dbContext.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        List<CredentialVerifier> previous = await dbContext.CredentialVerifiers
            .Where(x => x.MethodType == verifier.MethodType && x.IsActive)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        foreach (CredentialVerifier old in previous)
        {
            old.IsActive = false;
        }

        dbContext.CredentialVerifiers.Add(verifier);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<RecoveryKeyVerifier?> GetActiveRecoveryKeyAsync(CancellationToken cancellationToken = default) =>
        await dbContext.RecoveryKeyVerifiers
            .AsNoTracking()
            .Where(x => x.IsActive)
            .OrderByDescending(x => x.CreatedAtUtc)
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task SaveRecoveryKeyAsync(RecoveryKeyVerifier verifier, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        await using var tx = await dbContext.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        List<RecoveryKeyVerifier> previous = await dbContext.RecoveryKeyVerifiers
            .Where(x => x.IsActive)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

        foreach (RecoveryKeyVerifier old in previous)
        {
            old.IsActive = false;
        }

        dbContext.RecoveryKeyVerifiers.Add(verifier);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<BackupCodeVerifier>> GetBackupCodesAsync(CancellationToken cancellationToken = default) =>
        await dbContext.BackupCodeVerifiers
            .AsNoTracking()
            .OrderBy(x => x.CodeIndex)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task ReplaceBackupCodesAsync(IReadOnlyList<BackupCodeVerifier> codes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(codes);
        await using var tx = await dbContext.Database.BeginTransactionAsync(cancellationToken).ConfigureAwait(false);

        await dbContext.BackupCodeVerifiers.ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        dbContext.BackupCodeVerifiers.AddRange(codes);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        await tx.CommitAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> TryConsumeBackupCodeAsync(Guid codeId, DateTimeOffset consumedAtUtc, CancellationToken cancellationToken = default)
    {
        int updated = await dbContext.BackupCodeVerifiers
            .Where(x => x.Id == codeId && !x.IsConsumed)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(x => x.IsConsumed, true)
                .SetProperty(x => x.ConsumedAtUtc, consumedAtUtc),
                cancellationToken)
            .ConfigureAwait(false);

        return updated == 1;
    }

    public async Task DeactivateVerifiersAsync(AuthenticationMethodType methodType, CancellationToken cancellationToken = default)
    {
        await dbContext.CredentialVerifiers
            .Where(x => x.MethodType == methodType && x.IsActive)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.IsActive, false), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task ConfirmRecoveryKeyStorageAsync(Guid recoveryKeyId, CancellationToken cancellationToken = default)
    {
        await dbContext.RecoveryKeyVerifiers
            .Where(x => x.Id == recoveryKeyId && x.IsActive)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.UserConfirmedStorage, true), cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task MarkRecoveryKeyUsedAsync(Guid recoveryKeyId, DateTimeOffset usedAtUtc, CancellationToken cancellationToken = default)
    {
        await dbContext.RecoveryKeyVerifiers
            .Where(x => x.Id == recoveryKeyId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(x => x.LastUsedAtUtc, usedAtUtc), cancellationToken)
            .ConfigureAwait(false);
    }
}

public sealed class SecurityEventRepository(BioLockDbContext dbContext) : ISecurityEventRepository
{
    public async Task AddAsync(SecurityEvent securityEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(securityEvent);
        dbContext.SecurityEvents.Add(securityEvent);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<SecurityEvent>> GetRecentAsync(int count = 100, CancellationToken cancellationToken = default) =>
        await dbContext.SecurityEvents
            .OrderByDescending(x => x.Id)
            .Take(Math.Clamp(count, 1, 1000))
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);
}

public sealed class UserSettingsRepository(BioLockDbContext dbContext, TimeProvider timeProvider) : IUserSettingsRepository
{
    public async Task<UserSettings> GetOrCreateAsync(CancellationToken cancellationToken = default)
    {
        UserSettings? existing = await dbContext.UserSettings
            .FirstOrDefaultAsync(cancellationToken)
            .ConfigureAwait(false);

        if (existing is not null)
        {
            return existing;
        }

        var created = new UserSettings { UpdatedAtUtc = timeProvider.GetUtcNow() };
        dbContext.UserSettings.Add(created);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        return created;
    }

    public async Task SaveAsync(UserSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.UpdatedAtUtc = timeProvider.GetUtcNow();
        if (dbContext.Entry(settings).State == EntityState.Detached)
        {
            dbContext.UserSettings.Update(settings);
        }
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
    }
}

public sealed class PairedDeviceRepository(BioLockDbContext dbContext) : IPairedDeviceRepository
{
    public async Task<IReadOnlyList<PairedDevice>> GetAllAsync(CancellationToken cancellationToken = default) =>
        await dbContext.PairedDevices
            .AsNoTracking()
            .OrderByDescending(x => x.PairedAtUtc)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task<IReadOnlyList<PairedDevice>> GetActiveAsync(CancellationToken cancellationToken = default) =>
        await dbContext.PairedDevices
            .AsNoTracking()
            .Where(x => x.TrustStatus == DeviceTrustStatus.Active)
            .OrderByDescending(x => x.PairedAtUtc)
            .ToListAsync(cancellationToken)
            .ConfigureAwait(false);

    public async Task<PairedDevice?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default) =>
        await dbContext.PairedDevices
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == id, cancellationToken)
            .ConfigureAwait(false);

    public async Task<PairedDevice?> GetByDeviceIdentifierAsync(string deviceIdentifier, CancellationToken cancellationToken = default) =>
        await dbContext.PairedDevices
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.DeviceIdentifier == deviceIdentifier, cancellationToken)
            .ConfigureAwait(false);

    public async Task AddAsync(PairedDevice device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        dbContext.PairedDevices.Add(device);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        dbContext.Entry(device).State = EntityState.Detached;
    }

    public async Task UpdateAsync(PairedDevice device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);
        dbContext.PairedDevices.Update(device);
        await dbContext.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        dbContext.Entry(device).State = EntityState.Detached;
    }

    public async Task DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        await dbContext.PairedDevices
            .Where(x => x.Id == id)
            .ExecuteDeleteAsync(cancellationToken)
            .ConfigureAwait(false);
    }
}
