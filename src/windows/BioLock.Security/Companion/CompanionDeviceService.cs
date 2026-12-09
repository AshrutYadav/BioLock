using System.Security.Cryptography;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Protocol.Companion;

namespace BioLock.Security.Companion;

public sealed class CompanionDeviceService(
    IPairedDeviceRepository pairedDeviceRepository,
    ISecurityEventRepository securityEventRepository,
    TimeProvider timeProvider) : ICompanionDeviceService
{
    public async Task<IReadOnlyList<PairedDeviceSummary>> GetPairedDevicesAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<PairedDevice> devices = await pairedDeviceRepository.GetAllAsync(cancellationToken).ConfigureAwait(false);
        return devices.Select(ToSummary).ToList();
    }

    public async Task<PairedDeviceSummary> PairDeviceDirectlyAsync(
        string deviceName,
        string deviceIdentifier,
        byte[] publicKeySubjectInfo,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceName) || deviceName.Trim().Length > 160)
        {
            throw new BioLockSecurityException("Device name must be between 1 and 160 characters.");
        }

        if (string.IsNullOrWhiteSpace(deviceIdentifier) || deviceIdentifier.Trim().Length > 256)
        {
            throw new BioLockSecurityException("Device identifier must be between 1 and 256 characters.");
        }

        ValidateEcdsaP256PublicKey(publicKeySubjectInfo);

        string normalizedName = deviceName.Trim();
        string normalizedId = deviceIdentifier.Trim();
        DateTimeOffset now = timeProvider.GetUtcNow();

        PairedDevice? existing = await pairedDeviceRepository
            .GetByDeviceIdentifierAsync(normalizedId, cancellationToken)
            .ConfigureAwait(false);

        if (existing is not null && existing.TrustStatus == DeviceTrustStatus.Active)
        {
            throw new BioLockSecurityException(
                $"Device '{existing.DeviceName}' is already actively paired. Revoke or remove it before re-pairing.");
        }

        IReadOnlyList<PairedDevice> activeDevices = await pairedDeviceRepository
            .GetActiveAsync(cancellationToken)
            .ConfigureAwait(false);

        if (activeDevices.Any(d => d.PublicKeySubjectInfo.AsSpan().SequenceEqual(publicKeySubjectInfo)))
        {
            throw new BioLockSecurityException(
                "A companion device with the same public key is already actively paired.");
        }

        PairedDevice saved;
        if (existing is null)
        {
            saved = new PairedDevice
            {
                DeviceName = normalizedName,
                DeviceIdentifier = normalizedId,
                PublicKeySubjectInfo = [.. publicKeySubjectInfo],
                TrustStatus = DeviceTrustStatus.Active,
                PairedAtUtc = now,
                RevokedAtUtc = null
            };
            await pairedDeviceRepository.AddAsync(saved, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            existing.DeviceName = normalizedName;
            existing.PublicKeySubjectInfo = [.. publicKeySubjectInfo];
            existing.TrustStatus = DeviceTrustStatus.Active;
            existing.PairedAtUtc = now;
            existing.RevokedAtUtc = null;
            await pairedDeviceRepository.UpdateAsync(existing, cancellationToken).ConfigureAwait(false);
            saved = existing;
        }

        string fingerprint = CompanionPayloadFormatter.ComputePublicKeyFingerprint(saved.PublicKeySubjectInfo);
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.DevicePaired,
            Summary = $"Paired Android companion device '{saved.DeviceName}'.",
            Details = $"Key fingerprint {fingerprint}.",
            Succeeded = true,
            OccurredAtUtc = now
        }, cancellationToken).ConfigureAwait(false);

        return ToSummary(saved);
    }

    public async Task RevokeDeviceAsync(Guid deviceId, CancellationToken cancellationToken = default)
    {
        PairedDevice? device = await pairedDeviceRepository.GetByIdAsync(deviceId, cancellationToken).ConfigureAwait(false);
        if (device is null)
        {
            return;
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        device.TrustStatus = DeviceTrustStatus.Revoked;
        device.RevokedAtUtc = now;
        await pairedDeviceRepository.UpdateAsync(device, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.DeviceRevoked,
            Summary = $"Revoked companion device '{device.DeviceName}'.",
            Succeeded = true,
            OccurredAtUtc = now
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task RemoveDeviceAsync(Guid deviceId, CancellationToken cancellationToken = default)
    {
        PairedDevice? device = await pairedDeviceRepository.GetByIdAsync(deviceId, cancellationToken).ConfigureAwait(false);
        if (device is null)
        {
            return;
        }

        await pairedDeviceRepository.DeleteAsync(deviceId, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.DeviceRevoked,
            Summary = $"Removed companion device '{device.DeviceName}'.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    internal static void ValidateEcdsaP256PublicKey(byte[]? publicKeySubjectInfo)
    {
        if (publicKeySubjectInfo is null || publicKeySubjectInfo.Length < 32)
        {
            throw new BioLockSecurityException("Companion device public key is missing or invalid.");
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKeySubjectInfo, out int bytesRead);
            if (bytesRead != publicKeySubjectInfo.Length || ecdsa.KeySize != 256)
            {
                throw new BioLockSecurityException("Companion device must use an ECDSA P-256 public key.");
            }
        }
        catch (CryptographicException ex)
        {
            throw new BioLockSecurityException("Companion device public key could not be imported.", ex);
        }
    }

    private static PairedDeviceSummary ToSummary(PairedDevice entity) =>
        new(
            entity.Id,
            entity.DeviceName,
            entity.DeviceIdentifier,
            CompanionPayloadFormatter.ComputePublicKeyFingerprint(entity.PublicKeySubjectInfo),
            entity.TrustStatus,
            entity.PairedAtUtc,
            entity.RevokedAtUtc);
}
