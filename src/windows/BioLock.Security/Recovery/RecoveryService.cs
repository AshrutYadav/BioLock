using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using BioLock.Core.Constants;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Security.Authentication;

namespace BioLock.Security.Recovery;

/// <summary>
/// Holds short-lived, single-use in-memory recovery authorization tickets so authorization and password reset remain separated.
/// </summary>
public sealed class RecoveryTicketStore(TimeProvider timeProvider)
{
    public sealed record Ticket(Guid TokenId, string AuthorizedMethod, DateTimeOffset ExpiresAtUtc);

    private readonly ConcurrentDictionary<Guid, Ticket> _tickets = new();

    public Ticket Issue(string method)
    {
        PruneExpired();
        DateTimeOffset now = timeProvider.GetUtcNow();
        var ticket = new Ticket(Guid.NewGuid(), method, now.AddMinutes(5));
        _tickets[ticket.TokenId] = ticket;
        return ticket;
    }

    public bool TryConsume(Guid tokenId, out Ticket? ticket)
    {
        PruneExpired();
        if (_tickets.TryRemove(tokenId, out Ticket? found) && found.ExpiresAtUtc > timeProvider.GetUtcNow())
        {
            ticket = found;
            return true;
        }

        ticket = null;
        return false;
    }

    private void PruneExpired()
    {
        DateTimeOffset now = timeProvider.GetUtcNow();
        foreach (KeyValuePair<Guid, Ticket> entry in _tickets)
        {
            if (entry.Value.ExpiresAtUtc <= now)
            {
                _tickets.TryRemove(entry.Key, out _);
            }
        }
    }
}

public sealed class RecoveryService(
    IAuthenticationSettingsRepository authSettingsRepository,
    ICredentialRepository credentialRepository,
    IProtectedApplicationRepository applicationRepository,
    ISecurityEventRepository securityEventRepository,
    IUserSettingsRepository userSettingsRepository,
    IAuthenticationService authenticationService,
    IWindowsHelloService windowsHelloService,
    IPasswordHasher passwordHasher,
    ISecretProtector secretProtector,
    IRateLimiter rateLimiter,
    IPolicyChangeNotifier policyChangeNotifier,
    ISecurityNotificationService notificationService,
    RecoveryTicketStore ticketStore,
    TimeProvider timeProvider) : IRecoveryService
{
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static readonly byte[] RecoveryKeyEntropy = "BioLock.RecoveryKey.v1"u8.ToArray();
    private static readonly byte[] BackupCodeEntropy = "BioLock.BackupCode.v1"u8.ToArray();
    private static readonly byte[] PasswordVerifierEntropy = "BioLock.Verifier.v1.Password"u8.ToArray();

    public async Task<RecoveryStatusSummary> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        RecoveryKeyVerifier? key = await credentialRepository.GetActiveRecoveryKeyAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<BackupCodeVerifier> codes = await credentialRepository.GetBackupCodesAsync(cancellationToken).ConfigureAwait(false);

        return new RecoveryStatusSummary(
            IsRecoveryKeyConfigured: key is not null,
            IsRecoveryKeyConfirmed: key?.UserConfirmedStorage ?? false,
            RemainingBackupCodesCount: codes.Count(c => !c.IsConsumed),
            TotalBackupCodesCount: codes.Count);
    }

    public async Task<GeneratedRecoveryMaterial> GenerateRecoveryMaterialAsync(
        string? currentPassword = null,
        CancellationToken cancellationToken = default)
    {
        AuthenticationStatusSummary authStatus = await authenticationService.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        RecoveryKeyVerifier? existingKey = await credentialRepository.GetActiveRecoveryKeyAsync(cancellationToken).ConfigureAwait(false);

        if (authStatus.IsPasswordConfigured && existingKey is not null)
        {
            if (string.IsNullOrEmpty(currentPassword))
            {
                throw new BioLockSecurityException("Enter your current BioLock password before regenerating recovery keys.");
            }

            AuthenticationResult check = await authenticationService.VerifyPasswordAsync(currentPassword, cancellationToken).ConfigureAwait(false);
            if (!check.Succeeded)
            {
                throw new BioLockSecurityException(check.Message ?? "Current password verification failed.");
            }
        }

        GeneratedRecoveryMaterial generated = await GenerateAndPersistRecoveryMaterialInternalAsync(cancellationToken)
            .ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.CredentialsRotated,
            Summary = existingKey is null
                ? "Master recovery key and 10 backup codes generated."
                : "Master recovery key and 10 backup codes rotated.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);

        return generated;
    }

    public async Task ConfirmRecoveryMaterialStoredAsync(Guid recoveryKeyId, CancellationToken cancellationToken = default)
    {
        await credentialRepository.ConfirmRecoveryKeyStorageAsync(recoveryKeyId, cancellationToken).ConfigureAwait(false);
    }

    public async Task<RecoveryAuthorizationResult> AuthorizeWithRecoveryKeyAsync(
        string recoveryKey,
        CancellationToken cancellationToken = default)
    {
        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return new RecoveryAuthorizationResult(false, null, null, "RecoveryKey", FormatRateLimitMessage(limit), limit);
        }

        RecoveryKeyVerifier? verifier = await credentialRepository.GetActiveRecoveryKeyAsync(cancellationToken).ConfigureAwait(false);
        if (verifier is null)
        {
            return new RecoveryAuthorizationResult(false, null, null, "RecoveryKey", "No Master Recovery Key is configured.");
        }

        string normalized = NormalizeCodeInput(recoveryKey);
        if (string.IsNullOrEmpty(normalized))
        {
            RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            return new RecoveryAuthorizationResult(false, null, null, "RecoveryKey", "Recovery key cannot be empty.", failLimit);
        }

        byte[] unprotected = secretProtector.Unprotect(verifier.ProtectedPayload, RecoveryKeyEntropy);
        bool matched;
        try
        {
            matched = passwordHasher.VerifySecret(normalized, new HashedSecret(unprotected, verifier.Salt, verifier.Iterations));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unprotected);
        }

        if (!matched)
        {
            RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            await RecordEventAsync(SecurityEventType.AuthenticationFailed, "Failed Master Recovery Key verification attempt.", false, cancellationToken)
                .ConfigureAwait(false);
            return new RecoveryAuthorizationResult(false, null, null, "RecoveryKey", "Invalid Master Recovery Key.", failLimit);
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);
        await credentialRepository.MarkRecoveryKeyUsedAsync(verifier.Id, now, cancellationToken).ConfigureAwait(false);
        await RecordEventAsync(SecurityEventType.RecoveryKeyUsed, "Account recovery authorized using Master Recovery Key.", true, cancellationToken)
            .ConfigureAwait(false);

        RecoveryTicketStore.Ticket ticket = ticketStore.Issue("RecoveryKey");
        return new RecoveryAuthorizationResult(true, ticket.TokenId, ticket.ExpiresAtUtc, ticket.AuthorizedMethod);
    }

    public async Task<RecoveryAuthorizationResult> AuthorizeWithBackupCodeAsync(
        string backupCode,
        CancellationToken cancellationToken = default)
    {
        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return new RecoveryAuthorizationResult(false, null, null, "BackupCode", FormatRateLimitMessage(limit), limit);
        }

        string normalized = NormalizeCodeInput(backupCode);
        if (string.IsNullOrEmpty(normalized))
        {
            RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            return new RecoveryAuthorizationResult(false, null, null, "BackupCode", "Backup code cannot be empty.", failLimit);
        }

        IReadOnlyList<BackupCodeVerifier> codes = await credentialRepository.GetBackupCodesAsync(cancellationToken).ConfigureAwait(false);
        BackupCodeVerifier? matchedCode = null;

        foreach (BackupCodeVerifier candidate in codes)
        {
            if (candidate.IsConsumed)
            {
                continue;
            }

            byte[] unprotected = secretProtector.Unprotect(candidate.ProtectedPayload, BackupCodeEntropy);
            bool ok;
            try
            {
                ok = passwordHasher.VerifySecret(normalized, new HashedSecret(unprotected, candidate.Salt, candidate.Iterations));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(unprotected);
            }

            if (ok)
            {
                matchedCode = candidate;
                break;
            }
        }

        if (matchedCode is null)
        {
            RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            await RecordEventAsync(SecurityEventType.AuthenticationFailed, "Failed backup recovery code attempt.", false, cancellationToken)
                .ConfigureAwait(false);
            return new RecoveryAuthorizationResult(false, null, null, "BackupCode", "Invalid or already consumed backup code.", failLimit);
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        bool consumed = await credentialRepository.TryConsumeBackupCodeAsync(matchedCode.Id, now, cancellationToken).ConfigureAwait(false);
        if (!consumed)
        {
            RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            return new RecoveryAuthorizationResult(false, null, null, "BackupCode", "Backup code has already been consumed.", failLimit);
        }

        await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);
        await RecordEventAsync(
            SecurityEventType.BackupCodeUsed,
            $"Account recovery authorized using single-use backup code #{matchedCode.CodeIndex}.",
            true,
            cancellationToken).ConfigureAwait(false);

        RecoveryTicketStore.Ticket ticket = ticketStore.Issue("BackupCode");
        return new RecoveryAuthorizationResult(true, ticket.TokenId, ticket.ExpiresAtUtc, ticket.AuthorizedMethod);
    }

    public async Task<RecoveryAuthorizationResult> AuthorizeWithWindowsHelloAsync(
        nint ownerWindowHandle,
        CancellationToken cancellationToken = default)
    {
        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return new RecoveryAuthorizationResult(false, null, null, "WindowsHello", FormatRateLimitMessage(limit), limit);
        }

        AuthenticationSettings settings = await authSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (!settings.IsWindowsHelloEnabled)
        {
            return new RecoveryAuthorizationResult(false, null, null, "WindowsHello", "Windows Hello is not enabled in BioLock.");
        }

        AuthenticationResult helloResult = await windowsHelloService
            .VerifyAsync(ownerWindowHandle, "Authorize BioLock account recovery", cancellationToken)
            .ConfigureAwait(false);

        if (!helloResult.Succeeded)
        {
            if (helloResult.FailureReason != AuthenticationFailureReason.Canceled)
            {
                RateLimitDecision failLimit = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
                return new RecoveryAuthorizationResult(false, null, null, "WindowsHello", helloResult.Message, failLimit);
            }

            return new RecoveryAuthorizationResult(false, null, null, "WindowsHello", helloResult.Message);
        }

        await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);
        await RecordEventAsync(SecurityEventType.AuthenticationSucceeded, "Account recovery authorized via Windows Hello.", true, cancellationToken)
            .ConfigureAwait(false);

        RecoveryTicketStore.Ticket ticket = ticketStore.Issue("WindowsHello");
        return new RecoveryAuthorizationResult(true, ticket.TokenId, ticket.ExpiresAtUtc, ticket.AuthorizedMethod);
    }

    public async Task<RecoveryCompletionResult> CompletePasswordResetAsync(
        Guid authorizationToken,
        string newPassword,
        bool rotateRecoveryMaterial = false,
        CancellationToken cancellationToken = default)
    {
        CredentialPolicyValidator.ValidatePassword(newPassword);

        if (!ticketStore.TryConsume(authorizationToken, out RecoveryTicketStore.Ticket? ticket) || ticket is null)
        {
            throw new BioLockSecurityException("Recovery authorization token is missing, expired, or already used.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();

        // 1. Replace BioLock Password verifier & deactivate previous Password + PIN verifiers
        HashedSecret hashedPassword = passwordHasher.HashSecret(newPassword, BioLockConstants.Pbkdf2Iterations);
        byte[] protectedPassword;
        try
        {
            protectedPassword = secretProtector.Protect(hashedPassword.Hash, PasswordVerifierEntropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hashedPassword.Hash);
        }

        await credentialRepository.SaveVerifierAsync(new CredentialVerifier
        {
            MethodType = AuthenticationMethodType.Password,
            ProtectedPayload = protectedPassword,
            Salt = hashedPassword.Salt,
            Iterations = hashedPassword.Iterations,
            Version = 1,
            IsActive = true,
            CreatedAtUtc = now
        }, cancellationToken).ConfigureAwait(false);

        await credentialRepository.DeactivateVerifiersAsync(AuthenticationMethodType.Pin, cancellationToken).ConfigureAwait(false);

        AuthenticationSettings authSettings = await authSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        authSettings.IsPasswordEnabled = true;
        authSettings.IsPinEnabled = false;
        authSettings.FailedAttempts = 0;
        authSettings.LockoutUntilUtc = null;
        await authSettingsRepository.SaveAsync(authSettings, cancellationToken).ConfigureAwait(false);

        // 2. Optionally rotate Master Recovery Key + 10 Backup Codes
        GeneratedRecoveryMaterial? rotated = null;
        if (rotateRecoveryMaterial)
        {
            rotated = await GenerateAndPersistRecoveryMaterialInternalAsync(cancellationToken).ConfigureAwait(false);
        }

        // 3. Relock all enabled protected applications in DB and notify Agent
        IReadOnlyList<ProtectedApplication> apps = await applicationRepository.GetAllAsync(cancellationToken).ConfigureAwait(false);
        foreach (ProtectedApplication app in apps)
        {
            if (app.IsEnabled && app.CurrentStatus == ProtectionStatus.Unlocked)
            {
                app.CurrentStatus = ProtectionStatus.Locked;
                app.UpdatedAtUtc = now;
                await applicationRepository.UpdateAsync(app, cancellationToken).ConfigureAwait(false);
            }
        }

        await policyChangeNotifier.NotifyRelockAllAsync(cancellationToken).ConfigureAwait(false);

        // 4. Record audit event and show local security notification
        await RecordEventAsync(
            SecurityEventType.CredentialsRotated,
            $"BioLock password reset completed via {ticket.AuthorizedMethod}; previous PIN disabled and protected apps relocked.",
            true,
            cancellationToken).ConfigureAwait(false);

        UserSettings userSettings = await userSettingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (userSettings.ShowSecurityNotifications)
        {
            await notificationService.NotifyAsync(
                "BioLock Credentials Reset",
                "Your BioLock password was reset via recovery and all protected applications were relocked.",
                cancellationToken).ConfigureAwait(false);
        }

        return new RecoveryCompletionResult(
            Succeeded: true,
            Message: "Password reset complete. Previous PIN was cleared and protected applications have been relocked.",
            RotatedRecoveryMaterial: rotated);
    }

    private async Task<GeneratedRecoveryMaterial> GenerateAndPersistRecoveryMaterialInternalAsync(CancellationToken cancellationToken)
    {
        DateTimeOffset now = timeProvider.GetUtcNow();

        // 256-bit Master Recovery Key -> 52 Base32 chars formatted in 4-char groups
        byte[] masterBytes = RandomNumberGenerator.GetBytes(BioLockConstants.RecoveryKeyBitLength / 8);
        string masterRaw;
        try
        {
            masterRaw = EncodeBase32(masterBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(masterBytes);
        }

        string formattedMaster = FormatGrouped(masterRaw);
        HashedSecret hashedMaster = passwordHasher.HashSecret(masterRaw, BioLockConstants.Pbkdf2Iterations);
        byte[] protectedMaster;
        try
        {
            protectedMaster = secretProtector.Protect(hashedMaster.Hash, RecoveryKeyEntropy);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hashedMaster.Hash);
        }

        var keyVerifier = new RecoveryKeyVerifier
        {
            ProtectedPayload = protectedMaster,
            Salt = hashedMaster.Salt,
            Iterations = hashedMaster.Iterations,
            UserConfirmedStorage = false,
            IsActive = true,
            CreatedAtUtc = now
        };
        await credentialRepository.SaveRecoveryKeyAsync(keyVerifier, cancellationToken).ConfigureAwait(false);

        // 10 single-use Backup Codes (80-bit entropy each -> 16 Base32 chars formatted 4x4)
        var formattedCodes = new List<string>(BioLockConstants.BackupCodeCount);
        var codeVerifiers = new List<BackupCodeVerifier>(BioLockConstants.BackupCodeCount);

        for (int i = 1; i <= BioLockConstants.BackupCodeCount; i++)
        {
            byte[] codeBytes = RandomNumberGenerator.GetBytes(10);
            string codeRaw;
            try
            {
                codeRaw = EncodeBase32(codeBytes);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(codeBytes);
            }

            formattedCodes.Add(FormatGrouped(codeRaw));
            HashedSecret hashedCode = passwordHasher.HashSecret(codeRaw, BioLockConstants.Pbkdf2Iterations);
            byte[] protectedCode;
            try
            {
                protectedCode = secretProtector.Protect(hashedCode.Hash, BackupCodeEntropy);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(hashedCode.Hash);
            }

            codeVerifiers.Add(new BackupCodeVerifier
            {
                CodeIndex = i,
                ProtectedPayload = protectedCode,
                Salt = hashedCode.Salt,
                Iterations = hashedCode.Iterations,
                IsConsumed = false,
                CreatedAtUtc = now
            });
        }

        await credentialRepository.ReplaceBackupCodesAsync(codeVerifiers, cancellationToken).ConfigureAwait(false);
        return new GeneratedRecoveryMaterial(keyVerifier.Id, formattedMaster, formattedCodes);
    }

    private async Task RecordEventAsync(SecurityEventType eventType, string summary, bool succeeded, CancellationToken cancellationToken)
    {
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = eventType,
            Summary = summary,
            Succeeded = succeeded,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    private string FormatRateLimitMessage(RateLimitDecision limit)
    {
        if (limit.RetryAfterUtc is { } until)
        {
            TimeSpan wait = until - timeProvider.GetUtcNow();
            int seconds = Math.Max(1, (int)Math.Ceiling(wait.TotalSeconds));
            return $"Too many failed attempts. Try again in {seconds} second(s).";
        }

        return "Too many failed attempts. Please wait before retrying.";
    }

    private static string NormalizeCodeInput(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (char.IsLetterOrDigit(c))
            {
                sb.Append(char.ToUpperInvariant(c));
            }
        }

        return sb.ToString();
    }

    private static string EncodeBase32(ReadOnlySpan<byte> data)
    {
        var sb = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;

        foreach (byte b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                int index = (buffer >> (bitsLeft - 5)) & 0x1F;
                sb.Append(Base32Alphabet[index]);
                bitsLeft -= 5;
            }
        }

        if (bitsLeft > 0)
        {
            int index = (buffer << (5 - bitsLeft)) & 0x1F;
            sb.Append(Base32Alphabet[index]);
        }

        return sb.ToString();
    }

    private static string FormatGrouped(string raw)
    {
        var sb = new StringBuilder(raw.Length + raw.Length / 4);
        for (int i = 0; i < raw.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
            {
                sb.Append('-');
            }
            sb.Append(raw[i]);
        }

        return sb.ToString();
    }
}
