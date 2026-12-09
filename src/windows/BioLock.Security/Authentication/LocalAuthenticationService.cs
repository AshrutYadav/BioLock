using System.Security.Cryptography;
using System.Text;
using BioLock.Core.Constants;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Security.Authentication;

public sealed class LocalAuthenticationService(
    IAuthenticationSettingsRepository settingsRepository,
    ICredentialRepository credentialRepository,
    IPairedDeviceRepository pairedDeviceRepository,
    ISecurityEventRepository securityEventRepository,
    IPasswordHasher passwordHasher,
    ISecretProtector secretProtector,
    IRateLimiter rateLimiter,
    IWindowsHelloService windowsHelloService,
    TimeProvider timeProvider) : IAuthenticationService
{
    public async Task<AuthenticationStatusSummary> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        CredentialVerifier? passwordVerifier = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
            .ConfigureAwait(false);
        CredentialVerifier? pinVerifier = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Pin, cancellationToken)
            .ConfigureAwait(false);
        WindowsHelloAvailability helloAvailability = await windowsHelloService
            .CheckAvailabilityAsync(cancellationToken)
            .ConfigureAwait(false);
        IReadOnlyList<PairedDevice> activeDevices = await pairedDeviceRepository
            .GetActiveAsync(cancellationToken)
            .ConfigureAwait(false);

        return new AuthenticationStatusSummary(
            IsPasswordConfigured: passwordVerifier is not null,
            IsPasswordEnabled: settings.IsPasswordEnabled && passwordVerifier is not null,
            IsPinConfigured: pinVerifier is not null,
            IsPinEnabled: settings.IsPinEnabled && pinVerifier is not null,
            IsWindowsHelloEnabled: settings.IsWindowsHelloEnabled && helloAvailability == WindowsHelloAvailability.Available,
            WindowsHelloAvailability: helloAvailability,
            FailedAttempts: settings.FailedAttempts,
            LockoutUntilUtc: settings.LockoutUntilUtc,
            IsAndroidBiometricEnabled: settings.IsAndroidBiometricEnabled,
            ActivePairedDeviceCount: activeDevices.Count);
    }

    public async Task SetPasswordAsync(string newPassword, string? currentPassword = null, CancellationToken cancellationToken = default)
    {
        CredentialPolicyValidator.ValidatePassword(newPassword);

        CredentialVerifier? existing = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
            .ConfigureAwait(false);

        bool isRotation = existing is not null;
        if (existing is not null)
        {
            if (string.IsNullOrEmpty(currentPassword))
            {
                throw new BioLockSecurityException("Current password is required to change your BioLock password.");
            }

            AuthenticationResult currentCheck = await VerifyPasswordAsync(currentPassword, cancellationToken).ConfigureAwait(false);
            if (!currentCheck.Succeeded)
            {
                throw new BioLockSecurityException(currentCheck.Message ?? "Current password verification failed.");
            }
        }

        CredentialVerifier verifier = CreateProtectedVerifier(AuthenticationMethodType.Password, newPassword);
        await credentialRepository.SaveVerifierAsync(verifier, cancellationToken).ConfigureAwait(false);

        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        settings.IsPasswordEnabled = true;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = isRotation ? SecurityEventType.CredentialsRotated : SecurityEventType.AuthenticationSucceeded,
            Summary = isRotation ? "BioLock password changed." : "BioLock password configured.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task SetPinAsync(string newPin, string? currentPinOrPassword = null, CancellationToken cancellationToken = default)
    {
        CredentialPolicyValidator.ValidatePin(newPin);

        CredentialVerifier? existingPassword = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
            .ConfigureAwait(false);
        CredentialVerifier? existingPin = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Pin, cancellationToken)
            .ConfigureAwait(false);

        if (existingPassword is not null || existingPin is not null)
        {
            if (string.IsNullOrEmpty(currentPinOrPassword))
            {
                throw new BioLockSecurityException("Verify your current BioLock password or PIN before changing the PIN.");
            }

            bool verified = await VerifyAnySecretAsync(currentPinOrPassword, cancellationToken).ConfigureAwait(false);
            if (!verified)
            {
                throw new BioLockSecurityException("Current credential verification failed.");
            }
        }

        CredentialVerifier verifier = CreateProtectedVerifier(AuthenticationMethodType.Pin, newPin);
        await credentialRepository.SaveVerifierAsync(verifier, cancellationToken).ConfigureAwait(false);

        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        settings.IsPinEnabled = true;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = existingPin is not null ? SecurityEventType.CredentialsRotated : SecurityEventType.AuthenticationSucceeded,
            Summary = existingPin is not null ? "BioLock PIN changed." : "BioLock PIN configured.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task DisablePinAsync(string currentPasswordOrPin, CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        CredentialVerifier? passwordVerifier = await credentialRepository
            .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
            .ConfigureAwait(false);

        if (!settings.IsPasswordEnabled || passwordVerifier is null)
        {
            throw new BioLockSecurityException("Configure and enable a BioLock password before disabling PIN authentication.");
        }

        if (string.IsNullOrEmpty(currentPasswordOrPin) || !await VerifyAnySecretAsync(currentPasswordOrPin, cancellationToken).ConfigureAwait(false))
        {
            throw new BioLockSecurityException("Current credential verification failed.");
        }

        settings.IsPinEnabled = false;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.CredentialsRotated,
            Summary = "BioLock PIN authentication disabled.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task SetWindowsHelloEnabledAsync(bool enabled, CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);

        if (enabled)
        {
            CredentialVerifier? passwordVerifier = await credentialRepository
                .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
                .ConfigureAwait(false);

            if (!settings.IsPasswordEnabled || passwordVerifier is null)
            {
                throw new BioLockSecurityException("Set a BioLock password first so an offline fallback credential always exists.");
            }

            WindowsHelloAvailability availability = await windowsHelloService.CheckAvailabilityAsync(cancellationToken).ConfigureAwait(false);
            if (availability != WindowsHelloAvailability.Available)
            {
                throw new BioLockSecurityException($"Windows Hello is not available on this device ({availability}).");
            }
        }

        settings.IsWindowsHelloEnabled = enabled;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.CredentialsRotated,
            Summary = enabled ? "Windows Hello authentication enabled." : "Windows Hello authentication disabled.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    public async Task SetAndroidBiometricEnabledAsync(bool enabled, CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);

        if (enabled)
        {
            CredentialVerifier? passwordVerifier = await credentialRepository
                .GetActiveVerifierAsync(AuthenticationMethodType.Password, cancellationToken)
                .ConfigureAwait(false);

            if (!settings.IsPasswordEnabled || passwordVerifier is null)
            {
                throw new BioLockSecurityException("Set a BioLock password first so an offline fallback credential always exists.");
            }
        }

        settings.IsAndroidBiometricEnabled = enabled;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);

        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = SecurityEventType.CredentialsRotated,
            Summary = enabled ? "Android Companion biometric unlock enabled." : "Android Companion biometric unlock disabled.",
            Succeeded = true,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    public Task<AuthenticationResult> VerifyPasswordAsync(string password, CancellationToken cancellationToken = default) =>
        VerifySecretInternalAsync(AuthenticationMethodType.Password, password, cancellationToken);

    public Task<AuthenticationResult> VerifyPinAsync(string pin, CancellationToken cancellationToken = default) =>
        VerifySecretInternalAsync(AuthenticationMethodType.Pin, pin, cancellationToken);

    public async Task<AuthenticationResult> VerifyWindowsHelloAsync(
        nint ownerWindowHandle,
        string promptMessage,
        CancellationToken cancellationToken = default)
    {
        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.RateLimited,
                FormatRateLimitMessage(limit),
                limit);
        }

        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (!settings.IsWindowsHelloEnabled)
        {
            return AuthenticationResult.Failure(
                AuthenticationMethodType.WindowsHello,
                AuthenticationFailureReason.MethodDisabled,
                "Windows Hello authentication is disabled in BioLock settings.");
        }

        AuthenticationResult result = await windowsHelloService
            .VerifyAsync(ownerWindowHandle, promptMessage, cancellationToken)
            .ConfigureAwait(false);

        if (result.Succeeded)
        {
            await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);
            await RecordAuthEventAsync(SecurityEventType.AuthenticationSucceeded, "Unlocked via Windows Hello.", true, cancellationToken)
                .ConfigureAwait(false);
            return result;
        }

        if (result.FailureReason != AuthenticationFailureReason.Canceled)
        {
            RateLimitDecision updated = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            await RecordAuthEventAsync(SecurityEventType.AuthenticationFailed, $"Windows Hello verification failed ({result.FailureReason}).", false, cancellationToken)
                .ConfigureAwait(false);
            return result with { RateLimit = updated };
        }

        return result;
    }

    private async Task<AuthenticationResult> VerifySecretInternalAsync(
        AuthenticationMethodType methodType,
        string? secret,
        CancellationToken cancellationToken)
    {
        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return AuthenticationResult.Failure(
                methodType,
                AuthenticationFailureReason.RateLimited,
                FormatRateLimitMessage(limit),
                limit);
        }

        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        bool enabled = methodType switch
        {
            AuthenticationMethodType.Password => settings.IsPasswordEnabled,
            AuthenticationMethodType.Pin => settings.IsPinEnabled,
            _ => false
        };

        if (!enabled)
        {
            return AuthenticationResult.Failure(
                methodType,
                AuthenticationFailureReason.MethodDisabled,
                $"{methodType} authentication is not enabled.");
        }

        CredentialVerifier? verifier = await credentialRepository
            .GetActiveVerifierAsync(methodType, cancellationToken)
            .ConfigureAwait(false);
        if (verifier is null)
        {
            return AuthenticationResult.Failure(
                methodType,
                AuthenticationFailureReason.MethodNotConfigured,
                $"No active {methodType} credential is configured.");
        }

        if (string.IsNullOrEmpty(secret))
        {
            RateLimitDecision emptyFail = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            return AuthenticationResult.Failure(
                methodType,
                AuthenticationFailureReason.InvalidCredentials,
                $"{methodType} cannot be empty.",
                emptyFail);
        }

        byte[] unprotectedHash = secretProtector.Unprotect(verifier.ProtectedPayload, GetMethodEntropy(methodType));
        bool matched;
        try
        {
            var expected = new HashedSecret(unprotectedHash, verifier.Salt, verifier.Iterations);
            matched = passwordHasher.VerifySecret(secret, expected);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unprotectedHash);
        }

        if (matched)
        {
            await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);
            await RecordAuthEventAsync(SecurityEventType.AuthenticationSucceeded, $"Verified {methodType} credential.", true, cancellationToken)
                .ConfigureAwait(false);
            return AuthenticationResult.Success(methodType);
        }

        RateLimitDecision failureDecision = await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
        await RecordAuthEventAsync(SecurityEventType.AuthenticationFailed, $"Failed {methodType} verification attempt.", false, cancellationToken)
            .ConfigureAwait(false);

        string message = failureDecision.IsAllowed
            ? $"Incorrect {methodType}. {failureDecision.RemainingAttemptsBeforeCooldown} attempt(s) remaining before cooldown."
            : FormatRateLimitMessage(failureDecision);

        return AuthenticationResult.Failure(
            methodType,
            failureDecision.IsAllowed ? AuthenticationFailureReason.InvalidCredentials : AuthenticationFailureReason.RateLimited,
            message,
            failureDecision);
    }

    private async Task<bool> VerifyAnySecretAsync(string secret, CancellationToken cancellationToken)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (settings.IsPasswordEnabled)
        {
            AuthenticationResult pw = await VerifyPasswordAsync(secret, cancellationToken).ConfigureAwait(false);
            if (pw.Succeeded) return true;
            if (pw.FailureReason == AuthenticationFailureReason.RateLimited)
            {
                throw new BioLockSecurityException(pw.Message ?? "Authentication is temporarily rate-limited.");
            }
        }

        if (settings.IsPinEnabled)
        {
            AuthenticationResult pin = await VerifyPinAsync(secret, cancellationToken).ConfigureAwait(false);
            if (pin.Succeeded) return true;
            if (pin.FailureReason == AuthenticationFailureReason.RateLimited)
            {
                throw new BioLockSecurityException(pin.Message ?? "Authentication is temporarily rate-limited.");
            }
        }

        return false;
    }

    private CredentialVerifier CreateProtectedVerifier(AuthenticationMethodType methodType, string secret)
    {
        HashedSecret hashed = passwordHasher.HashSecret(secret, BioLockConstants.Pbkdf2Iterations);
        byte[] protectedHash;
        try
        {
            protectedHash = secretProtector.Protect(hashed.Hash, GetMethodEntropy(methodType));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hashed.Hash);
        }

        return new CredentialVerifier
        {
            MethodType = methodType,
            ProtectedPayload = protectedHash,
            Salt = hashed.Salt,
            Iterations = hashed.Iterations,
            Version = 1,
            IsActive = true,
            CreatedAtUtc = timeProvider.GetUtcNow()
        };
    }

    private async Task RecordAuthEventAsync(
        SecurityEventType eventType,
        string summary,
        bool succeeded,
        CancellationToken cancellationToken)
    {
        await securityEventRepository.AddAsync(new SecurityEvent
        {
            EventType = eventType,
            Summary = summary,
            Succeeded = succeeded,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    private static byte[] GetMethodEntropy(AuthenticationMethodType methodType) =>
        Encoding.UTF8.GetBytes($"BioLock.Verifier.v1.{methodType}");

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
}
