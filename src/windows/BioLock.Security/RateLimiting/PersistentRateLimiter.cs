using BioLock.Core.Constants;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;

namespace BioLock.Security.RateLimiting;

/// <summary>
/// Persists failed authentication counters and exponential lockout windows in SQLite.
/// </summary>
public sealed class PersistentRateLimiter(
    IAuthenticationSettingsRepository settingsRepository,
    ISecurityEventRepository securityEventRepository,
    TimeProvider timeProvider) : IRateLimiter
{
    private static readonly TimeSpan BaseCooldown = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan MaxCooldown = TimeSpan.FromMinutes(15);

    public async Task<RateLimitDecision> CheckAllowedAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = timeProvider.GetUtcNow();

        if (settings.LockoutUntilUtc is { } lockoutUntil && lockoutUntil > now)
        {
            return new RateLimitDecision(
                IsAllowed: false,
                RemainingAttemptsBeforeCooldown: 0,
                RetryAfterUtc: lockoutUntil);
        }

        int remaining = Math.Max(0, BioLockConstants.MaxConsecutiveFailuresBeforeCooldown - settings.FailedAttempts);
        return new RateLimitDecision(
            IsAllowed: true,
            RemainingAttemptsBeforeCooldown: remaining,
            RetryAfterUtc: null);
    }

    public async Task<RateLimitDecision> RecordFailureAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        DateTimeOffset now = timeProvider.GetUtcNow();

        settings.FailedAttempts++;

        if (settings.FailedAttempts >= BioLockConstants.MaxConsecutiveFailuresBeforeCooldown)
        {
            int exponent = Math.Min(10, settings.FailedAttempts - BioLockConstants.MaxConsecutiveFailuresBeforeCooldown);
            TimeSpan cooldown = TimeSpan.FromTicks(Math.Min(MaxCooldown.Ticks, BaseCooldown.Ticks * (1L << exponent)));
            settings.LockoutUntilUtc = now + cooldown;

            await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
            await securityEventRepository.AddAsync(new SecurityEvent
            {
                EventType = SecurityEventType.AuthenticationRateLimited,
                Summary = $"Authentication cooldown triggered after {settings.FailedAttempts} failed attempt(s).",
                Succeeded = false,
                OccurredAtUtc = now
            }, cancellationToken).ConfigureAwait(false);

            return new RateLimitDecision(
                IsAllowed: false,
                RemainingAttemptsBeforeCooldown: 0,
                RetryAfterUtc: settings.LockoutUntilUtc);
        }

        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
        int remaining = BioLockConstants.MaxConsecutiveFailuresBeforeCooldown - settings.FailedAttempts;
        return new RateLimitDecision(
            IsAllowed: true,
            RemainingAttemptsBeforeCooldown: remaining,
            RetryAfterUtc: null);
    }

    public async Task ResetAsync(CancellationToken cancellationToken = default)
    {
        AuthenticationSettings settings = await settingsRepository.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (settings.FailedAttempts == 0 && settings.LockoutUntilUtc is null)
        {
            return;
        }

        settings.FailedAttempts = 0;
        settings.LockoutUntilUtc = null;
        await settingsRepository.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
    }
}
