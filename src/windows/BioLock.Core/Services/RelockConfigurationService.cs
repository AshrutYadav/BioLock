using BioLock.Core.Entities;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;

namespace BioLock.Core.Services;

public sealed class RelockConfigurationService(
    IProtectedApplicationRepository applicationRepository,
    IPolicyChangeNotifier policyChangeNotifier,
    TimeProvider timeProvider) : IRelockConfigurationService
{
    public async Task SaveRelockSettingsAsync(ApplicationRelockSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        ValidateTimeout(settings.InAppInactivitySeconds, "In-app inactivity timeout");
        ValidateTimeout(settings.BackgroundInactivitySeconds, "Background inactivity timeout");
        ValidateTimeout(settings.SystemInactivitySeconds, "System-wide inactivity timeout");

        IReadOnlyList<ProtectedApplication> applications = await applicationRepository
            .GetAllAsync(cancellationToken)
            .ConfigureAwait(false);
        if (applications.Count == 0)
        {
            throw new BioLockException("No protected applications were found.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        foreach (ProtectedApplication application in applications)
        {
            application.RelockSettings ??= new ApplicationRelockSettings
            {
                ProtectedApplicationId = application.Id
            };

            application.RelockSettings.RelockOnSessionLock = settings.RelockOnSessionLock;
            application.RelockSettings.RelockOnAppExit = settings.RelockOnAppExit;
            application.RelockSettings.InAppInactivitySeconds = settings.InAppInactivitySeconds;
            application.RelockSettings.BackgroundInactivitySeconds = settings.BackgroundInactivitySeconds;
            application.RelockSettings.SystemInactivitySeconds = settings.SystemInactivitySeconds;
            application.UpdatedAtUtc = now;

            await applicationRepository.UpdateAsync(application, cancellationToken).ConfigureAwait(false);
        }

        await policyChangeNotifier.NotifyPoliciesChangedAsync(cancellationToken).ConfigureAwait(false);
    }

    private static void ValidateTimeout(int? seconds, string label)
    {
        if (seconds is < 60 or > 86_400)
        {
            throw new BioLockException($"{label} must be between 1 minute (60s) and 24 hours (86400s), or disabled.");
        }
    }
}
