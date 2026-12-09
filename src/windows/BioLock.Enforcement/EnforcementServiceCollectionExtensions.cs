using BioLock.Core.Interfaces;
using BioLock.Enforcement.ApplicationControl;
using BioLock.Enforcement.Recovery;
using Microsoft.Extensions.DependencyInjection;

namespace BioLock.Enforcement;

public static class EnforcementServiceCollectionExtensions
{
    public static IServiceCollection AddBioLockEnforcement(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<CrashRecoveryStore>();
        services.AddSingleton<HybridEnforcementEngine>();
        services.AddSingleton<IEnforcementEngine>(sp => sp.GetRequiredService<HybridEnforcementEngine>());

        return services;
    }
}
