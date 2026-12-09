using BioLock.Core.Interfaces;
using BioLock.Security.Authentication;
using BioLock.Security.Companion;
using BioLock.Security.CredentialStorage;
using BioLock.Security.Cryptography;
using BioLock.Security.RateLimiting;
using BioLock.Security.Recovery;
using Microsoft.Extensions.DependencyInjection;

namespace BioLock.Security;

public static class SecurityServiceCollectionExtensions
{
    public static IServiceCollection AddBioLockSecurity(this IServiceCollection services, string? dataDirectory = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        services.AddSingleton<ISecretProtector, DpapiSecretProtector>();
        services.AddSingleton<IPasswordHasher, Pbkdf2PasswordHasher>();
        services.AddSingleton<RecoveryTicketStore>();
        services.AddSingleton(sp => new CompanionTlsCertificateProvider(
            sp.GetRequiredService<ISecretProtector>(),
            dataDirectory));
        services.AddSingleton<CompanionBroker>();
        services.AddSingleton<CompanionProtocolProcessor>();
        services.AddScoped<IRateLimiter, PersistentRateLimiter>();
        services.AddScoped<IAuthenticationService, LocalAuthenticationService>();
        services.AddScoped<ICompanionDeviceService, CompanionDeviceService>();
        services.AddScoped<IRecoveryService, RecoveryService>();

        return services;
    }
}
