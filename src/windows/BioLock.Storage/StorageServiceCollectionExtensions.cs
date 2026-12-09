using BioLock.Core.Constants;
using BioLock.Core.Interfaces;
using BioLock.Storage.Context;
using BioLock.Storage.Database;
using BioLock.Storage.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace BioLock.Storage;

public static class StorageServiceCollectionExtensions
{
    public static string GetDefaultDatabasePath()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string dir = Path.Combine(localAppData, BioLockConstants.LocalDataDirectoryName);
        Directory.CreateDirectory(dir);
        return Path.Combine(dir, BioLockConstants.DatabaseFileName);
    }

    public static IServiceCollection AddBioLockStorage(this IServiceCollection services, string? databasePath = null)
    {
        ArgumentNullException.ThrowIfNull(services);

        string resolvedPath = string.IsNullOrWhiteSpace(databasePath)
            ? GetDefaultDatabasePath()
            : Path.GetFullPath(databasePath);

        string? directory = Path.GetDirectoryName(resolvedPath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        services.AddSingleton<SqlitePragmaConnectionInterceptor>();
        services.AddDbContext<BioLockDbContext>((sp, options) =>
        {
            SqlitePragmaConnectionInterceptor interceptor = sp.GetRequiredService<SqlitePragmaConnectionInterceptor>();
            options.UseSqlite($"Data Source={resolvedPath}")
                   .AddInterceptors(interceptor);
        });

        services.AddScoped<IProtectedApplicationRepository, ProtectedApplicationRepository>();
        services.AddScoped<IAuthenticationSettingsRepository, AuthenticationSettingsRepository>();
        services.AddScoped<ICredentialRepository, CredentialRepository>();
        services.AddScoped<ISecurityEventRepository, SecurityEventRepository>();
        services.AddScoped<IUserSettingsRepository, UserSettingsRepository>();
        services.AddScoped<IPairedDeviceRepository, PairedDeviceRepository>();

        return services;
    }
}
