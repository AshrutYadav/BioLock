using BioLock.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace BioLock.Storage.Context;

public sealed class BioLockDbContext(DbContextOptions<BioLockDbContext> options) : DbContext(options)
{
    public DbSet<ProtectedApplication> ProtectedApplications => Set<ProtectedApplication>();
    public DbSet<ApplicationRelockSettings> ApplicationRelockSettings => Set<ApplicationRelockSettings>();
    public DbSet<AuthenticationSettings> AuthenticationSettings => Set<AuthenticationSettings>();
    public DbSet<CredentialVerifier> CredentialVerifiers => Set<CredentialVerifier>();
    public DbSet<RecoveryKeyVerifier> RecoveryKeyVerifiers => Set<RecoveryKeyVerifier>();
    public DbSet<BackupCodeVerifier> BackupCodeVerifiers => Set<BackupCodeVerifier>();
    public DbSet<PairedDevice> PairedDevices => Set<PairedDevice>();
    public DbSet<SecurityEvent> SecurityEvents => Set<SecurityEvent>();
    public DbSet<UserSettings> UserSettings => Set<UserSettings>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        ArgumentNullException.ThrowIfNull(configurationBuilder);
        configurationBuilder.Properties<DateTimeOffset>()
            .HaveConversion<DateTimeOffsetToBinaryConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(BioLockDbContext).Assembly);
    }
}
