using BioLock.Core.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace BioLock.Storage.Configurations;

internal sealed class ProtectedApplicationConfiguration : IEntityTypeConfiguration<ProtectedApplication>
{
    public void Configure(EntityTypeBuilder<ProtectedApplication> builder)
    {
        builder.ToTable("ProtectedApplications");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.DisplayName).IsRequired().HasMaxLength(260);
        builder.Property(x => x.ExecutablePath).IsRequired().HasMaxLength(1024);
        builder.Property(x => x.ExecutableSha256).HasMaxLength(128);
        builder.Property(x => x.PublisherName).HasMaxLength(260);
        builder.HasIndex(x => x.ExecutablePath).IsUnique();
        builder.HasIndex(x => x.ExecutableSha256);

        builder.HasOne(x => x.RelockSettings)
            .WithOne(x => x.ProtectedApplication)
            .HasForeignKey<ApplicationRelockSettings>(x => x.ProtectedApplicationId)
            .OnDelete(DeleteBehavior.Cascade);
    }
}

internal sealed class ApplicationRelockSettingsConfiguration : IEntityTypeConfiguration<ApplicationRelockSettings>
{
    public void Configure(EntityTypeBuilder<ApplicationRelockSettings> builder)
    {
        builder.ToTable("ApplicationRelockSettings");
        builder.HasKey(x => x.Id);
        builder.HasIndex(x => x.ProtectedApplicationId).IsUnique();
    }
}

internal sealed class AuthenticationSettingsConfiguration : IEntityTypeConfiguration<AuthenticationSettings>
{
    public void Configure(EntityTypeBuilder<AuthenticationSettings> builder)
    {
        builder.ToTable("AuthenticationSettings");
        builder.HasKey(x => x.Id);
    }
}

internal sealed class CredentialVerifierConfiguration : IEntityTypeConfiguration<CredentialVerifier>
{
    public void Configure(EntityTypeBuilder<CredentialVerifier> builder)
    {
        builder.ToTable("CredentialVerifiers");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.ProtectedPayload).IsRequired();
        builder.Property(x => x.Salt).IsRequired();
        builder.HasIndex(x => new { x.MethodType, x.IsActive });
    }
}

internal sealed class RecoveryKeyVerifierConfiguration : IEntityTypeConfiguration<RecoveryKeyVerifier>
{
    public void Configure(EntityTypeBuilder<RecoveryKeyVerifier> builder)
    {
        builder.ToTable("RecoveryKeyVerifiers");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.ProtectedPayload).IsRequired();
        builder.Property(x => x.Salt).IsRequired();
        builder.HasIndex(x => x.IsActive);
    }
}

internal sealed class BackupCodeVerifierConfiguration : IEntityTypeConfiguration<BackupCodeVerifier>
{
    public void Configure(EntityTypeBuilder<BackupCodeVerifier> builder)
    {
        builder.ToTable("BackupCodeVerifiers");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.ProtectedPayload).IsRequired();
        builder.Property(x => x.Salt).IsRequired();
        builder.HasIndex(x => new { x.CodeIndex, x.IsConsumed });
    }
}

internal sealed class PairedDeviceConfiguration : IEntityTypeConfiguration<PairedDevice>
{
    public void Configure(EntityTypeBuilder<PairedDevice> builder)
    {
        builder.ToTable("PairedDevices");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.DeviceName).IsRequired().HasMaxLength(160);
        builder.Property(x => x.DeviceIdentifier).IsRequired().HasMaxLength(256);
        builder.Property(x => x.PublicKeySubjectInfo).IsRequired();
        builder.HasIndex(x => x.DeviceIdentifier).IsUnique();
    }
}

internal sealed class SecurityEventConfiguration : IEntityTypeConfiguration<SecurityEvent>
{
    public void Configure(EntityTypeBuilder<SecurityEvent> builder)
    {
        builder.ToTable("SecurityEvents");
        builder.HasKey(x => x.Id);
        builder.Property(x => x.Summary).IsRequired().HasMaxLength(512);
        builder.Property(x => x.Details).HasMaxLength(2048);
        builder.HasIndex(x => x.OccurredAtUtc);
        builder.HasIndex(x => x.EventType);
    }
}

internal sealed class UserSettingsConfiguration : IEntityTypeConfiguration<UserSettings>
{
    public void Configure(EntityTypeBuilder<UserSettings> builder)
    {
        builder.ToTable("UserSettings");
        builder.HasKey(x => x.Id);
    }
}
