using BioLock.Core.Enums;

namespace BioLock.Core.Entities;

public sealed class ProtectedApplication
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string DisplayName { get; set; }
    public required string ExecutablePath { get; set; }
    public string? ExecutableSha256 { get; set; }
    public string? PublisherName { get; set; }
    public bool IsEnabled { get; set; } = true;
    public ProtectionStatus CurrentStatus { get; set; } = ProtectionStatus.Locked;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
    public DateTimeOffset? LastUnlockedAtUtc { get; set; }

    public ApplicationRelockSettings? RelockSettings { get; set; }
}

public sealed class ApplicationRelockSettings
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid ProtectedApplicationId { get; set; }
    public bool RelockOnSessionLock { get; set; } = true;
    public bool RelockOnAppExit { get; set; } = true;
    public int? InAppInactivitySeconds { get; set; } = 300;
    public int? BackgroundInactivitySeconds { get; set; } = 300;
    public int? SystemInactivitySeconds { get; set; } = 300;

    public ProtectedApplication? ProtectedApplication { get; set; }
}

public sealed class AuthenticationSettings
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public bool IsPasswordEnabled { get; set; }
    public bool IsPinEnabled { get; set; }
    public bool IsWindowsHelloEnabled { get; set; }
    public bool IsAndroidBiometricEnabled { get; set; }
    public int FailedAttempts { get; set; }
    public DateTimeOffset? LockoutUntilUtc { get; set; }
    public DateTimeOffset UpdatedAtUtc { get; set; }
}

public sealed class CredentialVerifier
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public AuthenticationMethodType MethodType { get; set; }
    public required byte[] ProtectedPayload { get; set; }
    public required byte[] Salt { get; set; }
    public int Iterations { get; set; }
    public int Version { get; set; } = 1;
    public bool IsActive { get; set; } = true;
    public DateTimeOffset CreatedAtUtc { get; set; }
}

public sealed class RecoveryKeyVerifier
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required byte[] ProtectedPayload { get; set; }
    public required byte[] Salt { get; set; }
    public int Iterations { get; set; }
    public bool UserConfirmedStorage { get; set; }
    public bool IsActive { get; set; } = true;
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset? LastUsedAtUtc { get; set; }
}

public sealed class BackupCodeVerifier
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public int CodeIndex { get; set; }
    public required byte[] ProtectedPayload { get; set; }
    public required byte[] Salt { get; set; }
    public int Iterations { get; set; }
    public bool IsConsumed { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset? ConsumedAtUtc { get; set; }
}

public sealed class PairedDevice
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public required string DeviceName { get; set; }
    public required string DeviceIdentifier { get; set; }
    public required byte[] PublicKeySubjectInfo { get; set; }
    public DeviceTrustStatus TrustStatus { get; set; } = DeviceTrustStatus.Pending;
    public DateTimeOffset PairedAtUtc { get; set; }
    public DateTimeOffset? RevokedAtUtc { get; set; }
}

public sealed class SecurityEvent
{
    public long Id { get; set; }
    public SecurityEventType EventType { get; set; }
    public Guid? ProtectedApplicationId { get; set; }
    public required string Summary { get; set; }
    public string? Details { get; set; }
    public bool Succeeded { get; set; } = true;
    public DateTimeOffset OccurredAtUtc { get; set; }
}

public sealed class UserSettings
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public bool IsInitialSetupCompleted { get; set; }
    public bool LaunchAgentOnWindowsSignIn { get; set; } = true;
    public bool ShowSecurityNotifications { get; set; } = true;
    public bool HideSensitiveAppNamesInNotifications { get; set; } = true;
    public int DefaultInAppInactivitySeconds { get; set; } = 300;
    public int DefaultBackgroundInactivitySeconds { get; set; } = 300;
    public int DefaultSystemInactivitySeconds { get; set; } = 300;
    public DateTimeOffset UpdatedAtUtc { get; set; }
}
