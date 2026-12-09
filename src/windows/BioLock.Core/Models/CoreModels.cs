using BioLock.Core.Enums;

namespace BioLock.Core.Models;

public sealed record ProcessIdentity(
    int ProcessId,
    int ParentProcessId,
    string ProcessName,
    string? ExecutablePath,
    string? Sha256Hash,
    bool IsElevated);

public sealed record EnforcementResult(
    bool Succeeded,
    ProtectionStatus ResultingStatus,
    string? FailureReason = null,
    bool IsElevationBlocked = false);

public sealed record RateLimitDecision(
    bool IsAllowed,
    int RemainingAttemptsBeforeCooldown,
    DateTimeOffset? RetryAfterUtc);

public sealed record HashedSecret(
    byte[] Hash,
    byte[] Salt,
    int Iterations);

public sealed record DiscoveredApplication(
    string DisplayName,
    string ExecutablePath,
    ApplicationDiscoverySource Source,
    string? PublisherName,
    string? Sha256Hash,
    bool IsAlreadyProtected,
    bool IsElevated = false);

public sealed record ExecutableMetadata(
    string DisplayName,
    string NormalizedPath,
    string? PublisherName,
    string? Sha256Hash);

public sealed record AuthenticationResult(
    bool Succeeded,
    AuthenticationMethodType Method,
    AuthenticationFailureReason FailureReason = AuthenticationFailureReason.None,
    string? Message = null,
    RateLimitDecision? RateLimit = null)
{
    public static AuthenticationResult Success(AuthenticationMethodType method) =>
        new(true, method, AuthenticationFailureReason.None);

    public static AuthenticationResult Failure(
        AuthenticationMethodType method,
        AuthenticationFailureReason reason,
        string message,
        RateLimitDecision? rateLimit = null) =>
        new(false, method, reason, message, rateLimit);
}

public sealed record AuthenticationStatusSummary(
    bool IsPasswordConfigured,
    bool IsPasswordEnabled,
    bool IsPinConfigured,
    bool IsPinEnabled,
    bool IsWindowsHelloEnabled,
    WindowsHelloAvailability WindowsHelloAvailability,
    int FailedAttempts,
    DateTimeOffset? LockoutUntilUtc,
    bool IsAndroidBiometricEnabled = false,
    int ActivePairedDeviceCount = 0);

public sealed record PairedDeviceSummary(
    Guid Id,
    string DeviceName,
    string DeviceIdentifier,
    string PublicKeyFingerprint,
    DeviceTrustStatus TrustStatus,
    DateTimeOffset PairedAtUtc,
    DateTimeOffset? RevokedAtUtc);

public sealed record CompanionPairingSessionState(
    Guid PairingId,
    CompanionPairingStage Stage,
    string PairingToken,
    string HostId,
    string HostName,
    int ListenPort,
    IReadOnlyList<string> HostAddresses,
    string QrPayloadJson,
    DateTimeOffset ExpiresAtUtc,
    string? PendingDeviceName = null,
    string? PendingDeviceIdentifier = null,
    string? PendingPublicKeyFingerprint = null,
    string? ConfirmationCode = null,
    string? Message = null,
    string? ServerCertFingerprint = null,
    bool HasUsableLanAddress = true);

public sealed record CompanionChallengeStatus(
    Guid ChallengeId,
    Guid? ApplicationId,
    string TargetDisplayName,
    CompanionChallengeState State,
    DateTimeOffset ExpiresAtUtc,
    string? ApprovedByDeviceName = null,
    string? Message = null);

public sealed record CompanionTransportStatus(
    bool IsListening,
    int ListenPort,
    string HostId,
    string HostName,
    IReadOnlyList<string> LocalAddresses,
    string? ServerCertFingerprint = null,
    bool HasUsableLanAddress = true,
    string? LastError = null);

public sealed record GeneratedRecoveryMaterial(
    Guid RecoveryKeyId,
    string MasterRecoveryKey,
    IReadOnlyList<string> BackupCodes);

public sealed record RecoveryStatusSummary(
    bool IsRecoveryKeyConfigured,
    bool IsRecoveryKeyConfirmed,
    int RemainingBackupCodesCount,
    int TotalBackupCodesCount);

public sealed record RecoveryAuthorizationResult(
    bool Succeeded,
    Guid? AuthorizationToken,
    DateTimeOffset? ExpiresAtUtc,
    string MethodUsed,
    string? ErrorMessage = null,
    RateLimitDecision? RateLimit = null);

public sealed record RecoveryCompletionResult(
    bool Succeeded,
    string? Message = null,
    GeneratedRecoveryMaterial? RotatedRecoveryMaterial = null);
