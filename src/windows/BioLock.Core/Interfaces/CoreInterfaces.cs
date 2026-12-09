using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Models;

namespace BioLock.Core.Interfaces;

public interface ISecretProtector
{
    byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> optionalEntropy = default);
    byte[] Unprotect(ReadOnlySpan<byte> protectedData, ReadOnlySpan<byte> optionalEntropy = default);
}

public interface IPasswordHasher
{
    HashedSecret HashSecret(ReadOnlySpan<char> secret, int iterations);
    bool VerifySecret(ReadOnlySpan<char> secret, HashedSecret expected);
}

public interface IRateLimiter
{
    Task<RateLimitDecision> CheckAllowedAsync(CancellationToken cancellationToken = default);
    Task<RateLimitDecision> RecordFailureAsync(CancellationToken cancellationToken = default);
    Task ResetAsync(CancellationToken cancellationToken = default);
}

public interface IProtectedApplicationRepository
{
    Task<IReadOnlyList<ProtectedApplication>> GetAllAsync(CancellationToken cancellationToken = default);
    Task<ProtectedApplication?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<ProtectedApplication?> GetByExecutablePathAsync(string executablePath, CancellationToken cancellationToken = default);
    Task AddAsync(ProtectedApplication application, CancellationToken cancellationToken = default);
    Task UpdateAsync(ProtectedApplication application, CancellationToken cancellationToken = default);
    Task DeleteAsync(Guid id, CancellationToken cancellationToken = default);
}

public interface IAuthenticationSettingsRepository
{
    Task<AuthenticationSettings> GetOrCreateAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(AuthenticationSettings settings, CancellationToken cancellationToken = default);
}

public interface ICredentialRepository
{
    Task<CredentialVerifier?> GetActiveVerifierAsync(AuthenticationMethodType methodType, CancellationToken cancellationToken = default);
    Task SaveVerifierAsync(CredentialVerifier verifier, CancellationToken cancellationToken = default);
    Task<RecoveryKeyVerifier?> GetActiveRecoveryKeyAsync(CancellationToken cancellationToken = default);
    Task SaveRecoveryKeyAsync(RecoveryKeyVerifier verifier, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<BackupCodeVerifier>> GetBackupCodesAsync(CancellationToken cancellationToken = default);
    Task ReplaceBackupCodesAsync(IReadOnlyList<BackupCodeVerifier> codes, CancellationToken cancellationToken = default);
    Task<bool> TryConsumeBackupCodeAsync(Guid codeId, DateTimeOffset consumedAtUtc, CancellationToken cancellationToken = default);
    Task DeactivateVerifiersAsync(AuthenticationMethodType methodType, CancellationToken cancellationToken = default);
    Task ConfirmRecoveryKeyStorageAsync(Guid recoveryKeyId, CancellationToken cancellationToken = default);
    Task MarkRecoveryKeyUsedAsync(Guid recoveryKeyId, DateTimeOffset usedAtUtc, CancellationToken cancellationToken = default);
}

public interface ISecurityEventRepository
{
    Task AddAsync(SecurityEvent securityEvent, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<SecurityEvent>> GetRecentAsync(int count = 100, CancellationToken cancellationToken = default);
}

public interface IUserSettingsRepository
{
    Task<UserSettings> GetOrCreateAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(UserSettings settings, CancellationToken cancellationToken = default);
}

public interface IPairedDeviceRepository
{
    Task<IReadOnlyList<PairedDevice>> GetAllAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PairedDevice>> GetActiveAsync(CancellationToken cancellationToken = default);
    Task<PairedDevice?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<PairedDevice?> GetByDeviceIdentifierAsync(string deviceIdentifier, CancellationToken cancellationToken = default);
    Task AddAsync(PairedDevice device, CancellationToken cancellationToken = default);
    Task UpdateAsync(PairedDevice device, CancellationToken cancellationToken = default);
    Task DeleteAsync(Guid id, CancellationToken cancellationToken = default);
}

public interface IProcessInspector
{
    IReadOnlyList<ProcessIdentity> EnumerateProcesses();
    ProcessIdentity? GetProcessIdentity(int processId);
    string? ComputeFileSha256(string filePath);
}

public interface IEnforcementEngine
{
    Task<EnforcementResult> EnforceLockAsync(int processId, nint primaryWindowHandle, CancellationToken cancellationToken = default);
    Task<bool> ReleaseLockAsync(int processId, nint primaryWindowHandle, CancellationToken cancellationToken = default);
    Task<int> ResumeAllSuspendedAsync(CancellationToken cancellationToken = default);
}

public interface IWindowsInputMonitor
{
    TimeSpan GetSystemIdleDuration();
}

public interface IExecutableMetadataReader
{
    ExecutableMetadata? ReadMetadata(string executablePath);
}

public interface IApplicationDiscoveryService
{
    Task<IReadOnlyList<DiscoveredApplication>> DiscoverAsync(CancellationToken cancellationToken = default);
}

public interface IApplicationManagementService
{
    Task<IReadOnlyList<ProtectedApplication>> GetApplicationsWithHealthCheckAsync(CancellationToken cancellationToken = default);
    Task<ProtectedApplication> RegisterApplicationAsync(string executablePath, string? customDisplayName = null, CancellationToken cancellationToken = default);
    Task SetProtectionEnabledAsync(Guid applicationId, bool isEnabled, CancellationToken cancellationToken = default);
    Task RelocateApplicationAsync(Guid applicationId, string newExecutablePath, CancellationToken cancellationToken = default);
    Task RemoveApplicationAsync(Guid applicationId, CancellationToken cancellationToken = default);
}

public interface IPolicyChangeNotifier
{
    Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default);
    Task NotifyRelockAllAsync(CancellationToken cancellationToken = default);
}

public interface IWindowsHelloService
{
    Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default);
    Task<AuthenticationResult> VerifyAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default);
}

public interface IAuthenticationService
{
    Task<AuthenticationStatusSummary> GetStatusAsync(CancellationToken cancellationToken = default);
    Task SetPasswordAsync(string newPassword, string? currentPassword = null, CancellationToken cancellationToken = default);
    Task SetPinAsync(string newPin, string? currentPinOrPassword = null, CancellationToken cancellationToken = default);
    Task DisablePinAsync(string currentPasswordOrPin, CancellationToken cancellationToken = default);
    Task SetWindowsHelloEnabledAsync(bool enabled, CancellationToken cancellationToken = default);
    Task SetAndroidBiometricEnabledAsync(bool enabled, CancellationToken cancellationToken = default);
    Task<AuthenticationResult> VerifyPasswordAsync(string password, CancellationToken cancellationToken = default);
    Task<AuthenticationResult> VerifyPinAsync(string pin, CancellationToken cancellationToken = default);
    Task<AuthenticationResult> VerifyWindowsHelloAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default);
}

public interface ICompanionDeviceService
{
    Task<IReadOnlyList<PairedDeviceSummary>> GetPairedDevicesAsync(CancellationToken cancellationToken = default);
    Task<PairedDeviceSummary> PairDeviceDirectlyAsync(string deviceName, string deviceIdentifier, byte[] publicKeySubjectInfo, CancellationToken cancellationToken = default);
    Task RevokeDeviceAsync(Guid deviceId, CancellationToken cancellationToken = default);
    Task RemoveDeviceAsync(Guid deviceId, CancellationToken cancellationToken = default);
}

public interface ISessionMonitor : IDisposable
{
    event EventHandler? SessionLocked;
    event EventHandler? SessionUnlocked;
    void Start();
}

public interface IWindowFocusMonitor : IDisposable
{
    event EventHandler<(int ProcessId, nint WindowHandle)>? WindowShown;
    event EventHandler<(int ProcessId, nint WindowHandle)>? ForegroundChanged;
    void Start();
    int? GetForegroundProcessId();
}

public interface IProcessExitWatcher : IDisposable
{
    event EventHandler<int>? ProcessExited;
    bool WatchProcess(int processId);
    void UnwatchProcess(int processId);
}

public interface IRelockConfigurationService
{
    Task SaveRelockSettingsAsync(ApplicationRelockSettings settings, CancellationToken cancellationToken = default);
}

public interface ISecurityNotificationService
{
    Task NotifyAsync(string title, string message, CancellationToken cancellationToken = default);
}

public interface IStartupRegistrationService
{
    bool IsEnabled();
    void SetEnabled(bool enabled, string? executablePath = null);
}

public interface IRecoveryService
{
    Task<RecoveryStatusSummary> GetStatusAsync(CancellationToken cancellationToken = default);
    Task<GeneratedRecoveryMaterial> GenerateRecoveryMaterialAsync(string? currentPassword = null, CancellationToken cancellationToken = default);
    Task ConfirmRecoveryMaterialStoredAsync(Guid recoveryKeyId, CancellationToken cancellationToken = default);
    Task<RecoveryAuthorizationResult> AuthorizeWithRecoveryKeyAsync(string recoveryKey, CancellationToken cancellationToken = default);
    Task<RecoveryAuthorizationResult> AuthorizeWithBackupCodeAsync(string backupCode, CancellationToken cancellationToken = default);
    Task<RecoveryAuthorizationResult> AuthorizeWithWindowsHelloAsync(nint ownerWindowHandle, CancellationToken cancellationToken = default);
    Task<RecoveryCompletionResult> CompletePasswordResetAsync(
        Guid authorizationToken,
        string newPassword,
        bool rotateRecoveryMaterial = false,
        CancellationToken cancellationToken = default);
}
