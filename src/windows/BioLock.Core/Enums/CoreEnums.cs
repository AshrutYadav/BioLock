namespace BioLock.Core.Enums;

public enum AuthenticationMethodType
{
    Password = 1,
    Pin = 2,
    WindowsHello = 3,
    AndroidBiometric = 4
}

public enum ProtectionStatus
{
    Locked = 1,
    Unlocked = 2,
    Suspended = 3,
    MissingExecutable = 4,
    ElevationUnsupported = 5,
    Disabled = 6
}

public enum EnforcementAction
{
    HideAndSuspend = 1,
    HideOnly = 2,
    PromptOnly = 3
}

public enum RelockTriggerType
{
    SessionLock = 1,
    ApplicationExit = 2,
    InAppInactivity = 3,
    BackgroundInactivity = 4,
    SystemInactivity = 5
}

public enum SecurityEventType
{
    SetupCompleted = 1,
    ApplicationAdded = 2,
    ApplicationRemoved = 3,
    ApplicationLocked = 4,
    ApplicationUnlocked = 5,
    AuthenticationSucceeded = 6,
    AuthenticationFailed = 7,
    AuthenticationRateLimited = 8,
    RecoveryKeyUsed = 9,
    BackupCodeUsed = 10,
    CredentialsRotated = 11,
    AgentStarted = 12,
    AgentStopped = 13,
    EnforcementFailure = 14,
    ElevationBoundaryBlocked = 15,
    CrashRecoveryResumedProcess = 16,
    ApplicationHashMismatch = 17,
    DevicePaired = 18,
    DeviceRevoked = 19,
    CompanionUnlockApproved = 20,
    CompanionUnlockRejected = 21
}

public enum CompanionPairingStage
{
    Idle = 0,
    AwaitingPhoneConnection = 1,
    AwaitingDesktopApproval = 2,
    Approved = 3,
    Expired = 4,
    Canceled = 5
}

public enum CompanionChallengeState
{
    Pending = 0,
    Approved = 1,
    Rejected = 2,
    Expired = 3,
    Canceled = 4
}

public enum DeviceTrustStatus
{
    Pending = 0,
    Active = 1,
    Revoked = 2
}

public enum ApplicationDiscoverySource
{
    InstalledShortcut = 1,
    RunningProcess = 2,
    ManualBrowse = 3
}

public enum WindowsHelloAvailability
{
    Available = 1,
    DeviceNotPresent = 2,
    NotConfiguredForUser = 3,
    DisabledByPolicy = 4,
    DeviceBusy = 5,
    Unavailable = 6
}

public enum AuthenticationFailureReason
{
    None = 0,
    InvalidCredentials = 1,
    MethodNotConfigured = 2,
    MethodDisabled = 3,
    RateLimited = 4,
    Canceled = 5,
    Unavailable = 6
}
