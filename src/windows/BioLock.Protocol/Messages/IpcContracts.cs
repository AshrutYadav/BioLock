using BioLock.Core.Enums;
using BioLock.Protocol.Versioning;

namespace BioLock.Protocol.Messages;

public enum IpcCommandType
{
    Ping = 1,
    GetStatus = 2,
    ReloadPolicies = 3,
    UnlockApplication = 4,
    LockApplication = 5,
    ShutdownAgent = 6,
    GetPendingUnlocks = 7,
    RelockAllApplications = 8,
    StartCompanionPairing = 9,
    GetCompanionPairingStatus = 10,
    ApproveCompanionPairing = 11,
    CancelCompanionPairing = 12,
    IssueCompanionChallenge = 13,
    GetCompanionChallengeStatus = 14,
    GetCompanionTransportStatus = 15
}

public sealed record IssueCompanionChallengePayload(
    Guid? ApplicationId,
    string TargetDisplayName);

public sealed record CompanionChallengeQueryPayload(
    Guid ChallengeId);

public sealed record UnlockApplicationPayload(
    Guid ApplicationId,
    AuthenticationMethodType Method,
    string? Secret = null,
    bool WindowsHelloVerifiedByDesktop = false);

public sealed record PendingUnlockInfo(
    Guid ApplicationId,
    string DisplayName,
    string ExecutablePath,
    int ProcessId);

public sealed record IpcRequest(
    string Version,
    Guid RequestId,
    IpcCommandType Command,
    Guid? ApplicationId = null,
    string? PayloadJson = null)
{
    public static IpcRequest Create(IpcCommandType command, Guid? applicationId = null, string? payloadJson = null) =>
        new(ProtocolMetadata.CurrentVersion, Guid.NewGuid(), command, applicationId, payloadJson);
}

public sealed record IpcResponse(
    string Version,
    Guid RequestId,
    bool Succeeded,
    string? ErrorCode = null,
    string? Message = null,
    string? PayloadJson = null)
{
    public static IpcResponse Ok(Guid requestId, string? message = null, string? payloadJson = null) =>
        new(ProtocolMetadata.CurrentVersion, requestId, true, null, message, payloadJson);

    public static IpcResponse Fail(Guid requestId, string errorCode, string message) =>
        new(ProtocolMetadata.CurrentVersion, requestId, false, errorCode, message);
}

public sealed record AgentStatusSnapshot(
    bool IsRunning,
    int ActiveProtectedAppCount,
    int SuspendedProcessCount,
    DateTimeOffset CapturedAtUtc);
