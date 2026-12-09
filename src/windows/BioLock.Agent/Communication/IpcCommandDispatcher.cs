using System.Text;
using System.Text.Json;
using BioLock.Agent.Enforcement;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Enforcement.ApplicationControl;
using BioLock.Protocol.Messages;
using BioLock.Protocol.Versioning;
using BioLock.Security.Companion;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace BioLock.Agent.Communication;

/// <summary>
/// Parses, validates, authorizes, and dispatches versioned IPC requests from Desktop clients.
/// </summary>
public sealed class IpcCommandDispatcher(
    IServiceScopeFactory scopeFactory,
    HybridEnforcementEngine enforcementEngine,
    ProtectionCoordinator coordinator,
    CompanionBroker companionBroker,
    IProcessInspector processInspector,
    TimeProvider timeProvider,
    IHostApplicationLifetime lifetime)
{
    public const int MaxIpcLineLength = 65_536;

    public Task HandleStreamsAsync(Stream inputStream, Stream outputStream, CancellationToken cancellationToken) =>
        HandleStreamsAsync(inputStream, outputStream, callerProcessId: null, cancellationToken);

    public async Task HandleStreamsAsync(
        Stream inputStream,
        Stream outputStream,
        int? callerProcessId,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);

        using var reader = new StreamReader(inputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        await using var writer = new StreamWriter(outputStream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        string? line = await ReadBoundedLineAsync(reader, MaxIpcLineLength, cancellationToken).ConfigureAwait(false);
        if (line is null)
        {
            return;
        }

        if (line.Length > MaxIpcLineLength)
        {
            IpcResponse tooLarge = IpcResponse.Fail(Guid.Empty, "PAYLOAD_TOO_LARGE", "IPC request exceeded maximum allowed size.");
            await writer.WriteLineAsync(JsonSerializer.Serialize(tooLarge)).ConfigureAwait(false);
            return;
        }

        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        IpcRequest? request;
        try
        {
            request = JsonSerializer.Deserialize<IpcRequest>(line);
        }
        catch (JsonException)
        {
            IpcResponse invalid = IpcResponse.Fail(Guid.Empty, "INVALID_JSON", "Malformed IPC request.");
            await writer.WriteLineAsync(JsonSerializer.Serialize(invalid)).ConfigureAwait(false);
            return;
        }

        if (request is null || !ProtocolMetadata.IsSupportedVersion(request.Version))
        {
            IpcResponse badVer = IpcResponse.Fail(
                request?.RequestId ?? Guid.Empty,
                "UNSUPPORTED_VERSION",
                "Unsupported IPC protocol version.");
            await writer.WriteLineAsync(JsonSerializer.Serialize(badVer)).ConfigureAwait(false);
            return;
        }

        IpcResponse response = await DispatchAsync(request, callerProcessId, cancellationToken).ConfigureAwait(false);
        await writer.WriteLineAsync(JsonSerializer.Serialize(response)).ConfigureAwait(false);
    }

    public Task<IpcResponse> DispatchAsync(IpcRequest request, CancellationToken cancellationToken) =>
        DispatchAsync(request, callerProcessId: null, cancellationToken);

    public async Task<IpcResponse> DispatchAsync(IpcRequest request, int? callerProcessId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);

        switch (request.Command)
        {
            case IpcCommandType.Ping:
                return IpcResponse.Ok(request.RequestId, "pong");

            case IpcCommandType.GetStatus:
                using (IServiceScope statusScope = scopeFactory.CreateScope())
                {
                    IProtectedApplicationRepository appRepo =
                        statusScope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();
                    IReadOnlyList<Core.Entities.ProtectedApplication> apps =
                        await appRepo.GetAllAsync(cancellationToken).ConfigureAwait(false);
                    var snapshot = new AgentStatusSnapshot(
                        IsRunning: true,
                        ActiveProtectedAppCount: apps.Count(a => a.IsEnabled),
                        SuspendedProcessCount: enforcementEngine.SuspendedProcessCount,
                        CapturedAtUtc: timeProvider.GetUtcNow());
                    return IpcResponse.Ok(request.RequestId, payloadJson: JsonSerializer.Serialize(snapshot));
                }

            case IpcCommandType.ReloadPolicies:
                await coordinator.ReloadPoliciesAsync(cancellationToken).ConfigureAwait(false);
                return IpcResponse.Ok(request.RequestId, "Policies reloaded.");

            case IpcCommandType.GetPendingUnlocks:
                IReadOnlyList<PendingUnlockInfo> pending = coordinator.GetPendingUnlocks();
                return IpcResponse.Ok(request.RequestId, payloadJson: JsonSerializer.Serialize(pending));

            case IpcCommandType.LockApplication:
                if (request.ApplicationId is not { } lockAppId)
                {
                    return IpcResponse.Fail(request.RequestId, "MISSING_APP_ID", "ApplicationId is required.");
                }
                await coordinator.LockApplicationAsync(lockAppId, cancellationToken: cancellationToken).ConfigureAwait(false);
                return IpcResponse.Ok(request.RequestId, "Application locked.");

            case IpcCommandType.UnlockApplication:
                return await HandleUnlockAsync(request, callerProcessId, cancellationToken).ConfigureAwait(false);

            case IpcCommandType.RelockAllApplications:
                await coordinator.RelockAllApplicationsAsync(cancellationToken).ConfigureAwait(false);
                return IpcResponse.Ok(request.RequestId, "All protected applications relocked.");

            case IpcCommandType.StartCompanionPairing:
                return IpcResponse.Ok(
                    request.RequestId,
                    payloadJson: JsonSerializer.Serialize(companionBroker.StartPairingSession()));

            case IpcCommandType.GetCompanionPairingStatus:
                return IpcResponse.Ok(
                    request.RequestId,
                    payloadJson: JsonSerializer.Serialize(companionBroker.GetPairingStatus()));

            case IpcCommandType.ApproveCompanionPairing:
                try
                {
                    CompanionPairingSessionState approved = await companionBroker
                        .ApprovePairingAsync(cancellationToken)
                        .ConfigureAwait(false);
                    return IpcResponse.Ok(
                        request.RequestId,
                        approved.Message,
                        JsonSerializer.Serialize(approved));
                }
                catch (InvalidOperationException ex)
                {
                    return IpcResponse.Fail(request.RequestId, "PAIRING_STATE_INVALID", ex.Message);
                }

            case IpcCommandType.CancelCompanionPairing:
                companionBroker.CancelPairing();
                return IpcResponse.Ok(
                    request.RequestId,
                    "Pairing canceled.",
                    JsonSerializer.Serialize(companionBroker.GetPairingStatus()));

            case IpcCommandType.IssueCompanionChallenge:
                IssueCompanionChallengePayload? challengeReq = null;
                if (!string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    try
                    {
                        challengeReq = JsonSerializer.Deserialize<IssueCompanionChallengePayload>(request.PayloadJson);
                    }
                    catch (JsonException)
                    {
                        return IpcResponse.Fail(request.RequestId, "INVALID_PAYLOAD", "Malformed challenge request.");
                    }
                }

                CompanionChallengeStatus issued = companionBroker.IssueChallenge(
                    challengeReq?.ApplicationId ?? request.ApplicationId,
                    challengeReq?.TargetDisplayName ?? "BioLock");
                return IpcResponse.Ok(request.RequestId, payloadJson: JsonSerializer.Serialize(issued));

            case IpcCommandType.GetCompanionChallengeStatus:
                if (string.IsNullOrWhiteSpace(request.PayloadJson))
                {
                    return IpcResponse.Fail(request.RequestId, "MISSING_PAYLOAD", "Challenge query payload is required.");
                }

                CompanionChallengeQueryPayload? query;
                try
                {
                    query = JsonSerializer.Deserialize<CompanionChallengeQueryPayload>(request.PayloadJson);
                }
                catch (JsonException)
                {
                    return IpcResponse.Fail(request.RequestId, "INVALID_PAYLOAD", "Malformed challenge query payload.");
                }

                if (query is null)
                {
                    return IpcResponse.Fail(request.RequestId, "INVALID_PAYLOAD", "Challenge query cannot be null.");
                }

                return IpcResponse.Ok(
                    request.RequestId,
                    payloadJson: JsonSerializer.Serialize(companionBroker.GetChallengeStatus(query.ChallengeId)));

            case IpcCommandType.GetCompanionTransportStatus:
                return IpcResponse.Ok(
                    request.RequestId,
                    payloadJson: JsonSerializer.Serialize(companionBroker.GetTransportStatus()));

            case IpcCommandType.ShutdownAgent:
                if (callerProcessId is not null && !IsCallerBioLockDesktop(callerProcessId))
                {
                    return IpcResponse.Fail(
                        request.RequestId,
                        "UNAUTHORIZED_IPC_CALLER",
                        "ShutdownAgent must originate from BioLock.Desktop.exe.");
                }

                lifetime.StopApplication();
                return IpcResponse.Ok(request.RequestId, "Agent shutdown initiated.");

            default:
                return IpcResponse.Fail(
                    request.RequestId,
                    "UNKNOWN_COMMAND",
                    $"Unsupported IPC command {request.Command}.");
        }
    }

    private async Task<IpcResponse> HandleUnlockAsync(IpcRequest request, int? callerProcessId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.PayloadJson))
        {
            return IpcResponse.Fail(request.RequestId, "MISSING_PAYLOAD", "Unlock payload is required.");
        }

        UnlockApplicationPayload? payload;
        try
        {
            payload = JsonSerializer.Deserialize<UnlockApplicationPayload>(request.PayloadJson);
        }
        catch (JsonException)
        {
            return IpcResponse.Fail(request.RequestId, "INVALID_PAYLOAD", "Malformed unlock payload.");
        }

        if (payload is null)
        {
            return IpcResponse.Fail(request.RequestId, "INVALID_PAYLOAD", "Unlock payload cannot be null.");
        }

        if (payload.Method == AuthenticationMethodType.WindowsHello)
        {
            if (!payload.WindowsHelloVerifiedByDesktop || !IsCallerBioLockDesktop(callerProcessId))
            {
                return IpcResponse.Fail(
                    request.RequestId,
                    "UNAUTHORIZED_IPC_CALLER",
                    "Windows Hello unlock assertion must originate from the verified BioLock Desktop process.");
            }

            bool releasedHello = await coordinator.UnlockApplicationAsync(payload.ApplicationId, cancellationToken).ConfigureAwait(false);
            return releasedHello
                ? IpcResponse.Ok(request.RequestId, "Application unlocked via Windows Hello.")
                : IpcResponse.Fail(request.RequestId, "UNLOCK_PARTIAL", "Failed to resume one or more application processes.");
        }

        if (payload.Method is not (AuthenticationMethodType.Password or AuthenticationMethodType.Pin))
        {
            return IpcResponse.Fail(request.RequestId, "UNSUPPORTED_METHOD", $"Method {payload.Method} is not enabled.");
        }

        using IServiceScope scope = scopeFactory.CreateScope();
        IAuthenticationService authService = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        AuthenticationResult authResult = payload.Method == AuthenticationMethodType.Password
            ? await authService.VerifyPasswordAsync(payload.Secret ?? string.Empty, cancellationToken).ConfigureAwait(false)
            : await authService.VerifyPinAsync(payload.Secret ?? string.Empty, cancellationToken).ConfigureAwait(false);

        if (!authResult.Succeeded)
        {
            return IpcResponse.Fail(request.RequestId, "AUTH_FAILED", authResult.Message ?? "Authentication failed.");
        }

        bool released = await coordinator.UnlockApplicationAsync(payload.ApplicationId, cancellationToken).ConfigureAwait(false);
        return released
            ? IpcResponse.Ok(request.RequestId, "Application unlocked.")
            : IpcResponse.Fail(request.RequestId, "UNLOCK_PARTIAL", "Failed to resume one or more application processes.");
    }

    private bool IsCallerBioLockDesktop(int? callerProcessId)
    {
        if (callerProcessId is not { } pid || pid <= 4)
        {
            return false;
        }

        ProcessIdentity? identity = processInspector.GetProcessIdentity(pid);
        return identity?.ExecutablePath is { } path &&
               string.Equals(Path.GetFileName(path), "BioLock.Desktop.exe", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string?> ReadBoundedLineAsync(StreamReader reader, int maxLength, CancellationToken cancellationToken)
    {
        var buffer = new char[1];
        var sb = new StringBuilder();
        bool anyRead = false;

        while (await reader.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false) > 0)
        {
            anyRead = true;
            char c = buffer[0];
            if (c == '\n')
            {
                break;
            }

            if (c == '\r')
            {
                continue;
            }

            sb.Append(c);
            if (sb.Length > maxLength)
            {
                return sb.ToString();
            }
        }

        return anyRead ? sb.ToString() : null;
    }
}
