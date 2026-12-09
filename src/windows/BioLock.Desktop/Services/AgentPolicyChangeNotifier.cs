using BioLock.Core.Interfaces;
using BioLock.Protocol.Messages;
using Microsoft.Extensions.Logging;

namespace BioLock.Desktop.Services;

public sealed partial class AgentPolicyChangeNotifier(
    IAgentIpcClient ipcClient,
    ILogger<AgentPolicyChangeNotifier> logger) : IPolicyChangeNotifier
{
    public Task NotifyPoliciesChangedAsync(CancellationToken cancellationToken = default) =>
        SendCommandSafelyAsync(IpcCommandType.ReloadPolicies, cancellationToken);

    public Task NotifyRelockAllAsync(CancellationToken cancellationToken = default) =>
        SendCommandSafelyAsync(IpcCommandType.RelockAllApplications, cancellationToken);

    private async Task SendCommandSafelyAsync(IpcCommandType command, CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await ipcClient
                .SendAsync(IpcRequest.Create(command), TimeSpan.FromSeconds(1), cancellationToken)
                .ConfigureAwait(false);

            if (!response.Succeeded)
            {
                LogPolicyReloadWarning(logger, response.ErrorCode ?? "UNKNOWN", response.Message ?? string.Empty);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is System.IO.IOException or UnauthorizedAccessException)
        {
            LogAgentPipeUnavailable(logger, ex.Message);
        }
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Policy reload notification skipped ({ErrorCode}): {Message}")]
    private static partial void LogPolicyReloadWarning(ILogger logger, string errorCode, string message);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Agent pipe unavailable during policy reload notification: {Reason}")]
    private static partial void LogAgentPipeUnavailable(ILogger logger, string reason);
}
