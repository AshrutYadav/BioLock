using System.IO.Pipes;
using BioLock.Windows.Identity;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.Agent.Communication;

/// <summary>
/// Hosts the current-user-only Named Pipe server for Desktop-to-Agent IPC.
/// </summary>
public sealed partial class NamedPipeIpcServer(
    IpcCommandDispatcher dispatcher,
    ILogger<NamedPipeIpcServer> logger) : BackgroundService
{
    private readonly string _pipeName = WindowsPipeSecurityFactory.GetCurrentUserPipeName();

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogServerListening(logger, _pipeName);

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = new NamedPipeServerStream(
                    _pipeName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly,
                    inBufferSize: 4096,
                    outBufferSize: 4096);

                await server.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);
                int? callerPid = WindowsPipeSecurityFactory.TryGetClientProcessId(server);
                await dispatcher.HandleStreamsAsync(server, server, callerPid, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogPipeLoopError(logger, ex);
                await Task.Delay(TimeSpan.FromMilliseconds(250), stoppingToken).ConfigureAwait(false);
            }
            finally
            {
                if (server is not null)
                {
                    await server.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "BioLock Agent IPC server listening on pipe {PipeName}")]
    private static partial void LogServerListening(ILogger logger, string pipeName);

    [LoggerMessage(Level = LogLevel.Error, Message = "Error in Named Pipe IPC listener loop")]
    private static partial void LogPipeLoopError(ILogger logger, Exception ex);
}
