using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using BioLock.Protocol.Messages;
using BioLock.Windows.Identity;

namespace BioLock.Desktop.Services;

public interface IAgentIpcClient
{
    Task<IpcResponse> SendAsync(IpcRequest request, TimeSpan? timeout = null, CancellationToken cancellationToken = default);
}

public sealed class AgentIpcClient : IAgentIpcClient
{
    private readonly string _pipeName = WindowsPipeSecurityFactory.GetCurrentUserPipeName();

    public async Task<IpcResponse> SendAsync(IpcRequest request, TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        int timeoutMs = (int)Math.Clamp((timeout ?? TimeSpan.FromSeconds(2)).TotalMilliseconds, 100, 30_000);
        await using var client = new NamedPipeClientStream(
            ".",
            _pipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);

        try
        {
            await client.ConnectAsync(timeoutMs, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is TimeoutException or UnauthorizedAccessException or IOException)
        {
            return IpcResponse.Fail(request.RequestId, "AGENT_UNAVAILABLE", "BioLock Agent is not currently running.");
        }

        return await SendOverStreamsAsync(client, client, request, cancellationToken).ConfigureAwait(false);
    }

    public static async Task<IpcResponse> SendOverStreamsAsync(
        Stream inputStream,
        Stream outputStream,
        IpcRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(inputStream);
        ArgumentNullException.ThrowIfNull(outputStream);
        ArgumentNullException.ThrowIfNull(request);

        await using var writer = new StreamWriter(outputStream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(inputStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);

        await writer.WriteLineAsync(JsonSerializer.Serialize(request)).ConfigureAwait(false);
        string? line = await reader.ReadLineAsync(cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(line))
        {
            return IpcResponse.Fail(request.RequestId, "EMPTY_RESPONSE", "BioLock Agent closed the connection without responding.");
        }

        return JsonSerializer.Deserialize<IpcResponse>(line)
            ?? IpcResponse.Fail(request.RequestId, "INVALID_RESPONSE", "BioLock Agent returned an unreadable response.");
    }
}
