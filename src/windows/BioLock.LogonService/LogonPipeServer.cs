using System.Buffers.Binary;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using BioLock.Core.Constants;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.LogonService;

/// <summary>
/// Hosts a LocalSystem-only Named Pipe consumed by BioLock.CredentialProvider.dll inside LogonUI.exe.
/// </summary>
public sealed partial class LogonPipeServer(ILogger<LogonPipeServer> logger) : BackgroundService
{
    private readonly Lock _gate = new();
    private readonly List<NamedPipeServerStream> _clients = [];
    private PendingUnlockCredential? _pendingUnlock;

    private sealed record PendingUnlockCredential(
        string Username,
        string Password,
        DateTimeOffset ExpiresAtUtc);

    public async Task<bool> DispatchUnlockAsync(string username, string password, CancellationToken cancellationToken = default)
    {
        byte[] payload = BuildCredentialPacket(username, password);
        List<NamedPipeServerStream> snapshot;
        lock (_gate)
        {
            snapshot = [.. _clients];
            if (snapshot.Count == 0)
            {
                // Queue briefly in case LogonUI / CredentialProvider is still initializing on boot/wake.
                _pendingUnlock = new PendingUnlockCredential(username, password, DateTimeOffset.UtcNow.AddSeconds(15));
                return true;
            }
        }

        bool delivered = false;
        foreach (NamedPipeServerStream client in snapshot)
        {
            try
            {
                if (client.IsConnected)
                {
                    await client.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    await client.FlushAsync(cancellationToken).ConfigureAwait(false);
                    delivered = true;
                }
            }
            catch (IOException)
            {
                RemoveClient(client);
            }
        }

        if (!delivered)
        {
            lock (_gate)
            {
                _pendingUnlock = new PendingUnlockCredential(username, password, DateTimeOffset.UtcNow.AddSeconds(15));
            }
        }

        return true;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        PipeSecurity pipeSecurity = CreateSystemOnlyPipeSecurity();

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(
                    BioLockConstants.LogonPipeName,
                    PipeDirection.Out,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    pipeSecurity);

                await pipe.WaitForConnectionAsync(stoppingToken).ConfigureAwait(false);

                PendingUnlockCredential? pending = null;
                lock (_gate)
                {
                    _clients.Add(pipe);
                    if (_pendingUnlock is { } p && p.ExpiresAtUtc > DateTimeOffset.UtcNow)
                    {
                        pending = p;
                        _pendingUnlock = null;
                    }
                }

                if (pending is not null)
                {
                    byte[] payload = BuildCredentialPacket(pending.Username, pending.Password);
                    await pipe.WriteAsync(payload, stoppingToken).ConfigureAwait(false);
                    await pipe.FlushAsync(stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                pipe?.Dispose();
                break;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogPipeError(logger, ex);
                pipe?.Dispose();
                await Task.Delay(250, stoppingToken).ConfigureAwait(false);
            }
        }

        List<NamedPipeServerStream> toDispose;
        lock (_gate)
        {
            toDispose = [.. _clients];
            _clients.Clear();
        }

        foreach (NamedPipeServerStream c in toDispose)
        {
            c.Dispose();
        }
    }

    private void RemoveClient(NamedPipeServerStream client)
    {
        lock (_gate)
        {
            _clients.Remove(client);
        }

        client.Dispose();
    }

    private static byte[] BuildCredentialPacket(string username, string password)
    {
        string combined = $"{username}\0{password}\0";
        byte[] body = Encoding.Unicode.GetBytes(combined);
        byte[] packet = new byte[4 + body.Length];
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(0, 4), body.Length);
        body.CopyTo(packet.AsSpan(4));
        return packet;
    }

    private static PipeSecurity CreateSystemOnlyPipeSecurity()
    {
        var security = new PipeSecurity();
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        security.AddAccessRule(new PipeAccessRule(
            systemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));
        return security;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Logon pipe server error")]
    private static partial void LogPipeError(ILogger logger, Exception ex);
}
