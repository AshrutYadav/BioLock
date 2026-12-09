using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using BioLock.Core.Constants;
using BioLock.Protocol.Authentication;
using BioLock.Protocol.Companion;
using BioLock.Protocol.Versioning;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace BioLock.LogonService;

/// <summary>
/// Runs a TLS-encrypted TCP listener in Session 0 (LocalSystem) so paired Android phones can unlock Windows
/// after boot, sleep, or Win+L over the local Wi-Fi network.
/// </summary>
public sealed partial class LogonCompanionListener(
    LogonConfigStore configStore,
    LogonPipeServer pipeServer,
    ILogger<LogonCompanionListener> logger) : BackgroundService
{
    private const int MaxLineLength = 65_536;
    private readonly ConcurrentDictionary<Guid, PendingPcChallenge> _challenges = new();
    private readonly Lock _rateGate = new();
    private int _consecutiveFailures;
    private DateTimeOffset _lockoutUntilUtc = DateTimeOffset.MinValue;

    private sealed record PendingPcChallenge(
        Guid ChallengeId,
        string HostId,
        string NonceBase64,
        DateTimeOffset IssuedAtUtc,
        DateTimeOffset ExpiresAtUtc);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        LogonServiceConfig? config = configStore.Load();
        while (config is null && !stoppingToken.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
            config = configStore.Load();
        }

        if (config is null || stoppingToken.IsCancellationRequested)
        {
            return;
        }

        X509Certificate2 serverCert;
        try
        {
            serverCert = X509CertificateLoader.LoadPkcs12FromFile(
                config.TlsPfxPath,
                config.TlsPfxPassword,
                X509KeyStorageFlags.MachineKeySet);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTlsCertFailed(logger, ex);
            return;
        }

        var listener = new TcpListener(IPAddress.Any, BioLockConstants.DefaultLogonCompanionPort);
        try
        {
            listener.Start();
            LogListenerStarted(logger, BioLockConstants.DefaultLogonCompanionPort);
        }
        catch (SocketException ex)
        {
            LogListenerBindFailed(logger, BioLockConstants.DefaultLogonCompanionPort, ex);
            return;
        }

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException ex)
                {
                    LogAcceptFailed(logger, ex);
                    continue;
                }

                _ = HandleClientAsync(client, serverCert, stoppingToken);
            }
        }
        finally
        {
            listener.Stop();
            serverCert.Dispose();
        }
    }

    private async Task HandleClientAsync(TcpClient client, X509Certificate2 serverCert, CancellationToken stoppingToken)
    {
        using (client)
        {
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
                timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));

                await using var sslStream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                var authOptions = new SslServerAuthenticationOptions
                {
                    ServerCertificate = serverCert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };

                await sslStream.AuthenticateAsServerAsync(authOptions, timeoutCts.Token).ConfigureAwait(false);

                using var reader = new StreamReader(sslStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
                await using var writer = new StreamWriter(sslStream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                string? line = await ReadBoundedLineAsync(reader, MaxLineLength, timeoutCts.Token).ConfigureAwait(false);
                if (string.IsNullOrWhiteSpace(line) || line.Length > MaxLineLength)
                {
                    return;
                }

                CompanionEnvelope? envelope = JsonSerializer.Deserialize<CompanionEnvelope>(line);
                if (envelope is null || !ProtocolMetadata.IsSupportedVersion(envelope.Version))
                {
                    await writer.WriteLineAsync(JsonSerializer.Serialize(
                        ErrorEnvelope("UNSUPPORTED_VERSION", "Unsupported protocol version."))).ConfigureAwait(false);
                    return;
                }

                CompanionEnvelope reply = await DispatchAsync(envelope, timeoutCts.Token).ConfigureAwait(false);
                await writer.WriteLineAsync(JsonSerializer.Serialize(reply)).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogClientError(logger, ex);
            }
        }
    }

    private async Task<CompanionEnvelope> DispatchAsync(CompanionEnvelope envelope, CancellationToken cancellationToken)
    {
        LogonServiceConfig? config = configStore.Load();
        if (config is null)
        {
            return ErrorEnvelope("NOT_CONFIGURED", "Windows unlock is not configured on this PC.");
        }

        switch (envelope.Type)
        {
            case CompanionMessageType.Ping:
                return CompanionEnvelope.Create(
                    CompanionMessageType.Ping,
                    JsonSerializer.Serialize(new { IsListening = true, Port = BioLockConstants.DefaultLogonCompanionPort }));

            case CompanionMessageType.RequestPcUnlock:
            {
                CompanionPcUnlockRequest? req = JsonSerializer.Deserialize<CompanionPcUnlockRequest>(envelope.PayloadJson);
                if (req is null || string.IsNullOrWhiteSpace(req.DeviceIdentifier))
                {
                    return ErrorEnvelope("INVALID_PAYLOAD", "DeviceIdentifier is required.");
                }

                bool isPaired = config.PairedDevices.Any(d =>
                    string.Equals(d.DeviceIdentifier, req.DeviceIdentifier, StringComparison.OrdinalIgnoreCase));
                if (!isPaired)
                {
                    return CompanionEnvelope.Create(
                        CompanionMessageType.PcUnlockChallenge,
                        JsonSerializer.Serialize(new CompanionPcUnlockChallengeResponse(false, Message: "Device is not authorized for Windows unlock.")));
                }

                PruneExpiredChallenges();
                DateTimeOffset now = DateTimeOffset.UtcNow;
                DateTimeOffset expires = now.AddSeconds(30);
                Guid challengeId = Guid.NewGuid();
                string nonce = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

                _challenges[challengeId] = new PendingPcChallenge(challengeId, config.HostId, nonce, now, expires);

                var offer = new CompanionChallengeOffer(
                    challengeId,
                    ApplicationId: null,
                    TargetDisplayName: "Windows Sign-In / Unlock",
                    HostId: config.HostId,
                    NonceBase64: nonce,
                    IssuedAtUtc: now,
                    ExpiresAtUtc: expires);

                return CompanionEnvelope.Create(
                    CompanionMessageType.PcUnlockChallenge,
                    JsonSerializer.Serialize(new CompanionPcUnlockChallengeResponse(true, offer)));
            }

            case CompanionMessageType.SubmitChallengeResponse:
            {
                lock (_rateGate)
                {
                    if (_lockoutUntilUtc > DateTimeOffset.UtcNow)
                    {
                        return CompanionEnvelope.Create(
                            CompanionMessageType.ChallengeResult,
                            JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(false, "Too many failed unlock attempts. Try again shortly.")));
                    }
                }

                SignedChallengeResponse? signed = JsonSerializer.Deserialize<SignedChallengeResponse>(envelope.PayloadJson);
                if (signed is null)
                {
                    return ErrorEnvelope("INVALID_PAYLOAD", "Signed challenge payload is required.");
                }

                if (!_challenges.TryRemove(signed.ChallengeId, out PendingPcChallenge? challenge))
                {
                    return CompanionEnvelope.Create(
                        CompanionMessageType.ChallengeResult,
                        JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(false, "Challenge expired or already used.")));
                }

                if (challenge.ExpiresAtUtc <= DateTimeOffset.UtcNow)
                {
                    return CompanionEnvelope.Create(
                        CompanionMessageType.ChallengeResult,
                        JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(false, "Challenge expired.")));
                }

                LogonPairedDevice? device = config.PairedDevices.FirstOrDefault(d =>
                    string.Equals(d.DeviceIdentifier, signed.DeviceIdentifier, StringComparison.OrdinalIgnoreCase));
                if (device is null || !VerifySignature(challenge, device.PublicKeySpkiBase64, signed.SignatureBase64))
                {
                    RecordFailure();
                    return CompanionEnvelope.Create(
                        CompanionMessageType.ChallengeResult,
                        JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(false, "Cryptographic signature verification failed.")));
                }

                string? password = LogonConfigStore.DecryptPassword(config);
                if (string.IsNullOrEmpty(password))
                {
                    return CompanionEnvelope.Create(
                        CompanionMessageType.ChallengeResult,
                        JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(false, "Windows credentials are not configured.")));
                }

                ResetFailures();
                await pipeServer.DispatchUnlockAsync(config.WindowsUsername, password, cancellationToken).ConfigureAwait(false);
                LogPcUnlockDispatched(logger, device.DeviceName);

                return CompanionEnvelope.Create(
                    CompanionMessageType.ChallengeResult,
                    JsonSerializer.Serialize(new CompanionChallengeSubmissionResponse(true, "Windows unlock approved.")));
            }

            default:
                return ErrorEnvelope("UNKNOWN_MESSAGE", $"Unsupported message type {envelope.Type}.");
        }
    }

    private void RecordFailure()
    {
        lock (_rateGate)
        {
            _consecutiveFailures++;
            if (_consecutiveFailures >= BioLockConstants.MaxConsecutiveFailuresBeforeCooldown)
            {
                _lockoutUntilUtc = DateTimeOffset.UtcNow.AddSeconds(30);
            }
        }
    }

    private void ResetFailures()
    {
        lock (_rateGate)
        {
            _consecutiveFailures = 0;
            _lockoutUntilUtc = DateTimeOffset.MinValue;
        }
    }

    private void PruneExpiredChallenges()
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        foreach (KeyValuePair<Guid, PendingPcChallenge> kv in _challenges)
        {
            if (kv.Value.ExpiresAtUtc <= now)
            {
                _challenges.TryRemove(kv.Key, out _);
            }
        }
    }

    private static bool VerifySignature(PendingPcChallenge challenge, string spkiBase64, string signatureBase64)
    {
        try
        {
            byte[] spki = Convert.FromBase64String(spkiBase64);
            byte[] sig = Convert.FromBase64String(signatureBase64);
            byte[] payload = CompanionPayloadFormatter.BuildUnlockChallengeBytes(
                challenge.ChallengeId,
                applicationId: null,
                challenge.HostId,
                challenge.NonceBase64,
                challenge.IssuedAtUtc,
                challenge.ExpiresAtUtc);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            return ecdsa.VerifyData(payload, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (Exception ex) when (ex is FormatException or CryptographicException)
        {
            return false;
        }
    }

    private static CompanionEnvelope ErrorEnvelope(string code, string message) =>
        CompanionEnvelope.Create(
            CompanionMessageType.Error,
            JsonSerializer.Serialize(new CompanionErrorPayload(code, message)));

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

            if (c != '\r')
            {
                sb.Append(c);
                if (sb.Length > maxLength)
                {
                    break;
                }
            }
        }

        return anyRead ? sb.ToString() : null;
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "BioLock LogonService TLS listener started on port {Port}")]
    private static partial void LogListenerStarted(ILogger logger, int port);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to bind BioLock LogonService TLS listener on port {Port}")]
    private static partial void LogListenerBindFailed(ILogger logger, int port, Exception ex);

    [LoggerMessage(Level = LogLevel.Error, Message = "Failed to load LogonService TLS certificate")]
    private static partial void LogTlsCertFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Warning, Message = "LogonService TCP accept failed")]
    private static partial void LogAcceptFailed(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Debug, Message = "LogonService client error")]
    private static partial void LogClientError(ILogger logger, Exception ex);

    [LoggerMessage(Level = LogLevel.Information, Message = "Windows unlock approved by paired device {DeviceName}")]
    private static partial void LogPcUnlockDispatched(ILogger logger, string deviceName);
}
