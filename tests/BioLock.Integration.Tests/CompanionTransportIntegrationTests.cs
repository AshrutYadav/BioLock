using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BioLock.Agent.Communication;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Protocol.Authentication;
using BioLock.Protocol.Companion;
using BioLock.Protocol.Messages;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Xunit;

namespace BioLock.Integration.Tests;

public sealed class CompanionTransportIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;
    private readonly string _sampleExePath;

    public CompanionTransportIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_CompanionTcp_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "companion_tcp.db");
        _sampleExePath = Path.Combine(_tempDir, "CompanionTarget.exe");
        File.WriteAllBytes(_sampleExePath, [0x4D, 0x5A, 0x90, 0x00]);
    }

    [Fact]
    public async Task AgentTlsListener_PairsAndroidClientViaQrPayloadAndUnlocksApplicationEndToEnd()
    {
        using IHost agentHost = Agent.AgentHost.BuildHost(["--BioLock:CompanionPort=0"], _dbPath);
        await Agent.AgentHost.InitializeDatabaseAsync(agentHost.Services);
        await agentHost.StartAsync();

        try
        {
            using IServiceScope scope = agentHost.Services.CreateScope();
            IpcCommandDispatcher dispatcher = scope.ServiceProvider.GetRequiredService<IpcCommandDispatcher>();
            IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
            IProtectedApplicationRepository appRepo = scope.ServiceProvider.GetRequiredService<IProtectedApplicationRepository>();

            await auth.SetPasswordAsync("TcpCompanionPass!1");
            await auth.SetAndroidBiometricEnabledAsync(true);
            var targetApp = new ProtectedApplication
            {
                DisplayName = "Companion Target",
                ExecutablePath = _sampleExePath,
                IsEnabled = true,
                CurrentStatus = ProtectionStatus.Locked,
                CreatedAtUtc = DateTimeOffset.UtcNow,
                UpdatedAtUtc = DateTimeOffset.UtcNow
            };
            await appRepo.AddAsync(targetApp);
            await dispatcher.DispatchAsync(IpcRequest.Create(IpcCommandType.ReloadPolicies), CancellationToken.None);

            // Wait briefly for CompanionTcpServer to bind ephemeral port
            CompanionTransportStatus? transport = null;
            for (int i = 0; i < 30; i++)
            {
                IpcResponse transportRes = await dispatcher.DispatchAsync(
                    IpcRequest.Create(IpcCommandType.GetCompanionTransportStatus),
                    CancellationToken.None);
                transport = JsonSerializer.Deserialize<CompanionTransportStatus>(transportRes.PayloadJson!);
                if (transport?.IsListening == true && transport.ListenPort > 0)
                {
                    break;
                }
                await Task.Delay(50);
            }

            Assert.NotNull(transport);
            Assert.True(transport!.IsListening, transport.LastError ?? "Companion listener did not start.");
            int port = transport.ListenPort;

            // 1. Start pairing via IPC and decode QR payload JSON
            IpcResponse startRes = await dispatcher.DispatchAsync(
                IpcRequest.Create(IpcCommandType.StartCompanionPairing),
                CancellationToken.None);
            Assert.True(startRes.Succeeded);
            CompanionPairingSessionState pairingState =
                JsonSerializer.Deserialize<CompanionPairingSessionState>(startRes.PayloadJson!)!;

            Assert.True(CompanionPayloadFormatter.TryParseQrPayload(
                pairingState.QrPayloadJson,
                out CompanionPairingQrPayload? qrPayload,
                out _));
            Assert.NotNull(qrPayload);
            Assert.Equal(pairingState.PairingId, qrPayload!.SessionId);
            Assert.Equal(port, qrPayload.Port);
            Assert.False(string.IsNullOrWhiteSpace(qrPayload.CertFingerprint));

            // Ensure QR payload never leaks local passwords or private credentials
            Assert.DoesNotContain("TcpCompanionPass!1", pairingState.QrPayloadJson, StringComparison.Ordinal);

            // Wrong TLS certificate pin fails TLS client validation before sending pairing request
            await Assert.ThrowsAsync<AuthenticationException>(() =>
                SendTlsEnvelopeAsync(
                    port,
                    expectedCertFingerprint: new string('0', 64),
                    CompanionEnvelope.Create(CompanionMessageType.Ping)));

            // 2. Simulated Android client pins server TLS fingerprint, signs PoP, and sends PairRequest over TLS
            using var androidKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string spkiBase64 = Convert.ToBase64String(androidKey.ExportSubjectPublicKeyInfo());
            const string deviceId = "android-tcp-test-1";
            byte[] proofBytes = CompanionPayloadFormatter.BuildPairingProofBytes(
                qrPayload.SessionId,
                qrPayload.HostId,
                qrPayload.PairingToken,
                deviceId,
                spkiBase64);
            string proofSig = Convert.ToBase64String(
                androidKey.SignData(proofBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

            CompanionEnvelope pairReply = await SendTlsEnvelopeAsync(
                port,
                qrPayload.CertFingerprint!,
                CompanionEnvelope.Create(
                    CompanionMessageType.PairRequest,
                    JsonSerializer.Serialize(new CompanionPairingRequest(
                        qrPayload.SessionId,
                        qrPayload.HostId,
                        qrPayload.PairingToken,
                        deviceId,
                        "Galaxy S24",
                        spkiBase64,
                        proofSig))));

            Assert.Equal(CompanionMessageType.PairResponse, pairReply.Type);
            CompanionPairingResponse pairAck = JsonSerializer.Deserialize<CompanionPairingResponse>(pairReply.PayloadJson)!;
            Assert.True(pairAck.Accepted);
            Assert.Equal(6, pairAck.ConfirmationCode?.Length);

            // 3. Desktop approves pairing via IPC
            IpcResponse approveRes = await dispatcher.DispatchAsync(
                IpcRequest.Create(IpcCommandType.ApproveCompanionPairing),
                CancellationToken.None);
            Assert.True(approveRes.Succeeded);

            // 4. Issue unlock challenge for targetApp via IPC
            IpcResponse issueRes = await dispatcher.DispatchAsync(
                IpcRequest.Create(
                    IpcCommandType.IssueCompanionChallenge,
                    targetApp.Id,
                    JsonSerializer.Serialize(new IssueCompanionChallengePayload(targetApp.Id, targetApp.DisplayName))),
                CancellationToken.None);
            Assert.True(issueRes.Succeeded);
            CompanionChallengeStatus issued = JsonSerializer.Deserialize<CompanionChallengeStatus>(issueRes.PayloadJson!)!;

            // 5. Android polls challenges over TLS
            CompanionEnvelope pollReply = await SendTlsEnvelopeAsync(
                port,
                qrPayload.CertFingerprint!,
                CompanionEnvelope.Create(
                    CompanionMessageType.PollChallenges,
                    JsonSerializer.Serialize(new CompanionChallengePollRequest(deviceId))));
            Assert.Equal(CompanionMessageType.ChallengeBatch, pollReply.Type);
            CompanionChallengePollResponse batch = JsonSerializer.Deserialize<CompanionChallengePollResponse>(pollReply.PayloadJson)!;
            CompanionChallengeOffer offer = Assert.Single(batch.Challenges);
            Assert.Equal(issued.ChallengeId, offer.ChallengeId);

            // 6. Android signs unlock challenge & submits over TLS
            byte[] unlockBytes = CompanionPayloadFormatter.BuildUnlockChallengeBytes(
                offer.ChallengeId,
                offer.ApplicationId,
                offer.HostId,
                offer.NonceBase64,
                offer.IssuedAtUtc,
                offer.ExpiresAtUtc);
            string unlockSig = Convert.ToBase64String(
                androidKey.SignData(unlockBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

            CompanionEnvelope submitReply = await SendTlsEnvelopeAsync(
                port,
                qrPayload.CertFingerprint!,
                CompanionEnvelope.Create(
                    CompanionMessageType.SubmitChallengeResponse,
                    JsonSerializer.Serialize(new SignedChallengeResponse(offer.ChallengeId, deviceId, unlockSig))));

            Assert.Equal(CompanionMessageType.ChallengeResult, submitReply.Type);
            CompanionChallengeSubmissionResponse submitAck =
                JsonSerializer.Deserialize<CompanionChallengeSubmissionResponse>(submitReply.PayloadJson)!;
            Assert.True(submitAck.Succeeded);

            // 7. Verify challenge status and target app status updated to Unlocked
            IpcResponse challengeStatusRes = await dispatcher.DispatchAsync(
                IpcRequest.Create(
                    IpcCommandType.GetCompanionChallengeStatus,
                    targetApp.Id,
                    JsonSerializer.Serialize(new CompanionChallengeQueryPayload(issued.ChallengeId))),
                CancellationToken.None);
            CompanionChallengeStatus finalChallenge =
                JsonSerializer.Deserialize<CompanionChallengeStatus>(challengeStatusRes.PayloadJson!)!;
            Assert.Equal(CompanionChallengeState.Approved, finalChallenge.State);

            ProtectedApplication reloaded = (await appRepo.GetByIdAsync(targetApp.Id))!;
            Assert.Equal(ProtectionStatus.Unlocked, reloaded.CurrentStatus);
        }
        finally
        {
            await agentHost.StopAsync();
        }
    }

    private static async Task<CompanionEnvelope> SendTlsEnvelopeAsync(
        int port,
        string expectedCertFingerprint,
        CompanionEnvelope request)
    {
        using var client = new TcpClient();
        await client.ConnectAsync("127.0.0.1", port);
        await using var sslStream = new SslStream(
            client.GetStream(),
            leaveInnerStreamOpen: false,
            (_, cert, _, _) =>
            {
                if (cert is null)
                {
                    return false;
                }
                string actualFingerprint = Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()));
                return string.Equals(actualFingerprint, expectedCertFingerprint, StringComparison.OrdinalIgnoreCase);
            });

        await sslStream.AuthenticateAsClientAsync("BioLock-Companion");

        using var reader = new StreamReader(sslStream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        await using var writer = new StreamWriter(sslStream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        await writer.WriteLineAsync(JsonSerializer.Serialize(request));
        string? replyLine = await reader.ReadLineAsync();
        Assert.False(string.IsNullOrWhiteSpace(replyLine));
        return JsonSerializer.Deserialize<CompanionEnvelope>(replyLine!)!;
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }
}
