using System.Security.Cryptography;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Exceptions;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Protocol.Authentication;
using BioLock.Protocol.Companion;
using BioLock.Security.Companion;
using BioLock.Storage;
using BioLock.Storage.Context;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace BioLock.Security.Tests;

public sealed class CompanionAuthenticationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public CompanionAuthenticationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"BioLock_CompanionTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "companion_test.db");
    }

    [Fact]
    public async Task PairingAndChallengeUnlock_VerifyEcdsaP256AndBlockReplayOrRevocation()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime);

        using IServiceScope scope = provider.CreateScope();
        IAuthenticationService auth = scope.ServiceProvider.GetRequiredService<IAuthenticationService>();
        ICompanionDeviceService deviceService = scope.ServiceProvider.GetRequiredService<ICompanionDeviceService>();
        CompanionBroker broker = provider.GetRequiredService<CompanionBroker>();

        // Offline password invariant before enabling Android Companion
        await Assert.ThrowsAsync<BioLockSecurityException>(() => auth.SetAndroidBiometricEnabledAsync(true));
        await auth.SetPasswordAsync("CompanionMaster!99");
        await auth.SetAndroidBiometricEnabledAsync(true);

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spkiBytes = phoneKey.ExportSubjectPublicKeyInfo();
        string spkiBase64 = Convert.ToBase64String(spkiBytes);
        const string deviceId = "android-pixel-9-pro";
        const string deviceName = "Pixel 9 Pro";

        CompanionPairingSessionState session = broker.StartPairingSession(47831);
        Assert.Equal(CompanionPairingStage.AwaitingPhoneConnection, session.Stage);
        Assert.True(CompanionPayloadFormatter.TryParseQrPayload(session.QrPayloadJson, out CompanionPairingQrPayload? qr, out _));
        Assert.NotNull(qr);
        Assert.Equal(session.PairingId, qr!.SessionId);
        Assert.False(string.IsNullOrWhiteSpace(qr.CertFingerprint));

        // Wrong proof-of-possession signature is rejected
        CompanionPairingResponse badProof = broker.HandlePhonePairRequest(
            new CompanionPairingRequest(
                session.PairingId,
                session.HostId,
                session.PairingToken,
                deviceId,
                deviceName,
                spkiBase64,
                Convert.ToBase64String([1, 2, 3])));
        Assert.False(badProof.Accepted);

        // Valid proof-of-possession succeeds and produces matching 6-digit SAS code
        byte[] proofBytes = CompanionPayloadFormatter.BuildPairingProofBytes(
            session.PairingId,
            session.HostId,
            session.PairingToken,
            deviceId,
            spkiBase64);
        byte[] proofSig = phoneKey.SignData(proofBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        CompanionPairingResponse accepted = broker.HandlePhonePairRequest(
            new CompanionPairingRequest(
                session.PairingId,
                session.HostId,
                session.PairingToken,
                deviceId,
                deviceName,
                spkiBase64,
                Convert.ToBase64String(proofSig)));
        Assert.True(accepted.Accepted);
        Assert.True(accepted.AwaitingDesktopApproval);

        string expectedSas = CompanionPayloadFormatter.ComputeConfirmationCode(
            session.PairingId,
            session.HostId,
            session.PairingToken,
            deviceId,
            spkiBase64);
        Assert.Equal(expectedSas, accepted.ConfirmationCode);

        // Token reuse right after handshake is rejected
        CompanionPairingResponse reusedToken = broker.HandlePhonePairRequest(
            new CompanionPairingRequest(
                session.PairingId,
                session.HostId,
                session.PairingToken,
                deviceId,
                deviceName,
                spkiBase64,
                Convert.ToBase64String(proofSig)));
        Assert.False(reusedToken.Accepted);

        CompanionPairingSessionState approvedState = await broker.ApprovePairingAsync();
        Assert.Equal(CompanionPairingStage.Approved, approvedState.Stage);

        PairedDeviceSummary paired = Assert.Single(await deviceService.GetPairedDevicesAsync());
        Assert.Equal(DeviceTrustStatus.Active, paired.TrustStatus);
        Assert.Equal(deviceName, paired.DeviceName);

        // Issue unlock challenge and poll as unpaired vs paired device
        CompanionChallengeStatus challenge = broker.IssueChallenge(null, "BioLock Test");
        Assert.Empty(await broker.GetPendingChallengesForDeviceAsync("unpaired-phone"));
        CompanionChallengeOffer offer = Assert.Single(await broker.GetPendingChallengesForDeviceAsync(deviceId));

        byte[] challengeBytes = CompanionPayloadFormatter.BuildUnlockChallengeBytes(
            offer.ChallengeId,
            offer.ApplicationId,
            offer.HostId,
            offer.NonceBase64,
            offer.IssuedAtUtc,
            offer.ExpiresAtUtc);
        byte[] challengeSig = phoneKey.SignData(challengeBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        CompanionChallengeSubmissionResponse unlockResult = await broker.SubmitChallengeResponseAsync(
            new SignedChallengeResponse(offer.ChallengeId, deviceId, Convert.ToBase64String(challengeSig)));
        Assert.True(unlockResult.Succeeded);
        Assert.Equal(CompanionChallengeState.Approved, broker.GetChallengeStatus(offer.ChallengeId).State);

        // Replay attempt with the same challenge ID is rejected
        CompanionChallengeSubmissionResponse replay = await broker.SubmitChallengeResponseAsync(
            new SignedChallengeResponse(offer.ChallengeId, deviceId, Convert.ToBase64String(challengeSig)));
        Assert.False(replay.Succeeded);

        // Expired challenge is rejected cleanly
        CompanionChallengeStatus expiringChallenge = broker.IssueChallenge(null, "Expired Prompt");
        fakeTime.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(CompanionChallengeState.Expired, broker.GetChallengeStatus(expiringChallenge.ChallengeId).State);

        // Revoking device immediately blocks challenge polling and submission
        await deviceService.RevokeDeviceAsync(paired.Id);
        CompanionChallengeStatus postRevoke = broker.IssueChallenge(null, "After Revoke");
        Assert.Empty(await broker.GetPendingChallengesForDeviceAsync(deviceId));

        CompanionChallengeSubmissionResponse revokedSubmit = await broker.SubmitChallengeResponseAsync(
            new SignedChallengeResponse(postRevoke.ChallengeId, deviceId, Convert.ToBase64String([1, 2, 3, 4])));
        Assert.False(revokedSubmit.Succeeded);
    }

    [Fact]
    public async Task QrPairingSecurity_BlocksWrongHostSessionExpiredCanceledAndDuplicateDevice()
    {
        var fakeTime = new FakeTimeProvider(new DateTimeOffset(2026, 12, 6, 14, 0, 0, TimeSpan.Zero));
        await using ServiceProvider provider = await BuildProviderAsync(fakeTime);
        CompanionBroker broker = provider.GetRequiredService<CompanionBroker>();
        using IServiceScope scope = provider.CreateScope();
        ICompanionDeviceService deviceService = scope.ServiceProvider.GetRequiredService<ICompanionDeviceService>();

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spkiBase64 = Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo());
        const string deviceId = "android-qr-sec-1";

        CompanionPairingSessionState session1 = broker.StartPairingSession(47831);

        // Incorrect HostId is rejected
        byte[] wrongHostProof = CompanionPayloadFormatter.BuildPairingProofBytes(
            session1.PairingId, "WRONG-HOST", session1.PairingToken, deviceId, spkiBase64);
        CompanionPairingResponse wrongHostRes = broker.HandlePhonePairRequest(new CompanionPairingRequest(
            session1.PairingId,
            "WRONG-HOST",
            session1.PairingToken,
            deviceId,
            "Pixel",
            spkiBase64,
            Convert.ToBase64String(phoneKey.SignData(wrongHostProof, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))));
        Assert.False(wrongHostRes.Accepted);

        // Incorrect SessionId is rejected
        Guid wrongSessionId = Guid.NewGuid();
        byte[] wrongSessionProof = CompanionPayloadFormatter.BuildPairingProofBytes(
            wrongSessionId, session1.HostId, session1.PairingToken, deviceId, spkiBase64);
        CompanionPairingResponse wrongSessionRes = broker.HandlePhonePairRequest(new CompanionPairingRequest(
            wrongSessionId,
            session1.HostId,
            session1.PairingToken,
            deviceId,
            "Pixel",
            spkiBase64,
            Convert.ToBase64String(phoneKey.SignData(wrongSessionProof, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))));
        Assert.False(wrongSessionRes.Accepted);

        // Canceled session rejects incoming pairing request
        broker.CancelPairing();
        Assert.Equal(CompanionPairingStage.Canceled, broker.GetPairingStatus().Stage);
        byte[] validProof1 = CompanionPayloadFormatter.BuildPairingProofBytes(
            session1.PairingId, session1.HostId, session1.PairingToken, deviceId, spkiBase64);
        CompanionPairingResponse afterCancel = broker.HandlePhonePairRequest(new CompanionPairingRequest(
            session1.PairingId,
            session1.HostId,
            session1.PairingToken,
            deviceId,
            "Pixel",
            spkiBase64,
            Convert.ToBase64String(phoneKey.SignData(validProof1, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))));
        Assert.False(afterCancel.Accepted);

        // Expired session rejects request and allows regenerating a fresh QR
        CompanionPairingSessionState session2 = broker.StartPairingSession(47831);
        fakeTime.Advance(TimeSpan.FromSeconds(181));
        Assert.Equal(CompanionPairingStage.Expired, broker.GetPairingStatus().Stage);
        byte[] validProof2 = CompanionPayloadFormatter.BuildPairingProofBytes(
            session2.PairingId, session2.HostId, session2.PairingToken, deviceId, spkiBase64);
        CompanionPairingResponse afterExpire = broker.HandlePhonePairRequest(new CompanionPairingRequest(
            session2.PairingId,
            session2.HostId,
            session2.PairingToken,
            deviceId,
            "Pixel",
            spkiBase64,
            Convert.ToBase64String(phoneKey.SignData(validProof2, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))));
        Assert.False(afterExpire.Accepted);

        // Regenerate QR -> succeeds
        CompanionPairingSessionState session3 = broker.StartPairingSession(47831);
        byte[] validProof3 = CompanionPayloadFormatter.BuildPairingProofBytes(
            session3.PairingId, session3.HostId, session3.PairingToken, deviceId, spkiBase64);
        CompanionPairingResponse ok3 = broker.HandlePhonePairRequest(new CompanionPairingRequest(
            session3.PairingId,
            session3.HostId,
            session3.PairingToken,
            deviceId,
            "Pixel",
            spkiBase64,
            Convert.ToBase64String(phoneKey.SignData(validProof3, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))));
        Assert.True(ok3.Accepted);
        await broker.ApprovePairingAsync();

        // Duplicate registration / unauthorized replacement of active device is blocked
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await Assert.ThrowsAsync<BioLockSecurityException>(() =>
            deviceService.PairDeviceDirectlyAsync("Attacker Replacement", deviceId, attackerKey.ExportSubjectPublicKeyInfo()));
        await Assert.ThrowsAsync<BioLockSecurityException>(() =>
            deviceService.PairDeviceDirectlyAsync("Clone Key", "different-id", phoneKey.ExportSubjectPublicKeyInfo()));
    }

    [Fact]
    public void NetworkDetector_FlagsVirtualAdaptersCleanly()
    {
        Assert.True(CompanionNetworkDetector.IsVirtualAdapter("VMware Network Adapter VMnet1", "VMware Virtual Ethernet Adapter"));
        Assert.True(CompanionNetworkDetector.IsVirtualAdapter("VirtualBox Host-Only Network", "Oracle"));
        Assert.True(CompanionNetworkDetector.IsVirtualAdapter("vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"));
        Assert.False(CompanionNetworkDetector.IsVirtualAdapter("Wi-Fi", "RZ616 Wi-Fi 6E 160MHz"));
        Assert.False(CompanionNetworkDetector.IsVirtualAdapter("Ethernet", "Intel(R) Ethernet Controller"));
    }

    private async Task<ServiceProvider> BuildProviderAsync(FakeTimeProvider timeProvider)
    {
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(timeProvider);
        services.AddSingleton<IWindowsHelloService>(new NoOpHelloService());
        services.AddBioLockSecurity(_tempDir);
        services.AddBioLockStorage(_dbPath);

        ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        await scope.ServiceProvider.GetRequiredService<BioLockDbContext>().Database.MigrateAsync();
        return provider;
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            try { Directory.Delete(_tempDir, recursive: true); } catch { }
        }
    }

    private sealed class NoOpHelloService : IWindowsHelloService
    {
        public Task<WindowsHelloAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(WindowsHelloAvailability.Available);

        public Task<AuthenticationResult> VerifyAsync(nint ownerWindowHandle, string promptMessage, CancellationToken cancellationToken = default) =>
            Task.FromResult(AuthenticationResult.Success(AuthenticationMethodType.WindowsHello));
    }
}
