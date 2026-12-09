using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using BioLock.Core.Constants;
using BioLock.Core.Entities;
using BioLock.Core.Enums;
using BioLock.Core.Interfaces;
using BioLock.Core.Models;
using BioLock.Protocol.Authentication;
using BioLock.Protocol.Companion;
using BioLock.Protocol.Versioning;
using Microsoft.Extensions.DependencyInjection;

namespace BioLock.Security.Companion;

/// <summary>
/// Manages ephemeral Android companion pairing sessions and single-use biometric challenge verification.
/// </summary>
public sealed class CompanionBroker(
    IServiceScopeFactory scopeFactory,
    CompanionTlsCertificateProvider tlsCertificateProvider,
    TimeProvider timeProvider)
{
    private readonly Lock _pairingGate = new();
    private readonly ConcurrentDictionary<Guid, ChallengeEntry> _challenges = new();
    private readonly ConcurrentDictionary<string, byte> _invalidatedPairingTokens = new(StringComparer.Ordinal);
    private PairingSessionEntry? _activePairing;

    public string HostName { get; } = Environment.MachineName;

    public string HostId { get; } = ComputeHostId();

    public bool IsListening { get; private set; }

    public int ListenPort { get; private set; } = BioLockConstants.DefaultCompanionPort;

    public string? LastTransportError { get; private set; }

    public void UpdateTransportState(bool isListening, int listenPort, string? lastError = null)
    {
        IsListening = isListening;
        if (listenPort > 0)
        {
            ListenPort = listenPort;
        }
        LastTransportError = lastError;
    }

    public CompanionTransportStatus GetTransportStatus()
    {
        NetworkAddressDiscoveryResult network = CompanionNetworkDetector.DiscoverLocalIPv4Addresses();
        return new CompanionTransportStatus(
            IsListening,
            ListenPort,
            HostId,
            HostName,
            network.Addresses,
            tlsCertificateProvider.GetCertificateFingerprintSha256(),
            network.HasUsableLanAddress,
            LastTransportError);
    }

    public CompanionPairingSessionState StartPairingSession(int? portOverride = null)
    {
        int port = portOverride is > 0 ? portOverride.Value : ListenPort;
        DateTimeOffset now = timeProvider.GetUtcNow();
        DateTimeOffset expiresAt = now.AddSeconds(BioLockConstants.CompanionPairingTtlSeconds);
        Guid sessionId = Guid.NewGuid();
        string pairingToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        NetworkAddressDiscoveryResult network = CompanionNetworkDetector.DiscoverLocalIPv4Addresses();
        string certFingerprint = tlsCertificateProvider.GetCertificateFingerprintSha256();

        var qrPayload = new CompanionPairingQrPayload(
            ProtocolMetadata.CurrentVersion,
            sessionId,
            HostId,
            HostName,
            network.Addresses,
            port,
            pairingToken,
            expiresAt,
            certFingerprint);

        string qrJson = JsonSerializer.Serialize(qrPayload);

        var entry = new PairingSessionEntry
        {
            PairingId = sessionId,
            PairingToken = pairingToken,
            ListenPort = port,
            Addresses = network.Addresses,
            HasUsableLanAddress = network.HasUsableLanAddress,
            CertFingerprint = certFingerprint,
            QrPayloadJson = qrJson,
            ExpiresAtUtc = expiresAt,
            Stage = CompanionPairingStage.AwaitingPhoneConnection,
            Message = network.HasUsableLanAddress
                ? "Scan the QR code with BioLock Companion on your phone over Wi-Fi."
                : "No active Wi-Fi or Ethernet LAN interface detected. Connect both devices to the same Wi-Fi network and regenerate the QR code."
        };

        lock (_pairingGate)
        {
            if (_activePairing is not null)
            {
                _invalidatedPairingTokens.TryAdd(_activePairing.PairingToken, 0);
            }
            _activePairing = entry;
            return ToState(entry);
        }
    }

    public CompanionPairingSessionState GetPairingStatus()
    {
        lock (_pairingGate)
        {
            if (_activePairing is null)
            {
                NetworkAddressDiscoveryResult network = CompanionNetworkDetector.DiscoverLocalIPv4Addresses();
                return new CompanionPairingSessionState(
                    Guid.Empty,
                    CompanionPairingStage.Idle,
                    string.Empty,
                    HostId,
                    HostName,
                    ListenPort,
                    network.Addresses,
                    string.Empty,
                    timeProvider.GetUtcNow(),
                    Message: "No active pairing session.",
                    ServerCertFingerprint: tlsCertificateProvider.GetCertificateFingerprintSha256(),
                    HasUsableLanAddress: network.HasUsableLanAddress);
            }

            RefreshPairingExpiry(_activePairing);
            return ToState(_activePairing);
        }
    }

    public void CancelPairing()
    {
        lock (_pairingGate)
        {
            if (_activePairing is null)
            {
                return;
            }

            _invalidatedPairingTokens.TryAdd(_activePairing.PairingToken, 0);
            _activePairing.Stage = CompanionPairingStage.Canceled;
            _activePairing.PendingPublicKeySpki = null;
            _activePairing.Message = "Pairing session canceled.";
        }
    }

    public async Task<CompanionPairingSessionState> ApprovePairingAsync(CancellationToken cancellationToken = default)
    {
        string deviceName;
        string deviceIdentifier;
        byte[] publicKey;
        Guid pairingId;

        lock (_pairingGate)
        {
            if (_activePairing is null)
            {
                throw new InvalidOperationException("No pairing session is active.");
            }

            RefreshPairingExpiry(_activePairing);
            if (_activePairing.Stage != CompanionPairingStage.AwaitingDesktopApproval ||
                _activePairing.PendingPublicKeySpki is null ||
                string.IsNullOrWhiteSpace(_activePairing.PendingDeviceIdentifier) ||
                string.IsNullOrWhiteSpace(_activePairing.PendingDeviceName))
            {
                throw new InvalidOperationException("No companion phone is awaiting desktop approval.");
            }

            pairingId = _activePairing.PairingId;
            deviceName = _activePairing.PendingDeviceName;
            deviceIdentifier = _activePairing.PendingDeviceIdentifier;
            publicKey = [.. _activePairing.PendingPublicKeySpki];
        }

        using IServiceScope scope = scopeFactory.CreateScope();
        ICompanionDeviceService deviceService = scope.ServiceProvider.GetRequiredService<ICompanionDeviceService>();
        PairedDeviceSummary saved = await deviceService
            .PairDeviceDirectlyAsync(deviceName, deviceIdentifier, publicKey, cancellationToken)
            .ConfigureAwait(false);

        lock (_pairingGate)
        {
            if (_activePairing is not null && _activePairing.PairingId == pairingId)
            {
                _invalidatedPairingTokens.TryAdd(_activePairing.PairingToken, 0);
                _activePairing.Stage = CompanionPairingStage.Approved;
                _activePairing.PendingPublicKeySpki = null;
                _activePairing.Message = $"Paired '{saved.DeviceName}' (fingerprint {saved.PublicKeyFingerprint}).";
                return ToState(_activePairing);
            }

            return GetPairingStatus();
        }
    }

    public CompanionPairingResponse HandlePhonePairRequest(CompanionPairingRequest request) =>
        HandlePhonePairRequestAsync(request, CancellationToken.None).GetAwaiter().GetResult();

    public async Task<CompanionPairingResponse> HandlePhonePairRequestAsync(
        CompanionPairingRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (request.SessionId == Guid.Empty)
        {
            return new CompanionPairingResponse(false, Message: "Pairing session identifier is required.");
        }

        if (!string.Equals(request.HostId, HostId, StringComparison.Ordinal))
        {
            return new CompanionPairingResponse(false, Message: "Host ID does not match this Windows computer.");
        }

        byte[] spkiBytes;
        byte[] signatureBytes;
        try
        {
            spkiBytes = Convert.FromBase64String(request.PublicKeySpkiBase64);
            signatureBytes = Convert.FromBase64String(request.ProofSignatureBase64);
        }
        catch (FormatException)
        {
            return new CompanionPairingResponse(false, Message: "Invalid base64 pairing key or signature.");
        }

        if (string.IsNullOrWhiteSpace(request.DeviceIdentifier) ||
            request.DeviceIdentifier.Length > 256 ||
            string.IsNullOrWhiteSpace(request.DeviceName) ||
            request.DeviceName.Length > 160)
        {
            return new CompanionPairingResponse(false, Message: "Device name or identifier is invalid.");
        }

        string normalizedId = request.DeviceIdentifier.Trim();
        string normalizedName = request.DeviceName.Trim();

        try
        {
            CompanionDeviceService.ValidateEcdsaP256PublicKey(spkiBytes);
            byte[] proofBytes = CompanionPayloadFormatter.BuildPairingProofBytes(
                request.SessionId,
                request.HostId,
                request.PairingToken,
                normalizedId,
                request.PublicKeySpkiBase64);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out _);
            if (!ecdsa.VerifyData(proofBytes, signatureBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence))
            {
                return new CompanionPairingResponse(false, Message: "Pairing proof-of-possession signature failed verification.");
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return new CompanionPairingResponse(false, Message: ex.Message);
        }

        // Prevent duplicate registration or unauthorized replacement of an already active device.
        using (IServiceScope scope = scopeFactory.CreateScope())
        {
            IPairedDeviceRepository repo = scope.ServiceProvider.GetRequiredService<IPairedDeviceRepository>();
            IReadOnlyList<PairedDevice> activeDevices = await repo.GetActiveAsync(cancellationToken).ConfigureAwait(false);
            if (activeDevices.Any(d =>
                    string.Equals(d.DeviceIdentifier, normalizedId, StringComparison.Ordinal) ||
                    d.PublicKeySubjectInfo.AsSpan().SequenceEqual(spkiBytes)))
            {
                return new CompanionPairingResponse(
                    false,
                    Message: "This device is already actively paired. Revoke or remove it on Windows before re-pairing.");
            }
        }

        string confirmationCode = CompanionPayloadFormatter.ComputeConfirmationCode(
            request.SessionId,
            request.HostId,
            request.PairingToken,
            normalizedId,
            request.PublicKeySpkiBase64);
        string fingerprint = CompanionPayloadFormatter.ComputePublicKeyFingerprint(spkiBytes);

        lock (_pairingGate)
        {
            if (_activePairing is null)
            {
                return new CompanionPairingResponse(false, Message: "No active pairing session on Windows.");
            }

            RefreshPairingExpiry(_activePairing);
            if (_activePairing.Stage != CompanionPairingStage.AwaitingPhoneConnection)
            {
                return new CompanionPairingResponse(false, Message: "Pairing session is no longer accepting connections.");
            }

            if (_activePairing.PairingId != request.SessionId)
            {
                return new CompanionPairingResponse(false, Message: "Pairing session ID does not match the active session.");
            }

            string provided = request.PairingToken ?? string.Empty;
            if (_invalidatedPairingTokens.ContainsKey(provided))
            {
                return new CompanionPairingResponse(false, Message: "Pairing token has already been used or invalidated.");
            }

            byte[] expectedToken = Encoding.UTF8.GetBytes(_activePairing.PairingToken);
            byte[] providedToken = Encoding.UTF8.GetBytes(provided);
            if (!CryptographicOperations.FixedTimeEquals(expectedToken, providedToken))
            {
                return new CompanionPairingResponse(false, Message: "Invalid pairing token.");
            }

            // Consume pairing token immediately so it cannot be reused.
            _invalidatedPairingTokens.TryAdd(_activePairing.PairingToken, 0);

            _activePairing.Stage = CompanionPairingStage.AwaitingDesktopApproval;
            _activePairing.PendingDeviceIdentifier = normalizedId;
            _activePairing.PendingDeviceName = normalizedName;
            _activePairing.PendingPublicKeySpki = spkiBytes;
            _activePairing.PendingFingerprint = fingerprint;
            _activePairing.ConfirmationCode = confirmationCode;
            _activePairing.Message = $"Confirm code {confirmationCode} matches '{normalizedName}' and click Approve & Pair Device.";

            return new CompanionPairingResponse(
                Accepted: true,
                HostId: HostId,
                HostName: HostName,
                ConfirmationCode: confirmationCode,
                AwaitingDesktopApproval: true,
                Message: "Awaiting confirmation in BioLock Desktop.");
        }
    }

    public CompanionChallengeStatus IssueChallenge(Guid? applicationId, string targetDisplayName)
    {
        PruneExpiredChallenges();

        DateTimeOffset now = timeProvider.GetUtcNow();
        DateTimeOffset expiresAt = now.AddSeconds(BioLockConstants.CompanionChallengeTtlSeconds);
        Guid challengeId = Guid.NewGuid();
        string nonceBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));

        var entry = new ChallengeEntry
        {
            ChallengeId = challengeId,
            ApplicationId = applicationId,
            TargetDisplayName = string.IsNullOrWhiteSpace(targetDisplayName) ? "BioLock" : targetDisplayName.Trim(),
            NonceBase64 = nonceBase64,
            IssuedAtUtc = now,
            ExpiresAtUtc = expiresAt,
            State = CompanionChallengeState.Pending,
            Message = "Waiting for Android biometric approval..."
        };

        _challenges[challengeId] = entry;
        return ToChallengeStatus(entry);
    }

    public CompanionChallengeStatus GetChallengeStatus(Guid challengeId)
    {
        if (!_challenges.TryGetValue(challengeId, out ChallengeEntry? entry))
        {
            return new CompanionChallengeStatus(
                challengeId,
                null,
                "BioLock",
                CompanionChallengeState.Expired,
                timeProvider.GetUtcNow(),
                Message: "Unlock challenge not found or expired.");
        }

        if (entry.State == CompanionChallengeState.Pending && timeProvider.GetUtcNow() > entry.ExpiresAtUtc)
        {
            entry.State = CompanionChallengeState.Expired;
            entry.Message = "Android companion unlock request timed out.";
        }

        return ToChallengeStatus(entry);
    }

    public async Task<IReadOnlyList<CompanionChallengeOffer>> GetPendingChallengesForDeviceAsync(
        string deviceIdentifier,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceIdentifier))
        {
            return [];
        }

        PruneExpiredChallenges();

        using IServiceScope scope = scopeFactory.CreateScope();
        IAuthenticationSettingsRepository settingsRepo =
            scope.ServiceProvider.GetRequiredService<IAuthenticationSettingsRepository>();
        IPairedDeviceRepository deviceRepo =
            scope.ServiceProvider.GetRequiredService<IPairedDeviceRepository>();

        AuthenticationSettings settings = await settingsRepo.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (!settings.IsAndroidBiometricEnabled)
        {
            return [];
        }

        PairedDevice? device = await deviceRepo
            .GetByDeviceIdentifierAsync(deviceIdentifier.Trim(), cancellationToken)
            .ConfigureAwait(false);
        if (device is null || device.TrustStatus != DeviceTrustStatus.Active)
        {
            return [];
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        return _challenges.Values
            .Where(c => c.State == CompanionChallengeState.Pending && c.ExpiresAtUtc > now)
            .OrderBy(c => c.IssuedAtUtc)
            .Select(c => new CompanionChallengeOffer(
                c.ChallengeId,
                c.ApplicationId,
                c.TargetDisplayName,
                HostId,
                c.NonceBase64,
                c.IssuedAtUtc,
                c.ExpiresAtUtc))
            .ToList();
    }

    public async Task<CompanionChallengeSubmissionResponse> SubmitChallengeResponseAsync(
        SignedChallengeResponse response,
        Func<Guid, CancellationToken, Task<bool>>? onApplicationUnlockApproved = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(response);

        using IServiceScope scope = scopeFactory.CreateScope();
        IRateLimiter rateLimiter = scope.ServiceProvider.GetRequiredService<IRateLimiter>();
        IAuthenticationSettingsRepository settingsRepo =
            scope.ServiceProvider.GetRequiredService<IAuthenticationSettingsRepository>();
        IPairedDeviceRepository deviceRepo =
            scope.ServiceProvider.GetRequiredService<IPairedDeviceRepository>();
        ISecurityEventRepository eventRepo =
            scope.ServiceProvider.GetRequiredService<ISecurityEventRepository>();

        RateLimitDecision limit = await rateLimiter.CheckAllowedAsync(cancellationToken).ConfigureAwait(false);
        if (!limit.IsAllowed)
        {
            return new CompanionChallengeSubmissionResponse(false, "Authentication is temporarily rate-limited.");
        }

        AuthenticationSettings settings = await settingsRepo.GetOrCreateAsync(cancellationToken).ConfigureAwait(false);
        if (!settings.IsAndroidBiometricEnabled)
        {
            return new CompanionChallengeSubmissionResponse(false, "Android Companion biometric unlock is disabled.");
        }

        PairedDevice? device = await deviceRepo
            .GetByDeviceIdentifierAsync(response.DeviceIdentifier.Trim(), cancellationToken)
            .ConfigureAwait(false);
        if (device is null || device.TrustStatus != DeviceTrustStatus.Active)
        {
            await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            await RecordEventAsync(
                eventRepo,
                SecurityEventType.CompanionUnlockRejected,
                "Rejected companion unlock from untrusted or revoked device.",
                null,
                false,
                cancellationToken).ConfigureAwait(false);
            return new CompanionChallengeSubmissionResponse(false, "Device is not paired or has been revoked.");
        }

        if (!_challenges.TryGetValue(response.ChallengeId, out ChallengeEntry? entry))
        {
            return new CompanionChallengeSubmissionResponse(false, "Challenge does not exist or has expired.");
        }

        DateTimeOffset now = timeProvider.GetUtcNow();
        lock (entry.SyncRoot)
        {
            if (entry.State != CompanionChallengeState.Pending)
            {
                return new CompanionChallengeSubmissionResponse(false, "Challenge has already been used or canceled.");
            }

            if (now > entry.ExpiresAtUtc)
            {
                entry.State = CompanionChallengeState.Expired;
                entry.Message = "Challenge expired.";
                return new CompanionChallengeSubmissionResponse(false, "Challenge expired.");
            }

            bool verified = VerifySignature(device.PublicKeySubjectInfo, entry, response.SignatureBase64);
            if (!verified)
            {
                entry.State = CompanionChallengeState.Rejected;
                entry.Message = "Invalid biometric signature.";
            }
            else
            {
                entry.State = CompanionChallengeState.Approved;
                entry.ApprovedByDeviceName = device.DeviceName;
                entry.Message = $"Approved by {device.DeviceName}.";
            }
        }

        if (entry.State == CompanionChallengeState.Rejected)
        {
            await rateLimiter.RecordFailureAsync(cancellationToken).ConfigureAwait(false);
            await RecordEventAsync(
                eventRepo,
                SecurityEventType.CompanionUnlockRejected,
                $"Invalid companion signature from '{device.DeviceName}'.",
                entry.ApplicationId,
                false,
                cancellationToken).ConfigureAwait(false);
            return new CompanionChallengeSubmissionResponse(false, "Cryptographic signature verification failed.");
        }

        await rateLimiter.ResetAsync(cancellationToken).ConfigureAwait(false);

        if (entry.ApplicationId is { } appId && onApplicationUnlockApproved is not null)
        {
            await onApplicationUnlockApproved(appId, cancellationToken).ConfigureAwait(false);
        }

        await RecordEventAsync(
            eventRepo,
            SecurityEventType.CompanionUnlockApproved,
            $"Unlocked '{entry.TargetDisplayName}' via Android Companion '{device.DeviceName}'.",
            entry.ApplicationId,
            true,
            cancellationToken).ConfigureAwait(false);

        return new CompanionChallengeSubmissionResponse(true, $"Approved by {device.DeviceName}.");
    }

    private bool VerifySignature(byte[] spki, ChallengeEntry entry, string signatureBase64)
    {
        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(signatureBase64);
        }
        catch (FormatException)
        {
            return false;
        }

        byte[] payloadBytes = CompanionPayloadFormatter.BuildUnlockChallengeBytes(
            entry.ChallengeId,
            entry.ApplicationId,
            HostId,
            entry.NonceBase64,
            entry.IssuedAtUtc,
            entry.ExpiresAtUtc);

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spki, out _);
            return ecdsa.VerifyData(payloadBytes, signatureBytes, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private async Task RecordEventAsync(
        ISecurityEventRepository eventRepo,
        SecurityEventType type,
        string summary,
        Guid? appId,
        bool succeeded,
        CancellationToken cancellationToken)
    {
        await eventRepo.AddAsync(new SecurityEvent
        {
            EventType = type,
            ProtectedApplicationId = appId,
            Summary = summary,
            Succeeded = succeeded,
            OccurredAtUtc = timeProvider.GetUtcNow()
        }, cancellationToken).ConfigureAwait(false);
    }

    private void RefreshPairingExpiry(PairingSessionEntry entry)
    {
        if (entry.Stage is CompanionPairingStage.AwaitingPhoneConnection or CompanionPairingStage.AwaitingDesktopApproval &&
            timeProvider.GetUtcNow() > entry.ExpiresAtUtc)
        {
            _invalidatedPairingTokens.TryAdd(entry.PairingToken, 0);
            entry.Stage = CompanionPairingStage.Expired;
            entry.PendingPublicKeySpki = null;
            entry.Message = "Pairing QR code expired. Generate a new QR code to try again.";
        }
    }

    private void PruneExpiredChallenges()
    {
        DateTimeOffset cutoff = timeProvider.GetUtcNow().AddMinutes(-5);
        foreach (KeyValuePair<Guid, ChallengeEntry> kvp in _challenges)
        {
            if (kvp.Value.ExpiresAtUtc < cutoff)
            {
                _challenges.TryRemove(kvp.Key, out _);
            }
        }
    }

    private CompanionPairingSessionState ToState(PairingSessionEntry entry) =>
        new(
            entry.PairingId,
            entry.Stage,
            entry.PairingToken,
            HostId,
            HostName,
            entry.ListenPort,
            entry.Addresses,
            entry.QrPayloadJson,
            entry.ExpiresAtUtc,
            entry.PendingDeviceName,
            entry.PendingDeviceIdentifier,
            entry.PendingFingerprint,
            entry.ConfirmationCode,
            entry.Message,
            entry.CertFingerprint,
            entry.HasUsableLanAddress);

    private static CompanionChallengeStatus ToChallengeStatus(ChallengeEntry entry) =>
        new(
            entry.ChallengeId,
            entry.ApplicationId,
            entry.TargetDisplayName,
            entry.State,
            entry.ExpiresAtUtc,
            entry.ApprovedByDeviceName,
            entry.Message);

    private static string ComputeHostId()
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes($"BioLockHost:{Environment.MachineName}:{Environment.UserName}"));
        return Convert.ToHexString(hash, 0, 8);
    }

    private sealed class PairingSessionEntry
    {
        public required Guid PairingId { get; init; }
        public required string PairingToken { get; init; }
        public required int ListenPort { get; init; }
        public required IReadOnlyList<string> Addresses { get; init; }
        public required bool HasUsableLanAddress { get; init; }
        public required string CertFingerprint { get; init; }
        public required string QrPayloadJson { get; init; }
        public required DateTimeOffset ExpiresAtUtc { get; init; }
        public CompanionPairingStage Stage { get; set; }
        public string? PendingDeviceName { get; set; }
        public string? PendingDeviceIdentifier { get; set; }
        public byte[]? PendingPublicKeySpki { get; set; }
        public string? PendingFingerprint { get; set; }
        public string? ConfirmationCode { get; set; }
        public string? Message { get; set; }
    }

    private sealed class ChallengeEntry
    {
        public Lock SyncRoot { get; } = new();
        public required Guid ChallengeId { get; init; }
        public Guid? ApplicationId { get; init; }
        public required string TargetDisplayName { get; init; }
        public required string NonceBase64 { get; init; }
        public required DateTimeOffset IssuedAtUtc { get; init; }
        public required DateTimeOffset ExpiresAtUtc { get; init; }
        public CompanionChallengeState State { get; set; }
        public string? ApprovedByDeviceName { get; set; }
        public string? Message { get; set; }
    }
}
