using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using BioLock.Protocol.Versioning;

namespace BioLock.Protocol.Companion;

public enum CompanionMessageType
{
    Ping = 1,
    PairRequest = 2,
    PairResponse = 3,
    PollChallenges = 4,
    ChallengeBatch = 5,
    SubmitChallengeResponse = 6,
    ChallengeResult = 7,
    Error = 8,
    RequestPcUnlock = 9,
    PcUnlockChallenge = 10
}

public sealed record CompanionEnvelope(
    string Version,
    Guid MessageId,
    CompanionMessageType Type,
    string PayloadJson)
{
    public static CompanionEnvelope Create(CompanionMessageType type, string payloadJson = "{}") =>
        new(ProtocolMetadata.CurrentVersion, Guid.NewGuid(), type, payloadJson);
}

public sealed record CompanionPairingQrPayload(
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("sessionId")] Guid SessionId,
    [property: JsonPropertyName("hostId")] string HostId,
    [property: JsonPropertyName("hostName")] string HostName,
    [property: JsonPropertyName("addresses")] IReadOnlyList<string> Addresses,
    [property: JsonPropertyName("port")] int Port,
    [property: JsonPropertyName("pairingToken")] string PairingToken,
    [property: JsonPropertyName("expiresAt")] DateTimeOffset ExpiresAtUtc,
    [property: JsonPropertyName("certFingerprint")] string? CertFingerprint = null);

public sealed record CompanionPairingRequest(
    Guid SessionId,
    string HostId,
    string PairingToken,
    string DeviceIdentifier,
    string DeviceName,
    string PublicKeySpkiBase64,
    string ProofSignatureBase64);

public sealed record CompanionPairingResponse(
    bool Accepted,
    string? HostId = null,
    string? HostName = null,
    string? ConfirmationCode = null,
    bool AwaitingDesktopApproval = false,
    string? Message = null);

public sealed record CompanionChallengePollRequest(string DeviceIdentifier);

public sealed record CompanionChallengeOffer(
    Guid ChallengeId,
    Guid? ApplicationId,
    string TargetDisplayName,
    string HostId,
    string NonceBase64,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record CompanionChallengePollResponse(
    IReadOnlyList<CompanionChallengeOffer> Challenges);

public sealed record CompanionChallengeSubmissionResponse(
    bool Succeeded,
    string Message);

public sealed record CompanionErrorPayload(
    string ErrorCode,
    string Message);

public sealed record CompanionPcUnlockRequest(
    string DeviceIdentifier);

public sealed record CompanionPcUnlockChallengeResponse(
    bool Accepted,
    CompanionChallengeOffer? Challenge = null,
    string? Message = null);

/// <summary>
/// Canonical payload serialization, QR validation, and Short Authentication String (SAS) derivation helpers
/// shared across Windows verification and protocol verification tests.
/// </summary>
public static class CompanionPayloadFormatter
{
    private static readonly JsonSerializerOptions QrJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static bool TryParseQrPayload(string? qrJson, out CompanionPairingQrPayload? payload, out string? error)
    {
        payload = null;
        if (string.IsNullOrWhiteSpace(qrJson))
        {
            error = "QR payload is empty.";
            return false;
        }

        try
        {
            CompanionPairingQrPayload? parsed = JsonSerializer.Deserialize<CompanionPairingQrPayload>(qrJson, QrJsonOptions);
            if (parsed is null ||
                !ProtocolMetadata.IsSupportedVersion(parsed.Version) ||
                parsed.SessionId == Guid.Empty ||
                string.IsNullOrWhiteSpace(parsed.HostId) ||
                string.IsNullOrWhiteSpace(parsed.PairingToken) ||
                parsed.Port is < 1 or > 65535 ||
                parsed.Addresses is null ||
                parsed.Addresses.Count == 0)
            {
                error = "QR payload is missing required BioLock pairing fields or has an unsupported version.";
                return false;
            }

            payload = parsed;
            error = null;
            return true;
        }
        catch (JsonException)
        {
            error = "Malformed BioLock pairing QR JSON.";
            return false;
        }
    }

    public static byte[] BuildPairingProofBytes(
        Guid sessionId,
        string hostId,
        string pairingToken,
        string deviceIdentifier,
        string publicKeySpkiBase64)
    {
        if (sessionId == Guid.Empty)
        {
            throw new ArgumentException("SessionId cannot be empty.", nameof(sessionId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(hostId);
        ArgumentException.ThrowIfNullOrWhiteSpace(pairingToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceIdentifier);
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeySpkiBase64);

        string canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"BIOLOCK-PAIR-V1|{sessionId:D}|{hostId}|{pairingToken}|{deviceIdentifier}|{publicKeySpkiBase64}");
        return Encoding.UTF8.GetBytes(canonical);
    }

    public static byte[] BuildUnlockChallengeBytes(
        Guid challengeId,
        Guid? applicationId,
        string hostId,
        string nonceBase64,
        DateTimeOffset issuedAtUtc,
        DateTimeOffset expiresAtUtc)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostId);
        ArgumentException.ThrowIfNullOrWhiteSpace(nonceBase64);

        string appScope = applicationId?.ToString("D", CultureInfo.InvariantCulture) ?? "prompt";
        string canonical = string.Create(
            CultureInfo.InvariantCulture,
            $"BIOLOCK-UNLOCK-V1|{challengeId:D}|{appScope}|{hostId}|{nonceBase64}|{issuedAtUtc.ToUnixTimeMilliseconds()}|{expiresAtUtc.ToUnixTimeMilliseconds()}");
        return Encoding.UTF8.GetBytes(canonical);
    }

    public static string ComputeConfirmationCode(
        Guid sessionId,
        string hostId,
        string pairingToken,
        string deviceIdentifier,
        string publicKeySpkiBase64)
    {
        if (sessionId == Guid.Empty)
        {
            throw new ArgumentException("SessionId cannot be empty.", nameof(sessionId));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(hostId);
        ArgumentException.ThrowIfNullOrWhiteSpace(pairingToken);
        ArgumentException.ThrowIfNullOrWhiteSpace(deviceIdentifier);
        ArgumentException.ThrowIfNullOrWhiteSpace(publicKeySpkiBase64);

        byte[] input = Encoding.UTF8.GetBytes(string.Create(
            CultureInfo.InvariantCulture,
            $"BIOLOCK-SAS-V1|{sessionId:D}|{hostId}|{pairingToken}|{deviceIdentifier}|{publicKeySpkiBase64}"));
        byte[] digest = SHA256.HashData(input);
        uint code = BinaryPrimitives.ReadUInt32BigEndian(digest) % 1_000_000u;
        return code.ToString("D6", CultureInfo.InvariantCulture);
    }

    public static string ComputePublicKeyFingerprint(byte[] publicKeySubjectInfo)
    {
        ArgumentNullException.ThrowIfNull(publicKeySubjectInfo);
        byte[] digest = SHA256.HashData(publicKeySubjectInfo);
        return Convert.ToHexString(digest, 0, 8);
    }
}
