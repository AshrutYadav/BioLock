namespace BioLock.Protocol.Authentication;

/// <summary>
/// Reserved challenge-response contract for future device biometric authentication (Milestone 8).
/// </summary>
public sealed record AuthenticationChallenge(
    Guid ChallengeId,
    string NonceBase64,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc);

public sealed record SignedChallengeResponse(
    Guid ChallengeId,
    string DeviceIdentifier,
    string SignatureBase64);
