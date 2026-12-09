using System.Text;
using System.Text.Json;
using BioLock.Protocol.Authentication;
using BioLock.Protocol.Companion;
using BioLock.Protocol.Versioning;

namespace BioLock.Security.Companion;

/// <summary>
/// Parses, validates, and dispatches companion wire protocol envelopes over bounded UTF-8 streams.
/// </summary>
public sealed class CompanionProtocolProcessor(CompanionBroker broker)
{
    public const int MaxLineLength = 65_536;

    public async Task HandleStreamAsync(
        Stream stream,
        Func<Guid, CancellationToken, Task<bool>>? onApplicationUnlockApproved = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        await using var writer = new StreamWriter(stream, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

        string? line = await ReadBoundedLineAsync(reader, MaxLineLength, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        if (line.Length > MaxLineLength)
        {
            CompanionEnvelope tooLarge = CompanionEnvelope.Create(
                CompanionMessageType.Error,
                JsonSerializer.Serialize(new CompanionErrorPayload("PAYLOAD_TOO_LARGE", "Message exceeded maximum size.")));
            await writer.WriteLineAsync(JsonSerializer.Serialize(tooLarge)).ConfigureAwait(false);
            return;
        }

        CompanionEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<CompanionEnvelope>(line);
        }
        catch (JsonException)
        {
            CompanionEnvelope invalidJson = CompanionEnvelope.Create(
                CompanionMessageType.Error,
                JsonSerializer.Serialize(new CompanionErrorPayload("INVALID_JSON", "Malformed companion protocol message.")));
            await writer.WriteLineAsync(JsonSerializer.Serialize(invalidJson)).ConfigureAwait(false);
            return;
        }

        if (envelope is null || !ProtocolMetadata.IsSupportedVersion(envelope.Version))
        {
            CompanionEnvelope badVersion = CompanionEnvelope.Create(
                CompanionMessageType.Error,
                JsonSerializer.Serialize(new CompanionErrorPayload("UNSUPPORTED_VERSION", "Unsupported protocol version.")));
            await writer.WriteLineAsync(JsonSerializer.Serialize(badVersion)).ConfigureAwait(false);
            return;
        }

        CompanionEnvelope reply = await DispatchAsync(envelope, onApplicationUnlockApproved, cancellationToken).ConfigureAwait(false);
        await writer.WriteLineAsync(JsonSerializer.Serialize(reply)).ConfigureAwait(false);
    }

    public async Task<CompanionEnvelope> DispatchAsync(
        CompanionEnvelope envelope,
        Func<Guid, CancellationToken, Task<bool>>? onApplicationUnlockApproved = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(envelope);

        switch (envelope.Type)
        {
            case CompanionMessageType.Ping:
                return CompanionEnvelope.Create(
                    CompanionMessageType.Ping,
                    JsonSerializer.Serialize(broker.GetTransportStatus()));

            case CompanionMessageType.PairRequest:
                CompanionPairingRequest? pairReq = JsonSerializer.Deserialize<CompanionPairingRequest>(envelope.PayloadJson);
                if (pairReq is null)
                {
                    return ErrorEnvelope("INVALID_PAYLOAD", "Invalid pairing request payload.");
                }

                CompanionPairingResponse pairRes = broker.HandlePhonePairRequest(pairReq);
                return CompanionEnvelope.Create(CompanionMessageType.PairResponse, JsonSerializer.Serialize(pairRes));

            case CompanionMessageType.PollChallenges:
                CompanionChallengePollRequest? pollReq = JsonSerializer.Deserialize<CompanionChallengePollRequest>(envelope.PayloadJson);
                if (pollReq is null || string.IsNullOrWhiteSpace(pollReq.DeviceIdentifier))
                {
                    return ErrorEnvelope("INVALID_PAYLOAD", "Device identifier is required.");
                }

                IReadOnlyList<CompanionChallengeOffer> pending = await broker
                    .GetPendingChallengesForDeviceAsync(pollReq.DeviceIdentifier, cancellationToken)
                    .ConfigureAwait(false);
                return CompanionEnvelope.Create(
                    CompanionMessageType.ChallengeBatch,
                    JsonSerializer.Serialize(new CompanionChallengePollResponse(pending)));

            case CompanionMessageType.SubmitChallengeResponse:
                SignedChallengeResponse? signed = JsonSerializer.Deserialize<SignedChallengeResponse>(envelope.PayloadJson);
                if (signed is null)
                {
                    return ErrorEnvelope("INVALID_PAYLOAD", "Signed challenge payload is required.");
                }

                CompanionChallengeSubmissionResponse result = await broker
                    .SubmitChallengeResponseAsync(signed, onApplicationUnlockApproved, cancellationToken)
                    .ConfigureAwait(false);
                return CompanionEnvelope.Create(CompanionMessageType.ChallengeResult, JsonSerializer.Serialize(result));

            default:
                return ErrorEnvelope("UNKNOWN_MESSAGE", $"Unsupported companion message type {envelope.Type}.");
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

            if (c == '\r')
            {
                continue;
            }

            sb.Append(c);
            if (sb.Length > maxLength)
            {
                return sb.ToString();
            }
        }

        return anyRead ? sb.ToString() : null;
    }
}
