package com.biolock.companion.model

import kotlinx.serialization.Serializable

@Serializable
data class CompanionEnvelope(
    val Version: String = "1.0",
    val MessageId: String,
    val Type: Int,
    val PayloadJson: String
)

object CompanionMessageTypes {
    const val PING = 1
    const val PAIR_REQUEST = 2
    const val PAIR_RESPONSE = 3
    const val POLL_CHALLENGES = 4
    const val CHALLENGE_BATCH = 5
    const val SUBMIT_CHALLENGE_RESPONSE = 6
    const val CHALLENGE_RESULT = 7
    const val ERROR = 8
    const val REQUEST_PC_UNLOCK = 9
    const val PC_UNLOCK_CHALLENGE = 10
}

@Serializable
data class CompanionPairingQrPayload(
    val version: String,
    val sessionId: String,
    val hostId: String,
    val hostName: String = "",
    val addresses: List<String>,
    val port: Int,
    val pairingToken: String,
    val expiresAt: String,
    val certFingerprint: String? = null
)

@Serializable
data class CompanionPairingRequest(
    val SessionId: String,
    val HostId: String,
    val PairingToken: String,
    val DeviceIdentifier: String,
    val DeviceName: String,
    val PublicKeySpkiBase64: String,
    val ProofSignatureBase64: String
)

@Serializable
data class CompanionPairingResponse(
    val Accepted: Boolean,
    val HostId: String? = null,
    val HostName: String? = null,
    val ConfirmationCode: String? = null,
    val AwaitingDesktopApproval: Boolean = false,
    val Message: String? = null
)

@Serializable
data class CompanionChallengePollRequest(
    val DeviceIdentifier: String
)

@Serializable
data class CompanionChallengeOffer(
    val ChallengeId: String,
    val ApplicationId: String? = null,
    val TargetDisplayName: String,
    val HostId: String,
    val NonceBase64: String,
    val IssuedAtUtc: String,
    val ExpiresAtUtc: String
)

@Serializable
data class CompanionChallengePollResponse(
    val Challenges: List<CompanionChallengeOffer> = emptyList()
)

@Serializable
data class SignedChallengeResponse(
    val ChallengeId: String,
    val DeviceIdentifier: String,
    val SignatureBase64: String
)

@Serializable
data class CompanionChallengeSubmissionResponse(
    val Succeeded: Boolean,
    val Message: String
)

@Serializable
data class CompanionErrorPayload(
    val ErrorCode: String,
    val Message: String
)

@Serializable
data class CompanionPcUnlockRequest(
    val DeviceIdentifier: String
)

@Serializable
data class CompanionPcUnlockChallengeResponse(
    val Accepted: Boolean,
    val Challenge: CompanionChallengeOffer? = null,
    val Message: String? = null
)

@Serializable
data class PairedHostRecord(
    val hostId: String,
    val hostName: String,
    val addresses: List<String>,
    val port: Int,
    val certFingerprint: String,
    val deviceIdentifier: String,
    val deviceName: String,
    val keyFingerprint: String
)
