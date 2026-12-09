package com.biolock.companion.crypto

import android.util.Base64
import com.biolock.companion.model.CompanionPairingQrPayload
import kotlinx.serialization.json.Json
import java.security.MessageDigest
import java.time.Instant
import java.time.OffsetDateTime
import java.util.Locale
import java.util.UUID

object ProtocolFormatter {

    private val json = Json { ignoreUnknownKeys = true }

    fun parseAndValidateQrPayload(
        rawText: String,
        nowUtc: Instant = Instant.now()
    ): Result<CompanionPairingQrPayload> {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            return Result.failure(IllegalArgumentException("QR code payload is empty."))
        }

        val parsed = runCatching {
            json.decodeFromString<CompanionPairingQrPayload>(trimmed)
        }.getOrElse {
            return Result.failure(IllegalArgumentException("Unrecognized QR code. Scan the QR code shown inside BioLock Desktop."))
        }

        if (parsed.version != "1.0") {
            return Result.failure(IllegalArgumentException("Unsupported BioLock pairing protocol version '${parsed.version}'."))
        }

        val normalizedSessionId = runCatching {
            UUID.fromString(parsed.sessionId).toString().lowercase(Locale.US)
        }.getOrNull() ?: return Result.failure(IllegalArgumentException("QR code has an invalid pairing session ID."))

        if (parsed.hostId.isBlank() || parsed.pairingToken.isBlank()) {
            return Result.failure(IllegalArgumentException("QR code is missing host ID or pairing token."))
        }

        if (parsed.port !in 1..65535 || parsed.addresses.isEmpty()) {
            return Result.failure(IllegalArgumentException("QR code does not contain a valid Windows network endpoint."))
        }

        val fingerprint = parsed.certFingerprint?.trim().orEmpty()
        if (fingerprint.length < 32) {
            return Result.failure(IllegalArgumentException("QR code is missing the host TLS certificate fingerprint."))
        }

        val expiresInstant = runCatching {
            OffsetDateTime.parse(parsed.expiresAt).toInstant()
        }.getOrElse {
            return Result.failure(IllegalArgumentException("QR code contains an invalid expiration timestamp."))
        }

        if (!expiresInstant.isAfter(nowUtc)) {
            return Result.failure(IllegalArgumentException("This pairing QR code has expired. Click Regenerate QR on Windows."))
        }

        return Result.success(
            parsed.copy(
                sessionId = normalizedSessionId,
                certFingerprint = fingerprint.uppercase(Locale.US)
            )
        )
    }

    fun buildPairingProofBytes(
        sessionId: String,
        hostId: String,
        pairingToken: String,
        deviceIdentifier: String,
        publicKeySpkiBase64: String
    ): ByteArray {
        val normalizedSession = sessionId.lowercase(Locale.US)
        val canonical = "BIOLOCK-PAIR-V1|$normalizedSession|$hostId|$pairingToken|$deviceIdentifier|$publicKeySpkiBase64"
        return canonical.toByteArray(Charsets.UTF_8)
    }

    fun buildUnlockChallengeBytes(
        challengeId: String,
        applicationId: String?,
        hostId: String,
        nonceBase64: String,
        issuedAtUtc: String,
        expiresAtUtc: String
    ): ByteArray {
        val appScope = applicationId?.takeIf { it.isNotBlank() } ?: "prompt"
        val issuedMs = OffsetDateTime.parse(issuedAtUtc).toInstant().toEpochMilli()
        val expiresMs = OffsetDateTime.parse(expiresAtUtc).toInstant().toEpochMilli()
        val canonical = "BIOLOCK-UNLOCK-V1|$challengeId|$appScope|$hostId|$nonceBase64|$issuedMs|$expiresMs"
        return canonical.toByteArray(Charsets.UTF_8)
    }

    fun computeConfirmationCode(
        sessionId: String,
        hostId: String,
        pairingToken: String,
        deviceIdentifier: String,
        publicKeySpkiBase64: String
    ): String {
        val normalizedSession = sessionId.lowercase(Locale.US)
        val input = "BIOLOCK-SAS-V1|$normalizedSession|$hostId|$pairingToken|$deviceIdentifier|$publicKeySpkiBase64"
            .toByteArray(Charsets.UTF_8)
        val digest = MessageDigest.getInstance("SHA-256").digest(input)
        val unsignedInt = ((digest[0].toLong() and 0xFFL) shl 24) or
            ((digest[1].toLong() and 0xFFL) shl 16) or
            ((digest[2].toLong() and 0xFFL) shl 8) or
            (digest[3].toLong() and 0xFFL)
        val code = unsignedInt % 1_000_000L
        return String.format(Locale.US, "%06d", code)
    }

    fun computePublicKeyFingerprint(spkiBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(spkiBytes)
        return digest.take(8).joinToString("") { byte -> "%02X".format(Locale.US, byte) }
    }

    fun encodeBase64NoWrap(bytes: ByteArray): String =
        Base64.encodeToString(bytes, Base64.NO_WRAP)
}
