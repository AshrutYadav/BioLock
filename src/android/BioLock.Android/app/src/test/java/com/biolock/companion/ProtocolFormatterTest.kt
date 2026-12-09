package com.biolock.companion

import com.biolock.companion.crypto.ProtocolFormatter
import com.biolock.companion.model.CompanionEnvelope
import com.biolock.companion.model.CompanionMessageTypes
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class ProtocolFormatterTest {

    @Test
    fun confirmationCode_isSixDigitsAndDeterministic() {
        val sid = "11111111-1111-1111-1111-111111111111"
        val code1 = ProtocolFormatter.computeConfirmationCode(sid, "HOST123", "tok-123", "dev-1", "AAAA")
        val code2 = ProtocolFormatter.computeConfirmationCode(sid, "HOST123", "tok-123", "dev-1", "AAAA")
        assertEquals(6, code1.length)
        assertEquals(code1, code2)
    }

    @Test
    fun canonicalUnlockBytes_useUnixMilliseconds() {
        val bytes = ProtocolFormatter.buildUnlockChallengeBytes(
            challengeId = "00000000-0000-0000-0000-000000000001",
            applicationId = null,
            hostId = "HOST1234",
            nonceBase64 = "NONCE",
            issuedAtUtc = "2026-12-06T12:00:00Z",
            expiresAtUtc = "2026-12-06T12:01:00Z"
        )
        val text = String(bytes, Charsets.UTF_8)
        assertEquals(
            "BIOLOCK-UNLOCK-V1|00000000-0000-0000-0000-000000000001|prompt|HOST1234|NONCE|1796558400000|1796558460000",
            text
        )
    }

    @Test
    fun parseAndValidateQrPayload_acceptsValidAndRejectsExpiredOrMissingPin() {
        val validJson = """
            {
              "version": "1.0",
              "sessionId": "22222222-2222-2222-2222-222222222222",
              "hostId": "HOST1234",
              "hostName": "WIN11-PC",
              "addresses": ["192.168.1.10"],
              "port": 47831,
              "pairingToken": "random-token",
              "expiresAt": "2026-12-06T12:05:00Z",
              "certFingerprint": "${"A".repeat(64)}"
            }
        """.trimIndent()

        val validResult = ProtocolFormatter.parseAndValidateQrPayload(
            validJson,
            Instant.parse("2026-12-06T12:00:00Z")
        )
        assertTrue(validResult.isSuccess)

        val expiredResult = ProtocolFormatter.parseAndValidateQrPayload(
            validJson,
            Instant.parse("2026-12-06T12:06:00Z")
        )
        assertTrue(expiredResult.isFailure)

        val missingPinJson = validJson.replace(""""certFingerprint": "${"A".repeat(64)}"""", """"certFingerprint": """"")
        val missingPinResult = ProtocolFormatter.parseAndValidateQrPayload(
            missingPinJson,
            Instant.parse("2026-12-06T12:00:00Z")
        )
        assertTrue(missingPinResult.isFailure)
    }

    @Test
    fun companionEnvelope_includesDefaultProtocolVersionWhenEncoded() {
        val json = Json {
            ignoreUnknownKeys = true
            encodeDefaults = true
        }
        val encoded = json.encodeToString(
            CompanionEnvelope(
                MessageId = "11111111-1111-1111-1111-111111111111",
                Type = CompanionMessageTypes.PAIR_REQUEST,
                PayloadJson = "{}"
            )
        )
        assertTrue(encoded.contains(""""Version":"1.0""""))
    }
}
