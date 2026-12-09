package com.biolock.companion.network

import com.biolock.companion.model.CompanionChallengeOffer
import com.biolock.companion.model.CompanionChallengePollRequest
import com.biolock.companion.model.CompanionChallengePollResponse
import com.biolock.companion.model.CompanionChallengeSubmissionResponse
import com.biolock.companion.model.CompanionEnvelope
import com.biolock.companion.model.CompanionErrorPayload
import com.biolock.companion.model.CompanionMessageTypes
import com.biolock.companion.model.CompanionPairingRequest
import com.biolock.companion.model.CompanionPairingResponse
import com.biolock.companion.model.CompanionPcUnlockChallengeResponse
import com.biolock.companion.model.CompanionPcUnlockRequest
import com.biolock.companion.model.SignedChallengeResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.BufferedReader
import java.io.BufferedWriter
import java.io.IOException
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Locale
import java.util.UUID
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class CompanionTcpClient {

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    suspend fun submitPairRequest(
        addresses: List<String>,
        port: Int,
        expectedCertFingerprint: String,
        request: CompanionPairingRequest
    ): Pair<String, CompanionPairingResponse> {
        val (connectedIp, reply) = sendEnvelopeWithFallback(
            addresses = addresses,
            port = port,
            expectedCertFingerprint = expectedCertFingerprint,
            messageType = CompanionMessageTypes.PAIR_REQUEST,
            payloadJson = json.encodeToString(request)
        )
        val parsed = when (reply.Type) {
            CompanionMessageTypes.PAIR_RESPONSE ->
                json.decodeFromString<CompanionPairingResponse>(reply.PayloadJson)
            CompanionMessageTypes.ERROR -> {
                val err = json.decodeFromString<CompanionErrorPayload>(reply.PayloadJson)
                CompanionPairingResponse(Accepted = false, Message = err.Message)
            }
            else -> CompanionPairingResponse(Accepted = false, Message = "Unexpected Windows reply type ${reply.Type}.")
        }
        return connectedIp to parsed
    }

    suspend fun pollChallenges(
        addresses: List<String>,
        port: Int,
        expectedCertFingerprint: String,
        deviceIdentifier: String
    ): List<CompanionChallengeOffer> {
        val (_, reply) = sendEnvelopeWithFallback(
            addresses = addresses,
            port = port,
            expectedCertFingerprint = expectedCertFingerprint,
            messageType = CompanionMessageTypes.POLL_CHALLENGES,
            payloadJson = json.encodeToString(CompanionChallengePollRequest(deviceIdentifier))
        )
        return when (reply.Type) {
            CompanionMessageTypes.CHALLENGE_BATCH ->
                json.decodeFromString<CompanionChallengePollResponse>(reply.PayloadJson).Challenges
            else -> emptyList()
        }
    }

    suspend fun submitChallengeResponse(
        addresses: List<String>,
        port: Int,
        expectedCertFingerprint: String,
        response: SignedChallengeResponse
    ): CompanionChallengeSubmissionResponse {
        val (_, reply) = sendEnvelopeWithFallback(
            addresses = addresses,
            port = port,
            expectedCertFingerprint = expectedCertFingerprint,
            messageType = CompanionMessageTypes.SUBMIT_CHALLENGE_RESPONSE,
            payloadJson = json.encodeToString(response)
        )
        return when (reply.Type) {
            CompanionMessageTypes.CHALLENGE_RESULT ->
                json.decodeFromString<CompanionChallengeSubmissionResponse>(reply.PayloadJson)
            CompanionMessageTypes.ERROR -> {
                val err = json.decodeFromString<CompanionErrorPayload>(reply.PayloadJson)
                CompanionChallengeSubmissionResponse(Succeeded = false, Message = err.Message)
            }
            else -> CompanionChallengeSubmissionResponse(Succeeded = false, Message = "Unexpected Windows response.")
        }
    }

    suspend fun requestPcUnlock(
        addresses: List<String>,
        port: Int,
        expectedCertFingerprint: String,
        deviceIdentifier: String
    ): CompanionPcUnlockChallengeResponse {
        val (_, reply) = sendEnvelopeWithFallback(
            addresses = addresses,
            port = port,
            expectedCertFingerprint = expectedCertFingerprint,
            messageType = CompanionMessageTypes.REQUEST_PC_UNLOCK,
            payloadJson = json.encodeToString(CompanionPcUnlockRequest(deviceIdentifier))
        )
        return when (reply.Type) {
            CompanionMessageTypes.PC_UNLOCK_CHALLENGE ->
                json.decodeFromString<CompanionPcUnlockChallengeResponse>(reply.PayloadJson)
            CompanionMessageTypes.ERROR -> {
                val err = json.decodeFromString<CompanionErrorPayload>(reply.PayloadJson)
                CompanionPcUnlockChallengeResponse(Accepted = false, Message = err.Message)
            }
            else -> CompanionPcUnlockChallengeResponse(Accepted = false, Message = "Unexpected Windows response.")
        }
    }

    private suspend fun sendEnvelopeWithFallback(
        addresses: List<String>,
        port: Int,
        expectedCertFingerprint: String,
        messageType: Int,
        payloadJson: String
    ): Pair<String, CompanionEnvelope> = withContext(Dispatchers.IO) {
        val candidates = addresses.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        if (candidates.isEmpty()) {
            throw IOException("No Windows IP address provided.")
        }

        val envelope = CompanionEnvelope(
            Version = "1.0",
            MessageId = UUID.randomUUID().toString(),
            Type = messageType,
            PayloadJson = payloadJson
        )
        val serializedEnvelope = json.encodeToString(envelope)
        val sslFactory = createPinnedSslContext(expectedCertFingerprint).socketFactory

        var lastError: Exception? = null
        for (hostIp in candidates) {
            try {
                Socket().use { rawSocket ->
                    rawSocket.connect(InetSocketAddress(hostIp, port), 2_500)
                    rawSocket.soTimeout = 10_000

                    (sslFactory.createSocket(rawSocket, hostIp, port, true) as SSLSocket).use { tlsSocket ->
                        tlsSocket.enabledProtocols = tlsSocket.supportedProtocols
                            .filter { it == "TLSv1.3" || it == "TLSv1.2" }
                            .toTypedArray()
                        tlsSocket.startHandshake()

                        val writer = BufferedWriter(OutputStreamWriter(tlsSocket.outputStream, Charsets.UTF_8))
                        writer.write(serializedEnvelope)
                        writer.write("\n")
                        writer.flush()

                        val reader = BufferedReader(InputStreamReader(tlsSocket.inputStream, Charsets.UTF_8))
                        val line = reader.readLine()
                            ?: throw IOException("Windows host closed the TLS connection without replying.")
                        return@withContext hostIp to json.decodeFromString<CompanionEnvelope>(line)
                    }
                }
            } catch (ex: CertificateException) {
                // Never fall back to other IPs if certificate pinning explicitly rejected an endpoint
                throw ex
            } catch (ex: Exception) {
                lastError = ex
            }
        }

        throw IOException(
            "Unable to reach BioLock on Windows (${candidates.joinToString()} : $port). " +
                "Ensure both devices are on the same Wi-Fi and Windows Firewall allows TCP port $port.",
            lastError
        )
    }

    private fun createPinnedSslContext(expectedSha256Hex: String): SSLContext {
        val normalizedExpected = expectedSha256Hex.trim().uppercase(Locale.US)
        val trustManager = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                val leaf = chain?.firstOrNull()
                    ?: throw CertificateException("Windows host presented no TLS certificate.")
                val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
                val actualHex = digest.joinToString("") { "%02X".format(Locale.US, it) }
                if (!MessageDigest.isEqual(
                        actualHex.toByteArray(Charsets.US_ASCII),
                        normalizedExpected.toByteArray(Charsets.US_ASCII)
                    )
                ) {
                    throw CertificateException("Windows host TLS certificate fingerprint mismatch.")
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }

        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<TrustManager>(trustManager), SecureRandom())
        }
    }
}
