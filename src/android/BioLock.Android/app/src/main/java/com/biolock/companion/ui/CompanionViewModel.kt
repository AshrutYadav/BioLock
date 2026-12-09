package com.biolock.companion.ui

import android.Manifest
import android.app.Application
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.biolock.companion.crypto.BioLockKeystoreManager
import com.biolock.companion.crypto.ProtocolFormatter
import com.biolock.companion.model.CompanionChallengeOffer
import com.biolock.companion.model.CompanionPairingQrPayload
import com.biolock.companion.model.CompanionPairingRequest
import com.biolock.companion.model.PairedHostRecord
import com.biolock.companion.model.SignedChallengeResponse
import com.biolock.companion.network.CompanionTcpClient
import com.biolock.companion.service.AppForegroundState
import com.biolock.companion.service.CompanionMonitorService
import com.biolock.companion.storage.CompanionHostStore
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

data class CompanionUiState(
    val pairedHost: PairedHostRecord? = null,
    val isScannerOpen: Boolean = false,
    val pairingPayloadInput: String = "",
    val confirmationCode: String? = null,
    val pendingChallenges: List<CompanionChallengeOffer> = emptyList(),
    val statusMessage: String? = null,
    val errorMessage: String? = null,
    val isBusy: Boolean = false,
    val canDrawOverlays: Boolean = false,
    val hasNotificationPermission: Boolean = true
)

class CompanionViewModel(application: Application) : AndroidViewModel(application) {

    private val store = CompanionHostStore(application)
    private val keystore = BioLockKeystoreManager()
    private val client = CompanionTcpClient()

    private val _uiState = MutableStateFlow(
        CompanionUiState(pairedHost = store.loadPairedHost())
    )
    val uiState: StateFlow<CompanionUiState> = _uiState.asStateFlow()

    private val _autoPromptChallenge = MutableStateFlow<CompanionChallengeOffer?>(null)
    val autoPromptChallenge: StateFlow<CompanionChallengeOffer?> = _autoPromptChallenge.asStateFlow()

    private val autoPromptedIds = mutableSetOf<String>()
    private var requestedLaunchChallengeId: String? = null

    init {
        refreshPermissions()
        CompanionMonitorService.syncWithPairedHost(application)
        startChallengePolling()
    }

    fun refreshPermissions() {
        val app = getApplication<Application>()
        val overlays = Settings.canDrawOverlays(app)
        val notifications = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(app, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        _uiState.update { it.copy(canDrawOverlays = overlays, hasNotificationPermission = notifications) }
    }

    fun onIncomingChallengeIntent(challengeId: String?) {
        if (challengeId.isNullOrBlank()) return
        requestedLaunchChallengeId = challengeId
        autoPromptedIds.remove(challengeId)
        val existing = _uiState.value.pendingChallenges.firstOrNull { it.ChallengeId == challengeId }
        if (existing != null) {
            queueAutoPrompt(existing)
        } else {
            refreshChallengesNow()
        }
    }

    fun consumeAutoPrompt(challengeId: String) {
        if (_autoPromptChallenge.value?.ChallengeId == challengeId) {
            _autoPromptChallenge.value = null
        }
    }

    private fun queueAutoPrompt(challenge: CompanionChallengeOffer) {
        if (_uiState.value.isBusy) return
        if (!autoPromptedIds.add(challenge.ChallengeId)) return
        requestedLaunchChallengeId = null
        _autoPromptChallenge.value = challenge
    }

    fun openScanner() {
        _uiState.update { it.copy(isScannerOpen = true, errorMessage = null, statusMessage = null) }
    }

    fun closeScanner() {
        _uiState.update { it.copy(isScannerOpen = false) }
    }

    fun updatePairingPayloadInput(value: String) {
        _uiState.update { it.copy(pairingPayloadInput = value, errorMessage = null) }
    }

    fun onQrScanned(activity: FragmentActivity, rawQrText: String) {
        _uiState.update { it.copy(isScannerOpen = false, pairingPayloadInput = rawQrText) }
        pairFromQrPayload(activity, rawQrText)
    }

    fun pairFromManualPayload(activity: FragmentActivity) {
        pairFromQrPayload(activity, _uiState.value.pairingPayloadInput)
    }

    private fun pairFromQrPayload(activity: FragmentActivity, rawQrText: String) {
        val qrPayload = ProtocolFormatter.parseAndValidateQrPayload(rawQrText).getOrElse { ex ->
            _uiState.update { it.copy(errorMessage = ex.message ?: "Invalid pairing QR payload.") }
            return
        }

        if (!BiometricPromptHelper.isStrongBiometricAvailable(activity)) {
            _uiState.update {
                it.copy(errorMessage = "Strong fingerprint/biometric authentication must be configured on this phone.")
            }
            return
        }

        pairWithValidatedQr(activity, qrPayload)
    }

    private fun pairWithValidatedQr(activity: FragmentActivity, qr: CompanionPairingQrPayload) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
            try {
                val spkiBytes = keystore.getPublicKeySpkiBytes()
                val spkiBase64 = ProtocolFormatter.encodeBase64NoWrap(spkiBytes)
                val deviceId = store.getOrCreateDeviceIdentifier()
                val deviceName = store.getDefaultDeviceName()
                val pinnedFingerprint = qr.certFingerprint!!

                val signature = keystore.createBiometricSignature()
                val proofBytes = ProtocolFormatter.buildPairingProofBytes(
                    sessionId = qr.sessionId,
                    hostId = qr.hostId,
                    pairingToken = qr.pairingToken,
                    deviceIdentifier = deviceId,
                    publicKeySpkiBase64 = spkiBase64
                )

                val proofSignatureBytes = BiometricPromptHelper.authenticateAndSign(
                    activity = activity,
                    title = "Verify Fingerprint to Pair",
                    subtitle = "Confirm pairing '$deviceName' with ${qr.hostName.ifBlank { qr.hostId }}",
                    signature = signature,
                    payloadToSign = proofBytes
                ).getOrElse { ex ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = ex.message ?: "Biometric prompt canceled.") }
                    return@launch
                }

                val expectedSas = ProtocolFormatter.computeConfirmationCode(
                    sessionId = qr.sessionId,
                    hostId = qr.hostId,
                    pairingToken = qr.pairingToken,
                    deviceIdentifier = deviceId,
                    publicKeySpkiBase64 = spkiBase64
                )

                val (connectedIp, response) = client.submitPairRequest(
                    addresses = qr.addresses,
                    port = qr.port,
                    expectedCertFingerprint = pinnedFingerprint,
                    request = CompanionPairingRequest(
                        SessionId = qr.sessionId,
                        HostId = qr.hostId,
                        PairingToken = qr.pairingToken,
                        DeviceIdentifier = deviceId,
                        DeviceName = deviceName,
                        PublicKeySpkiBase64 = spkiBase64,
                        ProofSignatureBase64 = ProtocolFormatter.encodeBase64NoWrap(proofSignatureBytes)
                    )
                )

                if (!response.Accepted) {
                    _uiState.update { it.copy(isBusy = false, errorMessage = response.Message ?: "Pairing rejected by Windows host.") }
                    return@launch
                }

                val orderedAddresses = (listOf(connectedIp) + qr.addresses).distinct()
                val fingerprint = ProtocolFormatter.computePublicKeyFingerprint(spkiBytes)
                val record = PairedHostRecord(
                    hostId = response.HostId ?: qr.hostId,
                    hostName = response.HostName ?: qr.hostName.ifBlank { connectedIp },
                    addresses = orderedAddresses,
                    port = qr.port,
                    certFingerprint = pinnedFingerprint,
                    deviceIdentifier = deviceId,
                    deviceName = deviceName,
                    keyFingerprint = fingerprint
                )
                store.savePairedHost(record)
                CompanionMonitorService.start(getApplication())

                val finalCode = response.ConfirmationCode ?: expectedSas
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        pairedHost = record,
                        pairingPayloadInput = "",
                        confirmationCode = finalCode,
                        statusMessage = "Verify code $finalCode matches BioLock Desktop, then click Approve & Pair Device on Windows."
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(isBusy = false, errorMessage = ex.message ?: "Could not connect to BioLock on Windows.")
                }
            }
        }
    }

    fun approveChallengeWithBiometric(activity: FragmentActivity, challenge: CompanionChallengeOffer) {
        val hostRecord = _uiState.value.pairedHost ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            try {
                val signature = keystore.createBiometricSignature()
                val canonicalBytes = ProtocolFormatter.buildUnlockChallengeBytes(
                    challengeId = challenge.ChallengeId,
                    applicationId = challenge.ApplicationId,
                    hostId = challenge.HostId,
                    nonceBase64 = challenge.NonceBase64,
                    issuedAtUtc = challenge.IssuedAtUtc,
                    expiresAtUtc = challenge.ExpiresAtUtc
                )

                val signedBytes = BiometricPromptHelper.authenticateAndSign(
                    activity = activity,
                    title = "Unlock ${challenge.TargetDisplayName}",
                    subtitle = "Approve BioLock unlock on ${hostRecord.hostName}",
                    signature = signature,
                    payloadToSign = canonicalBytes
                ).getOrElse { ex ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = ex.message ?: "Biometric authentication failed.") }
                    return@launch
                }

                val result = client.submitChallengeResponse(
                    addresses = hostRecord.addresses,
                    port = hostRecord.port,
                    expectedCertFingerprint = hostRecord.certFingerprint,
                    response = SignedChallengeResponse(
                        ChallengeId = challenge.ChallengeId,
                        DeviceIdentifier = hostRecord.deviceIdentifier,
                        SignatureBase64 = ProtocolFormatter.encodeBase64NoWrap(signedBytes)
                    )
                )

                CompanionMonitorService.clearUnlockNotification(getApplication())
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        confirmationCode = null,
                        pendingChallenges = it.pendingChallenges.filterNot { item -> item.ChallengeId == challenge.ChallengeId },
                        statusMessage = if (result.Succeeded) result.Message else null,
                        errorMessage = if (!result.Succeeded) result.Message else null
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(isBusy = false, errorMessage = ex.message ?: "Failed to submit biometric approval.")
                }
            }
        }
    }

    fun unlockPcWithBiometric(activity: FragmentActivity) {
        val hostRecord = _uiState.value.pairedHost ?: return
        if (!BiometricPromptHelper.isStrongBiometricAvailable(activity)) {
            _uiState.update { it.copy(errorMessage = "Strong fingerprint/biometric authentication is required.") }
            return
        }

        val logonPort = 47832
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
            try {
                val challengeResp = client.requestPcUnlock(
                    addresses = hostRecord.addresses,
                    port = logonPort,
                    expectedCertFingerprint = hostRecord.certFingerprint,
                    deviceIdentifier = hostRecord.deviceIdentifier
                )
                val challenge = challengeResp.Challenge
                if (!challengeResp.Accepted || challenge == null) {
                    _uiState.update {
                        it.copy(isBusy = false, errorMessage = challengeResp.Message ?: "PC unlock request was rejected.")
                    }
                    return@launch
                }

                val signature = keystore.createBiometricSignature()
                val canonicalBytes = ProtocolFormatter.buildUnlockChallengeBytes(
                    challengeId = challenge.ChallengeId,
                    applicationId = challenge.ApplicationId,
                    hostId = challenge.HostId,
                    nonceBase64 = challenge.NonceBase64,
                    issuedAtUtc = challenge.IssuedAtUtc,
                    expiresAtUtc = challenge.ExpiresAtUtc
                )

                val signedBytes = BiometricPromptHelper.authenticateAndSign(
                    activity = activity,
                    title = "Unlock Windows PC",
                    subtitle = "Sign in / unlock ${hostRecord.hostName}",
                    signature = signature,
                    payloadToSign = canonicalBytes
                ).getOrElse { ex ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = ex.message ?: "Biometric authentication failed.") }
                    return@launch
                }

                val result = client.submitChallengeResponse(
                    addresses = hostRecord.addresses,
                    port = logonPort,
                    expectedCertFingerprint = hostRecord.certFingerprint,
                    response = SignedChallengeResponse(
                        ChallengeId = challenge.ChallengeId,
                        DeviceIdentifier = hostRecord.deviceIdentifier,
                        SignatureBase64 = ProtocolFormatter.encodeBase64NoWrap(signedBytes)
                    )
                )

                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = if (result.Succeeded) result.Message else null,
                        errorMessage = if (!result.Succeeded) result.Message else null
                    )
                }
            } catch (ex: Exception) {
                _uiState.update {
                    it.copy(isBusy = false, errorMessage = ex.message ?: "Unable to reach BioLock LogonService on ${hostRecord.hostName}.")
                }
            }
        }
    }

    fun refreshChallengesNow() {
        val host = _uiState.value.pairedHost ?: return
        viewModelScope.launch {
            runCatching {
                client.pollChallenges(
                    addresses = host.addresses,
                    port = host.port,
                    expectedCertFingerprint = host.certFingerprint,
                    deviceIdentifier = host.deviceIdentifier
                )
            }.onSuccess { offers ->
                handlePolledOffers(offers)
                _uiState.update { it.copy(errorMessage = null) }
            }.onFailure { ex ->
                _uiState.update { it.copy(errorMessage = ex.message ?: "Unable to reach Windows host.") }
            }
        }
    }

    fun unpairLocally() {
        store.clearPairedHost()
        autoPromptedIds.clear()
        _autoPromptChallenge.value = null
        CompanionMonitorService.stop(getApplication())
        CompanionMonitorService.clearUnlockNotification(getApplication())
        _uiState.update {
            it.copy(
                pairedHost = null,
                confirmationCode = null,
                pendingChallenges = emptyList(),
                statusMessage = "Unpaired locally. Also revoke this device in BioLock Desktop if needed."
            )
        }
    }

    private fun handlePolledOffers(offers: List<CompanionChallengeOffer>) {
        val activeIds = offers.map { it.ChallengeId }.toSet()
        autoPromptedIds.retainAll(activeIds)
        _uiState.update { it.copy(pendingChallenges = offers) }

        val target = offers.firstOrNull { it.ChallengeId == requestedLaunchChallengeId }
            ?: offers.firstOrNull()
        if (target != null && (AppForegroundState.isForeground || requestedLaunchChallengeId != null)) {
            queueAutoPrompt(target)
        }
    }

    private fun startChallengePolling() {
        viewModelScope.launch {
            while (isActive) {
                val host = _uiState.value.pairedHost
                if (host != null && !_uiState.value.isBusy && !_uiState.value.isScannerOpen) {
                    val offers = runCatching {
                        client.pollChallenges(
                            addresses = host.addresses,
                            port = host.port,
                            expectedCertFingerprint = host.certFingerprint,
                            deviceIdentifier = host.deviceIdentifier
                        )
                    }.getOrNull()
                    if (offers != null) {
                        handlePolledOffers(offers)
                    }
                }
                delay(1_200L)
            }
        }
    }
}
