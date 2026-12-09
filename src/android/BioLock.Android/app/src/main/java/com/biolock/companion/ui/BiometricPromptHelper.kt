package com.biolock.companion.ui

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.Signature
import kotlin.coroutines.resume
import kotlinx.coroutines.suspendCancellableCoroutine

object BiometricPromptHelper {

    fun isStrongBiometricAvailable(activity: FragmentActivity): Boolean {
        val manager = BiometricManager.from(activity)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    suspend fun authenticateAndSign(
        activity: FragmentActivity,
        title: String,
        subtitle: String,
        signature: Signature,
        payloadToSign: ByteArray
    ): Result<ByteArray> = suspendCancellableCoroutine { continuation ->
        val executor = ContextCompat.getMainExecutor(activity)
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (!continuation.isActive) return
                val unlockedSig = result.cryptoObject?.signature
                if (unlockedSig == null) {
                    continuation.resume(Result.failure(IllegalStateException("Biometric crypto object missing signature.")))
                    return
                }
                val signedResult = runCatching {
                    unlockedSig.update(payloadToSign)
                    unlockedSig.sign()
                }
                continuation.resume(signedResult)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (!continuation.isActive) return
                continuation.resume(Result.failure(IllegalStateException(errString.toString())))
            }

            override fun onAuthenticationFailed() {
                // Keep prompt open so user can retry fingerprint.
            }
        }

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()

        val prompt = BiometricPrompt(activity, executor, callback)
        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))

        continuation.invokeOnCancellation {
            prompt.cancelAuthentication()
        }
    }
}
