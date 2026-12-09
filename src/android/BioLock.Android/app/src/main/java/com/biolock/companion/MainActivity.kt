package com.biolock.companion

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import com.biolock.companion.service.AppForegroundState
import com.biolock.companion.service.CompanionMonitorService
import com.biolock.companion.ui.BioLockCompanionScreen
import com.biolock.companion.ui.CompanionViewModel

class MainActivity : FragmentActivity() {

    private val viewModel: CompanionViewModel by viewModels()

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) {
        viewModel.refreshPermissions()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        handleIncomingIntent(intent)

        setContent {
            val state by viewModel.uiState.collectAsState()
            val autoPromptChallenge by viewModel.autoPromptChallenge.collectAsState()

            LaunchedEffect(autoPromptChallenge?.ChallengeId) {
                val challenge = autoPromptChallenge ?: return@LaunchedEffect
                viewModel.consumeAutoPrompt(challenge.ChallengeId)
                viewModel.approveChallengeWithBiometric(this@MainActivity, challenge)
            }

            MaterialTheme(colorScheme = darkColorScheme()) {
                BioLockCompanionScreen(
                    state = state,
                    onOpenScanner = viewModel::openScanner,
                    onCloseScanner = viewModel::closeScanner,
                    onQrScanned = { raw -> viewModel.onQrScanned(this, raw) },
                    onPairingPayloadChange = viewModel::updatePairingPayloadInput,
                    onPairManualPayloadClick = { viewModel.pairFromManualPayload(this) },
                    onApproveChallenge = { challenge -> viewModel.approveChallengeWithBiometric(this, challenge) },
                    onUnlockPcClick = { viewModel.unlockPcWithBiometric(this) },
                    onRefreshClick = viewModel::refreshChallengesNow,
                    onUnpairClick = viewModel::unpairLocally,
                    onRequestOverlayPermission = ::openOverlaySettings,
                    onRequestNotificationPermission = ::requestNotificationPermission
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        AppForegroundState.isForeground = true
        viewModel.refreshPermissions()
        CompanionMonitorService.syncWithPairedHost(this)
    }

    override fun onPause() {
        AppForegroundState.isForeground = false
        super.onPause()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val challengeId = intent?.getStringExtra(CompanionMonitorService.EXTRA_CHALLENGE_ID)
        if (!challengeId.isNullOrBlank()) {
            CompanionMonitorService.clearUnlockNotification(this)
            viewModel.onIncomingChallengeIntent(challengeId)
        }
    }

    private fun openOverlaySettings() {
        val intent = Intent(
            Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
            Uri.parse("package:$packageName")
        )
        startActivity(intent)
    }

    private fun requestNotificationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }
}
