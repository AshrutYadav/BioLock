package com.biolock.companion.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.biolock.companion.model.CompanionChallengeOffer

private val BgMain = Color(0xFF17191F)
private val CardSurface = Color(0xFF222630)
private val ElevatedSurface = Color(0xFF292E39)
private val BorderColor = Color(0xFF343B48)
private val AccentBlue = Color(0xFF369BFF)
private val TextPrimary = Color(0xFFF5F7FA)
private val TextSecondary = Color(0xFFA5ADBA)
private val SuccessGreen = Color(0xFF35C98A)
private val DangerRed = Color(0xFFF06464)

@Composable
fun BioLockCompanionScreen(
    state: CompanionUiState,
    onOpenScanner: () -> Unit,
    onCloseScanner: () -> Unit,
    onQrScanned: (String) -> Unit,
    onPairingPayloadChange: (String) -> Unit,
    onPairManualPayloadClick: () -> Unit,
    onApproveChallenge: (CompanionChallengeOffer) -> Unit,
    onUnlockPcClick: () -> Unit,
    onRefreshClick: () -> Unit,
    onUnpairClick: () -> Unit,
    onRequestOverlayPermission: () -> Unit,
    onRequestNotificationPermission: () -> Unit
) {
    if (state.isScannerOpen) {
        QrScannerScreen(
            onQrCodeDetected = onQrScanned,
            onDismiss = onCloseScanner
        )
        return
    }

    var showManualFallback by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BgMain)
            .safeDrawingPadding()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(Icons.Rounded.Lock, contentDescription = null, tint = AccentBlue)
            Column {
                Text("BioLock Companion", color = TextPrimary, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                Text("Hardware-backed TLS + ECDSA biometric unlock", color = TextSecondary, fontSize = 13.sp)
            }
        }

        state.errorMessage?.let { err ->
            Card(
                colors = CardDefaults.cardColors(containerColor = DangerRed.copy(alpha = 0.14f)),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, DangerRed, RoundedCornerShape(10.dp))
            ) {
                Text(err, color = TextPrimary, modifier = Modifier.padding(14.dp), fontSize = 13.sp)
            }
        }

        state.statusMessage?.let { ok ->
            Card(
                colors = CardDefaults.cardColors(containerColor = SuccessGreen.copy(alpha = 0.14f)),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, SuccessGreen, RoundedCornerShape(10.dp))
            ) {
                Text(ok, color = TextPrimary, modifier = Modifier.padding(14.dp), fontSize = 13.sp)
            }
        }

        if (state.pairedHost == null) {
            Card(
                colors = CardDefaults.cardColors(containerColor = CardSurface),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Pair with Windows PC", color = TextPrimary, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "On Windows, open BioLock Desktop -> Authentication -> Pair Android Device, then scan the QR code below.",
                        color = TextSecondary,
                        fontSize = 13.sp
                    )

                    Button(
                        onClick = onOpenScanner,
                        enabled = !state.isBusy,
                        colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
                        modifier = Modifier.fillMaxWidth().height(50.dp)
                    ) {
                        Icon(Icons.Rounded.QrCodeScanner, contentDescription = null)
                        Spacer(Modifier.padding(5.dp))
                        Text("Scan QR Code", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    }

                    TextButton(
                        onClick = { showManualFallback = !showManualFallback },
                        modifier = Modifier.align(Alignment.End)
                    ) {
                        Text(
                            if (showManualFallback) "Hide Manual Troubleshooting" else "Manual Payload Fallback",
                            color = TextSecondary,
                            fontSize = 12.5.sp
                        )
                    }

                    AnimatedVisibility(visible = showManualFallback) {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            OutlinedTextField(
                                value = state.pairingPayloadInput,
                                onValueChange = onPairingPayloadChange,
                                label = { Text("Paste QR JSON Payload") },
                                modifier = Modifier.fillMaxWidth(),
                                maxLines = 4
                            )
                            OutlinedButton(
                                onClick = onPairManualPayloadClick,
                                enabled = !state.isBusy && state.pairingPayloadInput.isNotBlank(),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.Fingerprint, contentDescription = null)
                                Spacer(Modifier.padding(4.dp))
                                Text("Verify Fingerprint & Pair", color = TextPrimary)
                            }
                        }
                    }
                }
            }
        } else {
            Card(
                colors = CardDefaults.cardColors(containerColor = CardSurface),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth().border(1.dp, BorderColor, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Paired Windows Host", color = TextSecondary, fontSize = 12.sp)
                    Text(state.pairedHost.hostName, color = TextPrimary, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                    Text(
                        "${state.pairedHost.addresses.joinToString()}:${state.pairedHost.port} • TLS Pinned",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )
                    Text(
                        "Device Key Fingerprint: ${state.pairedHost.keyFingerprint}",
                        color = TextSecondary,
                        fontSize = 12.sp
                    )

                    state.confirmationCode?.let { sas ->
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .background(ElevatedSurface, RoundedCornerShape(8.dp))
                                .padding(12.dp)
                        ) {
                            Text("SAS Confirmation Code", color = TextSecondary, fontSize = 12.sp)
                            Text(sas, color = AccentBlue, fontSize = 26.sp, fontWeight = FontWeight.Bold)
                            Text(
                                "Confirm this code matches BioLock Desktop on Windows and click Approve & Pair Device.",
                                color = TextSecondary,
                                fontSize = 11.5.sp
                            )
                        }
                    }

                    Button(
                        onClick = onUnlockPcClick,
                        enabled = !state.isBusy,
                        colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
                        modifier = Modifier.fillMaxWidth().height(46.dp)
                    ) {
                        Icon(Icons.Rounded.Lock, contentDescription = null)
                        Spacer(Modifier.padding(4.dp))
                        Text("Unlock Windows PC", fontWeight = FontWeight.SemiBold)
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedButton(
                            onClick = onRefreshClick,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Icon(Icons.Rounded.Refresh, contentDescription = null)
                            Spacer(Modifier.padding(4.dp))
                            Text("Refresh", maxLines = 1, softWrap = false)
                        }
                        OutlinedButton(
                            onClick = onUnpairClick,
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Unpair", color = DangerRed, maxLines = 1, softWrap = false)
                        }
                    }
                }
            }

            if (!state.canDrawOverlays || !state.hasNotificationPermission) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = CardSurface),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth().border(1.dp, AccentBlue.copy(alpha = 0.6f), RoundedCornerShape(12.dp))
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("Automatic Home-Screen Popup", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            "Allow BioLock Companion to display over other apps and send alerts so fingerprint unlock pops up automatically whenever Windows requests verification.",
                            color = TextSecondary,
                            fontSize = 12.5.sp
                        )
                        if (!state.canDrawOverlays) {
                            Button(
                                onClick = onRequestOverlayPermission,
                                colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Enable Auto-Popup (Display Over Apps)", maxLines = 1, softWrap = false)
                            }
                        }
                        if (!state.hasNotificationPermission) {
                            OutlinedButton(
                                onClick = onRequestNotificationPermission,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Allow Unlock Notifications", maxLines = 1, softWrap = false)
                            }
                        }
                    }
                }
            } else {
                Card(
                    colors = CardDefaults.cardColors(containerColor = SuccessGreen.copy(alpha = 0.10f)),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().border(1.dp, SuccessGreen.copy(alpha = 0.5f), RoundedCornerShape(10.dp))
                ) {
                    Text(
                        "Background listener active • Fingerprint prompt will pop up automatically on unlock requests.",
                        color = TextPrimary,
                        fontSize = 12.5.sp,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Text("Pending Unlock Requests", color = TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)

            if (state.pendingChallenges.isEmpty()) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = CardSurface),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.fillMaxWidth().border(1.dp, BorderColor, RoundedCornerShape(10.dp))
                ) {
                    Text(
                        "No pending Windows unlock requests. Tap 'Unlock with Paired Phone' on Windows to prompt this device.",
                        color = TextSecondary,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(16.dp)
                    )
                }
            } else {
                state.pendingChallenges.forEach { challenge ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = ElevatedSurface),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth().border(1.dp, AccentBlue, RoundedCornerShape(12.dp))
                    ) {
                        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Text("Unlock ${challenge.TargetDisplayName}", color = TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                            Text("Challenge ID: ${challenge.ChallengeId.take(8)}…", color = TextSecondary, fontSize = 12.sp)
                            Button(
                                onClick = { onApproveChallenge(challenge) },
                                enabled = !state.isBusy,
                                colors = ButtonDefaults.buttonColors(containerColor = AccentBlue),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Icon(Icons.Rounded.Fingerprint, contentDescription = null)
                                Spacer(Modifier.padding(4.dp))
                                Text("Approve with Fingerprint")
                            }
                        }
                    }
                }
            }
        }

        Spacer(Modifier.height(12.dp))
    }
}
