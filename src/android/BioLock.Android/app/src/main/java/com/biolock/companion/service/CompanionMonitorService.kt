package com.biolock.companion.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import com.biolock.companion.MainActivity
import com.biolock.companion.model.CompanionChallengeOffer
import com.biolock.companion.network.CompanionTcpClient
import com.biolock.companion.storage.CompanionHostStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class CompanionMonitorService : Service() {

    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var store: CompanionHostStore
    private val client = CompanionTcpClient()

    private var lastPromptedChallengeId: String? = null
    private var lastPromptedAtMs: Long = 0L

    override fun onCreate() {
        super.onCreate()
        store = CompanionHostStore(applicationContext)
        ensureNotificationChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val host = store.loadPairedHost()
        if (host == null) {
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = buildMonitorNotification(host.hostName)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                MONITOR_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(MONITOR_NOTIFICATION_ID, notification)
        }

        startPollingLoop()
        return START_STICKY
    }

    private var pollingStarted = false

    private fun startPollingLoop() {
        if (pollingStarted) return
        pollingStarted = true

        serviceScope.launch {
            while (isActive) {
                val host = store.loadPairedHost()
                if (host == null) {
                    stopSelf()
                    break
                }

                val offers = runCatching {
                    client.pollChallenges(
                        addresses = host.addresses,
                        port = host.port,
                        expectedCertFingerprint = host.certFingerprint,
                        deviceIdentifier = host.deviceIdentifier
                    )
                }.getOrNull()

                if (offers != null) {
                    if (offers.isEmpty()) {
                        lastPromptedChallengeId = null
                    } else {
                        val nextOffer = offers.first()
                        val now = System.currentTimeMillis()
                        val shouldNotify = nextOffer.ChallengeId != lastPromptedChallengeId ||
                            (now - lastPromptedAtMs) > RE_PROMPT_COOLDOWN_MS
                        if (shouldNotify) {
                            lastPromptedChallengeId = nextOffer.ChallengeId
                            lastPromptedAtMs = now
                            triggerAutoPrompt(nextOffer, host.hostName)
                        }
                    }
                }

                delay(POLL_INTERVAL_MS)
            }
        }
    }

    private fun triggerAutoPrompt(challenge: CompanionChallengeOffer, hostName: String) {
        val launchIntent = Intent(this, MainActivity::class.java).apply {
            action = ACTION_UNLOCK_REQUEST
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or
                Intent.FLAG_ACTIVITY_SINGLE_TOP or
                Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_CHALLENGE_ID, challenge.ChallengeId)
        }

        val pendingIntent = PendingIntent.getActivity(
            this,
            challenge.ChallengeId.hashCode(),
            launchIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val manager = getSystemService(NotificationManager::class.java)
        val alertNotification = NotificationCompat.Builder(this, UNLOCK_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("Unlock ${challenge.TargetDisplayName}")
            .setContentText("Tap to verify with fingerprint for $hostName")
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_CALL)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .setFullScreenIntent(pendingIntent, true)
            .build()

        manager.notify(UNLOCK_NOTIFICATION_ID, alertNotification)

        if (Settings.canDrawOverlays(this) || AppForegroundState.isForeground) {
            runCatching { startActivity(launchIntent) }
        }
    }

    private fun buildMonitorNotification(hostName: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, MONITOR_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("BioLock Companion Active")
            .setContentText("Listening for unlock requests from $hostName")
            .setOngoing(true)
            .setPriority(NotificationCompat.PRIORITY_LOW)
            .setContentIntent(pendingIntent)
            .build()
    }

    private fun ensureNotificationChannels() {
        val manager = getSystemService(NotificationManager::class.java)
        if (manager.getNotificationChannel(MONITOR_CHANNEL_ID) == null) {
            val monitorChannel = NotificationChannel(
                MONITOR_CHANNEL_ID,
                "BioLock Background Listener",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Keeps BioLock Companion listening for Windows unlock requests."
            }
            manager.createNotificationChannel(monitorChannel)
        }

        if (manager.getNotificationChannel(UNLOCK_CHANNEL_ID) == null) {
            val unlockChannel = NotificationChannel(
                UNLOCK_CHANNEL_ID,
                "BioLock Unlock Prompts",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Automatic popup alerts when Windows requests fingerprint verification."
                enableVibration(true)
            }
            manager.createNotificationChannel(unlockChannel)
        }
    }

    override fun onDestroy() {
        serviceScope.cancel()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_UNLOCK_REQUEST = "com.biolock.companion.ACTION_UNLOCK_REQUEST"
        const val EXTRA_CHALLENGE_ID = "extra_challenge_id"

        private const val MONITOR_CHANNEL_ID = "biolock_monitor_channel"
        private const val UNLOCK_CHANNEL_ID = "biolock_unlock_channel"
        private const val MONITOR_NOTIFICATION_ID = 47831
        const val UNLOCK_NOTIFICATION_ID = 47832
        private const val POLL_INTERVAL_MS = 1_500L
        private const val RE_PROMPT_COOLDOWN_MS = 25_000L

        fun syncWithPairedHost(context: Context) {
            val store = CompanionHostStore(context.applicationContext)
            if (store.loadPairedHost() != null) {
                start(context)
            } else {
                stop(context)
            }
        }

        fun start(context: Context) {
            val intent = Intent(context, CompanionMonitorService::class.java)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            context.stopService(Intent(context, CompanionMonitorService::class.java))
        }

        fun clearUnlockNotification(context: Context) {
            val manager = context.getSystemService(NotificationManager::class.java)
            manager?.cancel(UNLOCK_NOTIFICATION_ID)
        }
    }
}

object AppForegroundState {
    @Volatile
    var isForeground: Boolean = false
}
