package com.biolock.companion.storage

import android.content.Context
import android.os.Build
import com.biolock.companion.model.PairedHostRecord
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.util.UUID

class CompanionHostStore(context: Context) {

    private val prefs = context.getSharedPreferences("biolock_companion_store_v2", Context.MODE_PRIVATE)
    private val json = Json { ignoreUnknownKeys = true }

    fun getOrCreateDeviceIdentifier(): String {
        val existing = prefs.getString(KEY_DEVICE_ID, null)
        if (!existing.isNullOrBlank()) {
            return existing
        }
        val created = "android-${UUID.randomUUID()}"
        prefs.edit().putString(KEY_DEVICE_ID, created).apply()
        return created
    }

    fun getDefaultDeviceName(): String {
        val manufacturer = Build.MANUFACTURER.replaceFirstChar { it.uppercase() }
        val model = Build.MODEL
        return "$manufacturer $model".trim().ifBlank { "Android Companion" }
    }

    fun loadPairedHost(): PairedHostRecord? {
        val raw = prefs.getString(KEY_PAIRED_HOST, null) ?: return null
        return runCatching { json.decodeFromString<PairedHostRecord>(raw) }.getOrNull()
    }

    fun savePairedHost(record: PairedHostRecord) {
        prefs.edit().putString(KEY_PAIRED_HOST, json.encodeToString(record)).apply()
    }

    fun clearPairedHost() {
        prefs.edit().remove(KEY_PAIRED_HOST).apply()
    }

    companion object {
        private const val KEY_DEVICE_ID = "device_identifier"
        private const val KEY_PAIRED_HOST = "paired_host"
    }
}
