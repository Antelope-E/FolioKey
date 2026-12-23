package com.antelopee.foliokey.data

import android.content.Context
import android.os.Build
import androidx.datastore.core.handlers.ReplaceFileCorruptionHandler
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.emptyPreferences
import androidx.datastore.preferences.core.intPreferencesKey
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import java.io.IOException
import java.util.UUID

private val Context.settingsDataStore by preferencesDataStore(
    name = "foliokey_settings",
    corruptionHandler = ReplaceFileCorruptionHandler { emptyPreferences() },
)

data class PendingClipboardClearRecord(
    val label: String,
    val clipTimestamp: Long,
    val deadlineEpochMs: Long,
)

class SettingsRepository(private val context: Context) {

    private val safeData: Flow<Preferences> = context.settingsDataStore.data.catch { err ->
        if (err is IOException) {
            emit(emptyPreferences())
        } else {
            throw err
        }
    }

    val settingsFlow: Flow<AppSettings> = safeData.map { prefs ->
        AppSettings(
            deviceId = prefs[KEY_DEVICE_ID].orEmpty(),
            localDeviceName = prefs[KEY_DEVICE_NAME]?.takeIf { it.isNotBlank() } ?: defaultLocalDeviceName(),
            themeMode = ThemeMode.fromKey(prefs[KEY_THEME_MODE]),
            hideCodesByDefault = prefs[KEY_HIDE_CODES_BY_DEFAULT] ?: true,
            nextOtpMode = NextOtpMode.fromKey(prefs[KEY_NEXT_OTP_MODE]),
            nextOtpThresholdSecs = prefs[KEY_NEXT_OTP_THRESHOLD_SECS] ?: 10,
            clipboardClearSecs = prefs[KEY_CLIPBOARD_CLEAR_SECS] ?: 15,
            autoLockMinutes = prefs[KEY_AUTO_LOCK_MINUTES] ?: 5,
            flagSecureEnabled = prefs[KEY_FLAG_SECURE] ?: true,
            biometricUnlockEnabled = prefs[KEY_BIOMETRIC_UNLOCK] ?: false,
            gridColumns = (prefs[KEY_GRID_COLUMNS] ?: 1).coerceIn(1, 3),
            cardDensity = CardDensity.fromKey(prefs[KEY_CARD_DENSITY]),
            tapBehavior = TapBehavior.fromKey(prefs[KEY_TAP_BEHAVIOR]),
            entryOrder = OrderingUtils.decodeEntryOrder(prefs[KEY_ENTRY_ORDER]),
            folderOrder = OrderingUtils.decodeFolderOrder(prefs[KEY_FOLDER_ORDER]),
            autoCheckUpdates = prefs[KEY_AUTO_CHECK_UPDATES] ?: false,
            lastUpdateCheckEpochMs = prefs[KEY_LAST_UPDATE_CHECK_EPOCH_MS] ?: 0L,
        )
    }

    suspend fun ensureDeviceId(upgradeBareUuidIfAllowed: Boolean = false): String {
        val existing = safeData.first()[KEY_DEVICE_ID]?.trim()
        if (!existing.isNullOrBlank()) {
            if (
                upgradeBareUuidIfAllowed &&
                !existing.startsWith(ANDROID_DEVICE_ID_PREFIX, ignoreCase = true) &&
                isStandardUuid(existing)
            ) {
                val upgraded = "$ANDROID_DEVICE_ID_PREFIX$existing"
                if (upgraded.toByteArray(Charsets.UTF_8).size <= MAX_DEVICE_ID_BYTES) {
                    context.settingsDataStore.edit { prefs ->
                        val current = prefs[KEY_DEVICE_ID]?.trim()
                        if (current == existing) {
                            prefs[KEY_DEVICE_ID] = upgraded
                        }
                    }
                    return safeData.first()[KEY_DEVICE_ID]?.trim()
                        ?.takeIf { it.isNotBlank() } ?: upgraded
                }
            }
            return existing
        }
        val generated = "$ANDROID_DEVICE_ID_PREFIX${UUID.randomUUID()}"
        context.settingsDataStore.edit { prefs ->
            val current = prefs[KEY_DEVICE_ID]
            if (current.isNullOrBlank()) {
                prefs[KEY_DEVICE_ID] = generated
            }
        }
        return safeData.first()[KEY_DEVICE_ID]?.trim()
            ?.takeIf { it.isNotBlank() } ?: generated
    }

    suspend fun ensureLocalDeviceName(): String {
        val existing = safeData.first()[KEY_DEVICE_NAME]
        if (!existing.isNullOrBlank()) {
            return existing
        }
        val fallback = defaultLocalDeviceName()
        context.settingsDataStore.edit { prefs ->
            val current = prefs[KEY_DEVICE_NAME]
            if (current.isNullOrBlank()) {
                prefs[KEY_DEVICE_NAME] = fallback
            }
        }
        return safeData.first()[KEY_DEVICE_NAME] ?: fallback
    }

    suspend fun setLocalDeviceName(name: String) {
        val normalized = truncateUtf8Bytes(
            name.trim().ifBlank { defaultLocalDeviceName() },
            MAX_DEVICE_NAME_BYTES,
        ).ifBlank { defaultLocalDeviceName() }
        updatePref(KEY_DEVICE_NAME, normalized)
    }

    suspend fun setThemeMode(mode: ThemeMode) {
        updatePref(KEY_THEME_MODE, mode.key)
    }

    suspend fun setHideCodesByDefault(enabled: Boolean) {
        updatePref(KEY_HIDE_CODES_BY_DEFAULT, enabled)
    }

    suspend fun setNextOtpMode(mode: NextOtpMode) {
        updatePref(KEY_NEXT_OTP_MODE, mode.key)
    }

    suspend fun setClipboardClearSecs(secs: Int) {
        updatePref(KEY_CLIPBOARD_CLEAR_SECS, secs.coerceIn(0, 120))
    }

    suspend fun setAutoLockMinutes(minutes: Int) {
        updatePref(KEY_AUTO_LOCK_MINUTES, minutes.coerceIn(0, 120))
    }

    suspend fun setFlagSecureEnabled(enabled: Boolean) {
        updatePref(KEY_FLAG_SECURE, enabled)
    }

    suspend fun setBiometricUnlockEnabled(enabled: Boolean) {
        updatePref(KEY_BIOMETRIC_UNLOCK, enabled)
    }

    suspend fun setGridColumns(columns: Int) {
        updatePref(KEY_GRID_COLUMNS, columns.coerceIn(1, 3))
    }

    suspend fun setCardDensity(density: CardDensity) {
        updatePref(KEY_CARD_DENSITY, density.key)
    }

    suspend fun setTapBehavior(behavior: TapBehavior) {
        updatePref(KEY_TAP_BEHAVIOR, behavior.key)
    }

    suspend fun setEntryOrder(order: List<String>) {
        updatePref(KEY_ENTRY_ORDER, OrderingUtils.encodeEntryOrder(order))
    }

    suspend fun setFolderOrder(orderMap: Map<String, List<String>>) {
        updatePref(KEY_FOLDER_ORDER, OrderingUtils.encodeFolderOrder(orderMap))
    }

    suspend fun setAutoCheckUpdates(enabled: Boolean) {
        updatePref(KEY_AUTO_CHECK_UPDATES, enabled)
    }

    suspend fun setLastUpdateCheckEpochMs(epochMs: Long) {
        updatePref(KEY_LAST_UPDATE_CHECK_EPOCH_MS, epochMs.coerceAtLeast(0L))
    }

    suspend fun readPendingClipboardClear(): PendingClipboardClearRecord? {
        val prefs = safeData.first()
        val label = prefs[KEY_CLIP_CLEAR_LABEL]?.takeIf { it.isNotBlank() } ?: return null
        val deadline = prefs[KEY_CLIP_CLEAR_DEADLINE_MS] ?: return null
        if (deadline <= 0L) return null
        val timestamp = prefs[KEY_CLIP_CLEAR_TIMESTAMP] ?: -1L
        return PendingClipboardClearRecord(
            label = label,
            clipTimestamp = timestamp,
            deadlineEpochMs = deadline,
        )
    }

    suspend fun savePendingClipboardClear(record: PendingClipboardClearRecord) {
        context.settingsDataStore.edit { prefs ->
            prefs[KEY_CLIP_CLEAR_LABEL] = record.label
            prefs[KEY_CLIP_CLEAR_TIMESTAMP] = record.clipTimestamp
            prefs[KEY_CLIP_CLEAR_DEADLINE_MS] = record.deadlineEpochMs
        }
    }

    suspend fun clearPendingClipboardClear() {
        context.settingsDataStore.edit { prefs ->
            prefs.remove(KEY_CLIP_CLEAR_LABEL)
            prefs.remove(KEY_CLIP_CLEAR_TIMESTAMP)
            prefs.remove(KEY_CLIP_CLEAR_DEADLINE_MS)
        }
    }

    suspend fun setOrders(
        entryOrder: List<String>? = null,
        folderOrder: Map<String, List<String>>? = null,
    ) {
        if (entryOrder == null && folderOrder == null) return
        context.settingsDataStore.edit { prefs ->
            if (entryOrder != null) {
                prefs[KEY_ENTRY_ORDER] = OrderingUtils.encodeEntryOrder(entryOrder)
            }
            if (folderOrder != null) {
                prefs[KEY_FOLDER_ORDER] = OrderingUtils.encodeFolderOrder(folderOrder)
            }
        }
    }

    private suspend fun <T> updatePref(key: Preferences.Key<T>, value: T) {
        context.settingsDataStore.edit { prefs ->
            prefs[key] = value
        }
    }

    companion object {
        const val ANDROID_DEVICE_ID_PREFIX = "android-"
        private const val MAX_DEVICE_ID_BYTES = 128
        private const val MAX_DEVICE_NAME_BYTES = 64

        private fun isStandardUuid(value: String): Boolean =
            runCatching { UUID.fromString(value) }.isSuccess

        private val KEY_DEVICE_ID = stringPreferencesKey("device_id")
        private val KEY_DEVICE_NAME = stringPreferencesKey("device_name")
        private val KEY_THEME_MODE = stringPreferencesKey("theme_mode")
        private val KEY_HIDE_CODES_BY_DEFAULT = booleanPreferencesKey("hide_codes_by_default")
        private val KEY_NEXT_OTP_MODE = stringPreferencesKey("next_otp_mode")
        private val KEY_NEXT_OTP_THRESHOLD_SECS = intPreferencesKey("next_otp_threshold_secs")
        private val KEY_CLIPBOARD_CLEAR_SECS = intPreferencesKey("clipboard_clear_secs")
        private val KEY_AUTO_LOCK_MINUTES = intPreferencesKey("auto_lock_minutes")
        private val KEY_FLAG_SECURE = booleanPreferencesKey("flag_secure_enabled")
        private val KEY_BIOMETRIC_UNLOCK = booleanPreferencesKey("biometric_unlock_enabled")
        private val KEY_GRID_COLUMNS = intPreferencesKey("grid_columns")
        private val KEY_CARD_DENSITY = stringPreferencesKey("card_density")
        private val KEY_TAP_BEHAVIOR = stringPreferencesKey("tap_behavior")
        private val KEY_ENTRY_ORDER = stringPreferencesKey("entry_order")
        private val KEY_FOLDER_ORDER = stringPreferencesKey("folder_order")
        private val KEY_AUTO_CHECK_UPDATES = booleanPreferencesKey("auto_check_updates")
        private val KEY_LAST_UPDATE_CHECK_EPOCH_MS = longPreferencesKey("last_update_check_epoch_ms")
        private val KEY_CLIP_CLEAR_LABEL = stringPreferencesKey("clip_clear_label")
        private val KEY_CLIP_CLEAR_TIMESTAMP = longPreferencesKey("clip_clear_timestamp")
        private val KEY_CLIP_CLEAR_DEADLINE_MS = longPreferencesKey("clip_clear_deadline_ms")

        fun defaultLocalDeviceName(): String {
            val manufacturer = Build.MANUFACTURER?.trim().orEmpty()
            val model = Build.MODEL?.trim().orEmpty()
            val combined = when {
                manufacturer.isBlank() && model.isBlank() -> "Android Phone"
                model.startsWith(manufacturer, ignoreCase = true) -> model
                manufacturer.isBlank() -> model
                model.isBlank() -> manufacturer
                else -> "$manufacturer $model"
            }
            return truncateUtf8Bytes(combined, MAX_DEVICE_NAME_BYTES).ifBlank { "Android Phone" }
        }

        fun truncateUtf8Bytes(input: String, maxBytes: Int): String {
            if (maxBytes <= 0 || input.isEmpty()) return ""
            val out = StringBuilder(input.length)
            var byteCount = 0
            var i = 0
            while (i < input.length) {
                val cp = input.codePointAt(i)
                val charCount = Character.charCount(cp)
                val seg = input.substring(i, i + charCount)
                val segBytes = seg.toByteArray(Charsets.UTF_8).size
                if (byteCount + segBytes > maxBytes) break
                out.append(seg)
                byteCount += segBytes
                i += charCount
            }
            return out.toString().trim()
        }
    }
}
