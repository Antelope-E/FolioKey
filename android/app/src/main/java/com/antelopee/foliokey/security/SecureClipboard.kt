package com.antelopee.foliokey.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import com.antelopee.foliokey.data.PendingClipboardClearRecord
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Thread-safe clipboard wrapper that:
 * - marks copied OTP codes as sensitive on Android 13+ (API 33+);
 * - persists ONLY non-sensitive ownership metadata `(label, clipTimestamp, deadlineEpochMs)`
 *   so expired clipboard items are cleaned up even after process death;
 * - verifies clip ownership before clearing so newer copies from other apps are never clobbered.
 */
class SecureClipboard(
    context: Context,
    private val scope: CoroutineScope,
    private val onSavePending: suspend (PendingClipboardClearRecord) -> Unit = {},
    private val onReadPending: suspend () -> PendingClipboardClearRecord? = { null },
    private val onClearPending: suspend () -> Unit = {},
) {
    private val clipboardManager =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    private val stateLock = Any()
    private val persistMutex = Mutex()
    private var clearJob: Job? = null
    private var hydrationJob: Job? = null
    private var lastWrittenLabel: String? = null
    private var lastWrittenTimestamp: Long = -1L
    private var pendingClearAtElapsed: Long = 0L
    private var pendingClearAtEpochMs: Long = 0L
    private var clearDeferredInBackground: Boolean = false
    private var trackingVersion: Long = 0L

    fun copySensitive(label: String, text: String, clearAfterSecs: Int) {
        val cm = clipboardManager ?: return
        val clip = ClipData.newPlainText(label, text).apply {
            description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean(LEGACY_EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        try {
            cm.setPrimaryClip(clip)
        } catch (_: RuntimeException) {
            return
        }

        val writtenTs = try {
            cm.primaryClipDescription?.timestamp ?: -1L
        } catch (_: RuntimeException) {
            -1L
        }

        val jobToCancel: Job?
        val hydrationToCancel: Job?
        val recordToSave: PendingClipboardClearRecord?
        val version: Long
        synchronized(stateLock) {
            jobToCancel = clearJob
            clearJob = null
            hydrationToCancel = hydrationJob
            hydrationJob = null
            trackingVersion += 1L
            version = trackingVersion
            lastWrittenLabel = label
            lastWrittenTimestamp = writtenTs

            if (clearAfterSecs > 0) {
                val delayMs = clearAfterSecs * 1_000L
                val deadlineEpoch = System.currentTimeMillis() + delayMs
                pendingClearAtElapsed = SystemClock.elapsedRealtime() + delayMs
                pendingClearAtEpochMs = deadlineEpoch
                clearDeferredInBackground = false
                recordToSave = PendingClipboardClearRecord(
                    label = label,
                    clipTimestamp = writtenTs,
                    deadlineEpochMs = deadlineEpoch,
                )
            } else {
                pendingClearAtElapsed = 0L
                pendingClearAtEpochMs = 0L
                clearDeferredInBackground = false
                recordToSave = null
            }
        }
        jobToCancel?.cancel()
        hydrationToCancel?.cancel()

        if (recordToSave != null) {
            persistStateOrdered(version, recordToSave)
            scheduleClearAfterDelay(clearAfterSecs * 1_000L, version)
        } else {
            persistStateOrdered(version, null)
        }
    }

    fun clearNow() {
        val jobToCancel: Job?
        val hydrationToCancel: Job?
        val hadTrackedLabel: Boolean
        synchronized(stateLock) {
            jobToCancel = clearJob
            clearJob = null
            hydrationToCancel = hydrationJob
            hydrationJob = null
            hadTrackedLabel = lastWrittenLabel != null
            if (hadTrackedLabel) {
                pendingClearAtElapsed = SystemClock.elapsedRealtime()
                pendingClearAtEpochMs = System.currentTimeMillis()
            }
        }
        jobToCancel?.cancel()
        hydrationToCancel?.cancel()
        if (hadTrackedLabel) {
            clearIfOwned()
        }
    }

    fun onAppForegrounded() {
        val hasLabel: Boolean
        val shouldCatchUp: Boolean
        synchronized(stateLock) {
            hasLabel = lastWrittenLabel != null
            val nowElapsed = SystemClock.elapsedRealtime()
            val nowEpoch = System.currentTimeMillis()
            shouldCatchUp = hasLabel && (
                clearDeferredInBackground ||
                    (pendingClearAtElapsed > 0L && nowElapsed >= pendingClearAtElapsed) ||
                    (pendingClearAtEpochMs > 0L && nowEpoch >= pendingClearAtEpochMs)
                )
        }
        if (shouldCatchUp) {
            clearIfOwned()
            return
        }
        if (!hasLabel) {
            hydrateFromPersistedMetadata()
        }
    }

    private fun hydrateFromPersistedMetadata() {
        val expectedVersion: Long
        synchronized(stateLock) {
            if (hydrationJob?.isActive == true || lastWrittenLabel != null) return
            expectedVersion = trackingVersion
            hydrationJob = scope.launch(Dispatchers.IO) {
                val record = runCatching { persistMutex.withLock { onReadPending() } }.getOrNull() ?: return@launch
                withContext(Dispatchers.Main.immediate) {
                    val nowEpoch = System.currentTimeMillis()
                    val remainingMs = (record.deadlineEpochMs - nowEpoch).coerceAtMost(MAX_CLEAR_DELAY_MS)
                    val versionAfterHydrate: Long
                    val hydrated = synchronized(stateLock) {
                        if (trackingVersion != expectedVersion || lastWrittenLabel != null) {
                            versionAfterHydrate = trackingVersion
                            false
                        } else {
                            trackingVersion += 1L
                            versionAfterHydrate = trackingVersion
                            lastWrittenLabel = record.label
                            lastWrittenTimestamp = record.clipTimestamp
                            pendingClearAtEpochMs = record.deadlineEpochMs
                            pendingClearAtElapsed = SystemClock.elapsedRealtime() + remainingMs.coerceAtLeast(0L)
                            clearDeferredInBackground = remainingMs <= 0L
                            true
                        }
                    }
                    if (!hydrated) return@withContext
                    if (remainingMs <= 0L) {
                        clearIfOwned()
                    } else {
                        scheduleClearAfterDelay(remainingMs, versionAfterHydrate)
                    }
                }
            }
        }
    }

    private fun scheduleClearAfterDelay(delayMs: Long, version: Long) {
        val clamped = delayMs.coerceIn(1L, MAX_CLEAR_DELAY_MS)
        val job = scope.launch {
            try {
                delay(clamped)
                val stillCurrent = synchronized(stateLock) { trackingVersion == version }
                if (stillCurrent) {
                    clearIfOwned()
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (_: RuntimeException) {
                synchronized(stateLock) {
                    if (trackingVersion == version) {
                        clearDeferredInBackground = true
                    }
                }
            }
        }
        synchronized(stateLock) {
            if (trackingVersion == version) {
                clearJob = job
            } else {
                job.cancel()
            }
        }
    }

    private fun clearIfOwned() {
        val cm = clipboardManager ?: return
        val expectedLabel: String
        val expectedTimestamp: Long
        val version: Long
        synchronized(stateLock) {
            expectedLabel = lastWrittenLabel ?: return
            expectedTimestamp = lastWrittenTimestamp
            version = trackingVersion
        }

        val currentDesc = try {
            cm.primaryClipDescription
        } catch (_: RuntimeException) {
            markDeferredIfCurrent(version)
            return
        }

        if (currentDesc == null) {
            val hasAnyClip = try {
                cm.hasPrimaryClip()
            } catch (_: RuntimeException) {
                true
            }
            if (!hasAnyClip) {
                resetTrackingIfCurrent(version, clearPersisted = true)
            } else {
                // Android 10+ denies reading clipboard metadata when not focused.
                markDeferredIfCurrent(version)
            }
            return
        }

        val sameLabel = currentDesc.label?.toString() == expectedLabel
        val sameTimestamp = expectedTimestamp <= 0L || currentDesc.timestamp == expectedTimestamp
        if (!sameLabel || !sameTimestamp) {
            resetTrackingIfCurrent(version, clearPersisted = true)
            return
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            resetTrackingIfCurrent(version, clearPersisted = true)
        } catch (_: RuntimeException) {
            markDeferredIfCurrent(version)
        }
    }

    private fun markDeferredIfCurrent(version: Long) {
        synchronized(stateLock) {
            if (trackingVersion == version) {
                clearDeferredInBackground = true
            }
        }
    }

    private fun resetTrackingIfCurrent(version: Long, clearPersisted: Boolean) {
        val clearedVersion: Long? = synchronized(stateLock) {
            if (trackingVersion != version) {
                null
            } else {
                trackingVersion += 1L
                val nextVersion = trackingVersion
                clearJob?.cancel()
                clearJob = null
                lastWrittenLabel = null
                lastWrittenTimestamp = -1L
                pendingClearAtElapsed = 0L
                pendingClearAtEpochMs = 0L
                clearDeferredInBackground = false
                if (clearPersisted) nextVersion else null
            }
        }
        if (clearedVersion != null) {
            persistStateOrdered(clearedVersion, null)
        }
    }

    private fun persistStateOrdered(
        expectedVersion: Long,
        record: PendingClipboardClearRecord?,
    ) {
        scope.launch(Dispatchers.IO) {
            persistMutex.withLock {
                val stillCurrent = synchronized(stateLock) { trackingVersion == expectedVersion }
                if (!stillCurrent) return@withLock
                runCatching {
                    if (record != null) {
                        onSavePending(record)
                    } else {
                        onClearPending()
                    }
                }
            }
        }
    }

    companion object {
        private const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
        private const val MAX_CLEAR_DELAY_MS = 120_000L
    }
}
