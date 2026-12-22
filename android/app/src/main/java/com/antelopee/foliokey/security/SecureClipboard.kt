package com.antelopee.foliokey.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Clipboard wrapper that marks copied OTP codes as sensitive on Android 13+ (API 33+),
 * checks clip ownership before clearing so newer user copies are never clobbered, and
 * catches up on foreground resume if background clipboard clearing was blocked on API 29+.
 */
class SecureClipboard(
    context: Context,
    private val scope: CoroutineScope,
) {
    private val clipboardManager =
        context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager

    private var clearJob: Job? = null
    private var lastWrittenLabel: String? = null
    private var lastWrittenTimestamp: Long = -1L
    private var pendingClearAtElapsed: Long = 0L
    private var clearDeferredInBackground: Boolean = false

    fun copySensitive(label: String, text: String, clearAfterSecs: Int) {
        val cm = clipboardManager ?: return
        clearJob?.cancel()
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

        lastWrittenLabel = label
        lastWrittenTimestamp = try {
            cm.primaryClipDescription?.timestamp ?: -1L
        } catch (_: RuntimeException) {
            -1L
        }

        if (clearAfterSecs > 0) {
            pendingClearAtElapsed = SystemClock.elapsedRealtime() + clearAfterSecs * 1_000L
            clearDeferredInBackground = false
            clearJob = scope.launch {
                try {
                    delay(clearAfterSecs * 1_000L)
                    clearIfOwned()
                } catch (ce: CancellationException) {
                    throw ce
                } catch (_: RuntimeException) {
                    clearDeferredInBackground = true
                }
            }
        } else {
            pendingClearAtElapsed = 0L
            clearDeferredInBackground = false
        }
    }

    fun clearNow() {
        clearJob?.cancel()
        clearJob = null
        if (lastWrittenLabel != null) {
            pendingClearAtElapsed = SystemClock.elapsedRealtime()
            clearIfOwned()
        }
    }

    fun onAppForegrounded() {
        val deadline = pendingClearAtElapsed
        val shouldCatchUp = clearDeferredInBackground ||
            (deadline > 0L && SystemClock.elapsedRealtime() >= deadline)
        if (shouldCatchUp) {
            clearIfOwned()
        }
    }

    private fun clearIfOwned() {
        val cm = clipboardManager ?: return
        val expectedLabel = lastWrittenLabel ?: return
        val currentDesc = try {
            cm.primaryClipDescription
        } catch (_: RuntimeException) {
            clearDeferredInBackground = true
            return
        }

        if (currentDesc == null) {
            // Android 10+ denies reading clipboard metadata when not focused.
            clearDeferredInBackground = true
            return
        }

        val sameLabel = currentDesc.label?.toString() == expectedLabel
        val sameTimestamp = lastWrittenTimestamp <= 0L || currentDesc.timestamp == lastWrittenTimestamp
        if (!sameLabel || !sameTimestamp) {
            resetTracking()
            return
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            resetTracking()
        } catch (_: RuntimeException) {
            clearDeferredInBackground = true
        }
    }

    private fun resetTracking() {
        lastWrittenLabel = null
        lastWrittenTimestamp = -1L
        pendingClearAtElapsed = 0L
        clearDeferredInBackground = false
    }

    companion object {
        private const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
    }
}
