package com.antelopee.foliokey.security

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.time.Instant
import java.util.Collections
import java.util.IdentityHashMap
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Lightweight sanitized local uncaught exception logger capped at 64 KiB (`filesDir/crash.log`).
 *
 * Strictly omits `throwable.message` so master passwords, OTP codes, URIs, link keys,
 * and account metadata can never be persisted to disk.
 */
object CrashLogHandler {

    private const val LOG_FILE_NAME = "crash.log"
    private const val MAX_LOG_BYTES = 64 * 1024
    private const val MAX_CAUSE_DEPTH = 4
    private const val MAX_FRAMES_PER_THROWABLE = 40

    private val installed = AtomicBoolean(false)
    private val fileLock = Any()

    fun install(context: Context) {
        if (!installed.compareAndSet(false, true)) return
        val appContext = context.applicationContext
        val versionInfo = readVersionInfo(appContext)
        val previousHandler = Thread.getDefaultUncaughtExceptionHandler()

        Thread.setDefaultUncaughtExceptionHandler { thread, throwable ->
            try {
                appendSanitizedCrash(
                    filesDir = appContext.filesDir,
                    versionInfo = versionInfo,
                    thread = thread,
                    throwable = throwable,
                )
            } catch (_: Throwable) {
                // Never throw from the crash logger itself.
            } finally {
                previousHandler?.uncaughtException(thread, throwable)
            }
        }
    }

    private fun readVersionInfo(context: Context): String = runCatching {
        val pkgInfo = context.packageManager.getPackageInfo(context.packageName, 0)
        val name = pkgInfo.versionName?.ifBlank { "unknown" } ?: "unknown"
        val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            pkgInfo.longVersionCode
        } else {
            @Suppress("DEPRECATION")
            pkgInfo.versionCode.toLong()
        }
        "$name($code)"
    }.getOrDefault("unknown")

    private fun appendSanitizedCrash(
        filesDir: File,
        versionInfo: String,
        thread: Thread,
        throwable: Throwable,
    ) {
        val sb = StringBuilder(1024)
        sb.append("=== ")
            .append(runCatching { Instant.now().toString() }.getOrDefault("unknown-time"))
            .append(" | v")
            .append(versionInfo)
            .append(" | API ")
            .append(Build.VERSION.SDK_INT)
            .append(" | thread=")
            .append(thread.name)
            .append(" ===\n")

        val visited = Collections.newSetFromMap(IdentityHashMap<Throwable, Boolean>())
        var current: Throwable? = throwable
        var depth = 0
        while (current != null && depth < MAX_CAUSE_DEPTH && visited.add(current)) {
            if (depth > 0) {
                sb.append("Caused by: ")
            }
            sb.append(current.javaClass.name).append('\n')
            val frames = runCatching { current.stackTrace }.getOrNull().orEmpty()
            val frameLimit = minOf(frames.size, MAX_FRAMES_PER_THROWABLE)
            for (i in 0 until frameLimit) {
                val el = frames[i]
                sb.append("    at ")
                    .append(el.className)
                    .append('.')
                    .append(el.methodName)
                    .append('(')
                    .append(el.fileName ?: "Unknown")
                    .append(':')
                    .append(el.lineNumber)
                    .append(")\n")
            }
            if (frames.size > frameLimit) {
                sb.append("    ... ").append(frames.size - frameLimit).append(" more frames\n")
            }
            current = current.cause
            depth += 1
        }
        sb.append('\n')

        val rawEntry = sb.toString().toByteArray(Charsets.UTF_8)
        val entry = if (rawEntry.size > MAX_LOG_BYTES) {
            rawEntry.copyOfRange(0, MAX_LOG_BYTES)
        } else {
            rawEntry
        }

        synchronized(fileLock) {
            val file = File(filesDir, LOG_FILE_NAME)
            val existingLength = if (file.exists()) file.length() else 0L
            if (existingLength + entry.size <= MAX_LOG_BYTES) {
                FileOutputStream(file, true).use { out ->
                    out.write(entry)
                    out.flush()
                }
            } else {
                val maxTailBytes = MAX_LOG_BYTES - entry.size
                val tail = if (maxTailBytes > 0 && file.exists()) {
                    val existing = runCatching { file.readBytes() }.getOrNull() ?: ByteArray(0)
                    if (existing.size <= maxTailBytes) {
                        existing
                    } else {
                        var start = existing.size - maxTailBytes
                        while (start < existing.size && existing[start] != '\n'.code.toByte()) {
                            start += 1
                        }
                        if (start < existing.size) {
                            start += 1
                        }
                        if (start < existing.size) {
                            existing.copyOfRange(start, existing.size)
                        } else {
                            ByteArray(0)
                        }
                    }
                } else {
                    ByteArray(0)
                }
                FileOutputStream(file, false).use { out ->
                    if (tail.isNotEmpty()) {
                        out.write(tail)
                    }
                    out.write(entry)
                    out.flush()
                }
            }
        }
    }
}
