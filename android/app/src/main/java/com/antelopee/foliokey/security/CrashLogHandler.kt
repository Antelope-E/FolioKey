package com.antelopee.foliokey.security

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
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
    private const val LOG_TMP_FILE_NAME = "crash.log.tmp"
    private const val MAX_LOG_BYTES = 64 * 1024
    private const val MAX_CAUSE_DEPTH = 4
    private const val MAX_FRAMES_PER_THROWABLE = 40
    private const val MAX_THREAD_NAME_LEN = 48

    private val installed = AtomicBoolean(false)
    private val fileLock = Any()

    data class CrashLogSnapshot(
        val exists: Boolean,
        val sizeBytes: Long,
        val content: String,
    )

    fun getStatusSizeBytes(context: Context): Long = runCatching {
        synchronized(fileLock) {
            val file = File(context.applicationContext.filesDir, LOG_FILE_NAME)
            if (file.exists() && file.isFile) file.length().coerceAtLeast(0L) else 0L
        }
    }.getOrDefault(0L)

    fun readLog(context: Context): CrashLogSnapshot = runCatching {
        synchronized(fileLock) {
            val file = File(context.applicationContext.filesDir, LOG_FILE_NAME)
            if (!file.exists() || !file.isFile) {
                return@runCatching CrashLogSnapshot(exists = false, sizeBytes = 0L, content = "")
            }
            val length = file.length().coerceAtLeast(0L)
            if (length == 0L) {
                return@runCatching CrashLogSnapshot(exists = false, sizeBytes = 0L, content = "")
            }
            val rawTail = readTailBounded(file, MAX_LOG_BYTES)
            val tail = if (length > MAX_LOG_BYTES) {
                alignToNextLineStart(rawTail)
            } else {
                rawTail
            }
            CrashLogSnapshot(
                exists = true,
                sizeBytes = length,
                content = String(tail, Charsets.UTF_8).trim(),
            )
        }
    }.getOrDefault(CrashLogSnapshot(exists = false, sizeBytes = 0L, content = ""))

    fun clearLog(context: Context): Boolean = runCatching {
        synchronized(fileLock) {
            val dir = context.applicationContext.filesDir
            val tmpFile = File(dir, LOG_TMP_FILE_NAME)
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
            val file = File(dir, LOG_FILE_NAME)
            if (!file.exists()) true else file.delete()
        }
    }.getOrDefault(false)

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
            .append(sanitizeThreadName(thread.name))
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
                val maxTailBytes = (MAX_LOG_BYTES - entry.size).coerceAtLeast(0)
                val tail = if (maxTailBytes > 0 && file.exists()) {
                    val bounded = runCatching { readTailBounded(file, maxTailBytes) }
                        .getOrDefault(ByteArray(0))
                    if (existingLength > maxTailBytes.toLong()) {
                        alignToNextLineStart(bounded, fallbackEmpty = true)
                    } else {
                        bounded
                    }
                } else {
                    ByteArray(0)
                }
                val tmpFile = File(filesDir, LOG_TMP_FILE_NAME)
                try {
                    FileOutputStream(tmpFile, false).use { out ->
                        if (tail.isNotEmpty()) {
                            out.write(tail)
                        }
                        out.write(entry)
                        out.flush()
                        runCatching { out.fd.sync() }
                    }
                    if (!tmpFile.renameTo(file)) {
                        if (file.exists()) {
                            file.delete()
                        }
                        if (!tmpFile.renameTo(file)) {
                            tmpFile.delete()
                        }
                    }
                } finally {
                    if (tmpFile.exists()) {
                        tmpFile.delete()
                    }
                }
            }
        }
    }

    private fun sanitizeThreadName(raw: String?): String {
        if (raw.isNullOrEmpty()) return "unknown"
        val limit = minOf(raw.length, MAX_THREAD_NAME_LEN)
        val out = StringBuilder(limit)
        for (i in 0 until limit) {
            val ch = raw[i]
            out.append(if (ch.code in 0x20..0x7E) ch else '_')
        }
        return out.toString().ifEmpty { "unknown" }
    }

    private fun readTailBounded(file: File, maxBytes: Int): ByteArray {
        if (maxBytes <= 0 || !file.exists() || !file.isFile) return ByteArray(0)
        return RandomAccessFile(file, "r").use { raf ->
            val len = raf.length()
            if (len <= 0L) return@use ByteArray(0)
            val toRead = minOf(len, maxBytes.toLong()).toInt()
            val seekPos = len - toRead.toLong()
            val buf = ByteArray(toRead)
            raf.seek(seekPos)
            var offset = 0
            while (offset < toRead) {
                val read = raf.read(buf, offset, toRead - offset)
                if (read < 0) break
                offset += read
            }
            val actual = if (offset == toRead) buf else buf.copyOfRange(0, offset)
            if (seekPos > 0L && actual.isNotEmpty()) {
                var start = 0
                var skipped = 0
                while (start < actual.size && skipped < 3 && (actual[start].toInt() and 0xC0) == 0x80) {
                    start += 1
                    skipped += 1
                }
                if (start > 0) actual.copyOfRange(start, actual.size) else actual
            } else {
                actual
            }
        }
    }

    private fun alignToNextLineStart(bytes: ByteArray, fallbackEmpty: Boolean = false): ByteArray {
        if (bytes.isEmpty()) return bytes
        var start = 0
        while (start < bytes.size && bytes[start] != '\n'.code.toByte()) {
            start += 1
        }
        return if (start < bytes.size && start + 1 < bytes.size) {
            bytes.copyOfRange(start + 1, bytes.size)
        } else if (fallbackEmpty) {
            ByteArray(0)
        } else {
            bytes
        }
    }
}
