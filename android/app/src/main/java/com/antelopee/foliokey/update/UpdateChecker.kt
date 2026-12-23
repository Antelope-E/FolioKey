package com.antelopee.foliokey.update

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.SystemClock
import com.antelopee.foliokey.BuildConfig
import kotlinx.coroutines.CancellationException
import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.SocketTimeoutException
import java.net.URI
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.util.Locale
import javax.net.ssl.HttpsURLConnection

data class SemVer(
    val major: Int,
    val minor: Int,
    val patch: Int,
) : Comparable<SemVer> {
    override fun compareTo(other: SemVer): Int {
        val majorCmp = major.compareTo(other.major)
        if (majorCmp != 0) return majorCmp
        val minorCmp = minor.compareTo(other.minor)
        if (minorCmp != 0) return minorCmp
        return patch.compareTo(other.patch)
    }

    override fun toString(): String = "$major.$minor.$patch"
}

data class ReleaseUpdateInfo(
    val version: String,
    val tagName: String,
    val publishedDate: String?,
    val htmlUrl: String,
    val releaseNotes: String,
    val apkName: String?,
    val apkSizeBytes: Long?,
    val apkDownloadUrl: String?,
    val apkSha256: String?,
    val checksumsUrl: String?,
)

sealed interface UpdateCheckResult {
    data class UpToDate(val currentVersion: String) : UpdateCheckResult
    data class UpdateAvailable(
        val currentVersion: String,
        val release: ReleaseUpdateInfo,
    ) : UpdateCheckResult
    data class Error(val message: String) : UpdateCheckResult
}

sealed interface UpdateUiState {
    data object Idle : UpdateUiState
    data object Checking : UpdateUiState
    data class UpToDate(val currentVersion: String) : UpdateUiState
    data class UpdateAvailable(
        val currentVersion: String,
        val release: ReleaseUpdateInfo,
    ) : UpdateUiState
    data class Error(val message: String) : UpdateUiState
}

/**
 * Zero-dependency anonymous GitHub release checker using platform HTTPS and `org.json`.
 *
 * Security boundaries:
 * - Strict HTTPS endpoint with redirects disabled (`instanceFollowRedirects = false`).
 * - Anonymous minimal headers only (no cookies, device IDs, or tracking headers).
 * - Hard 5s connect/read timeouts and 256 KiB chunked response body ceiling.
 * - All external URLs validated against `https://github.com/Antelope-E/FolioKey`.
 */
object UpdateChecker {

    const val REPO_HOME_URL = "https://github.com/Antelope-E/FolioKey"
    const val REPO_DISPLAY_URL = "github.com/Antelope-E/FolioKey"
    const val REPO_RELEASES_URL = "https://github.com/Antelope-E/FolioKey/releases/latest"

    private const val LATEST_RELEASE_ENDPOINT =
        "https://api.github.com/repos/Antelope-E/FolioKey/releases/latest"
    private const val GITHUB_API_VERSION = "2026-03-10"
    private const val CONNECT_TIMEOUT_MS = 5_000
    private const val READ_TIMEOUT_MS = 5_000
    private const val TOTAL_READ_TIMEOUT_MS = 15_000L
    private const val MAX_RESPONSE_BYTES = 256 * 1024
    private const val READ_CHUNK_BYTES = 8 * 1024
    private const val MAX_RELEASE_NOTES_CHARS = 1_500
    private const val FORBIDDEN_RAW_URL_CHARS = "?#\\\"'@<>`"
    private const val FORBIDDEN_DECODED_SEGMENT_CHARS = "%/\\?#@\"'<>`"

    private sealed interface ResponseReadResult {
        data class Ok(val bytes: ByteArray) : ResponseReadResult
        data object TooLarge : ResponseReadResult
        data object TimedOut : ResponseReadResult
    }

    fun checkLatestRelease(currentVersionName: String = BuildConfig.VERSION_NAME): UpdateCheckResult {
        var connection: HttpsURLConnection? = null
        return try {
            val url = URL(LATEST_RELEASE_ENDPOINT)
            val conn = (url.openConnection() as? HttpsURLConnection)
                ?: return UpdateCheckResult.Error("网络连接失败")
            connection = conn
            conn.requestMethod = "GET"
            conn.connectTimeout = CONNECT_TIMEOUT_MS
            conn.readTimeout = READ_TIMEOUT_MS
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Accept", "application/vnd.github+json")
            conn.setRequestProperty("X-GitHub-Api-Version", GITHUB_API_VERSION)
            conn.setRequestProperty("User-Agent", "FolioKey/$currentVersionName")

            val statusCode = conn.responseCode
            when (statusCode) {
                HttpsURLConnection.HTTP_OK -> {
                    val contentLength = conn.contentLengthLong
                    if (contentLength > MAX_RESPONSE_BYTES.toLong()) {
                        return UpdateCheckResult.Error("响应数据过大，已取消")
                    }
                    when (val readResult = readResponseWithLimit(conn, MAX_RESPONSE_BYTES)) {
                        is ResponseReadResult.Ok -> {
                            parseLatestReleaseJson(
                                jsonBody = String(readResult.bytes, Charsets.UTF_8),
                                currentVersionName = currentVersionName,
                            )
                        }

                        ResponseReadResult.TooLarge -> {
                            UpdateCheckResult.Error("响应数据过大，已取消")
                        }

                        ResponseReadResult.TimedOut -> {
                            UpdateCheckResult.Error("请求超时，请检查网络后重试")
                        }
                    }
                }

                301, 302, 303, 307, 308 -> {
                    UpdateCheckResult.Error("更新链接异常，已取消")
                }

                403, 429 -> {
                    UpdateCheckResult.Error("请求过于频繁，请稍后重试")
                }

                404 -> {
                    UpdateCheckResult.Error("暂未找到正式版本")
                }

                else -> {
                    UpdateCheckResult.Error("检查更新失败（HTTP $statusCode）")
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (_: SocketTimeoutException) {
            UpdateCheckResult.Error("请求超时，请检查网络后重试")
        } catch (_: JSONException) {
            UpdateCheckResult.Error("版本信息解析失败")
        } catch (_: IOException) {
            UpdateCheckResult.Error("网络连接失败")
        } catch (_: Throwable) {
            UpdateCheckResult.Error("检查更新失败，请稍后重试")
        } finally {
            runCatching { connection?.disconnect() }
        }
    }

    internal fun parseLatestReleaseJson(
        jsonBody: String,
        currentVersionName: String,
    ): UpdateCheckResult {
        val root = JSONObject(jsonBody)
        val isDraft = root.optBoolean("draft", false)
        val isPrerelease = root.optBoolean("prerelease", false)
        if (isDraft || isPrerelease) {
            return UpdateCheckResult.UpToDate(currentVersionName)
        }

        val tagName = root.optString("tag_name", "").trim()
        val latestSemVer = parseStableSemVer(tagName)
        val currentSemVer = parseStableSemVer(currentVersionName)
        if (latestSemVer == null || currentSemVer == null || latestSemVer <= currentSemVer) {
            return UpdateCheckResult.UpToDate(currentVersionName)
        }

        val rawHtmlUrl = root.optString("html_url", "").trim()
        val htmlUrl = if (isAllowedGitHubUrl(rawHtmlUrl)) rawHtmlUrl else REPO_RELEASES_URL
        val publishedDate = extractPublishedDate(root.optString("published_at", ""))
        val releaseNotes = sanitizeReleaseNotes(root.optString("body", ""))

        var exactApkName: String? = null
        var exactApkSize: Long? = null
        var exactApkUrl: String? = null
        var exactApkSha256: String? = null

        var fallbackApkName: String? = null
        var fallbackApkSize: Long? = null
        var fallbackApkUrl: String? = null
        var fallbackApkSha256: String? = null

        var checksumsUrl: String? = null

        val assets = root.optJSONArray("assets")
        if (assets != null) {
            for (i in 0 until assets.length()) {
                val asset = assets.optJSONObject(i) ?: continue
                val name = asset.optString("name", "").trim()
                val lowerName = name.lowercase(Locale.ROOT)
                val downloadUrl = asset.optString("browser_download_url", "").trim()
                    .takeIf { isAllowedGitHubDownloadUrl(it) }
                val sizeVal = asset.optLong("size", -1L).takeIf { it > 0L }
                val sha256 = parseSha256Digest(asset.optString("digest", ""))

                when {
                    lowerName == "sha256sums.txt" -> {
                        if (downloadUrl != null) {
                            checksumsUrl = downloadUrl
                        }
                    }

                    lowerName.endsWith("android-arm64-v8a.apk") -> {
                        exactApkName = name
                        exactApkSize = sizeVal
                        exactApkUrl = downloadUrl
                        exactApkSha256 = sha256
                    }

                    fallbackApkName == null &&
                        lowerName.contains("arm64") &&
                        lowerName.endsWith(".apk") -> {
                        fallbackApkName = name
                        fallbackApkSize = sizeVal
                        fallbackApkUrl = downloadUrl
                        fallbackApkSha256 = sha256
                    }
                }
            }
        }

        val apkName = exactApkName ?: fallbackApkName
        val apkSize = if (exactApkName != null) exactApkSize else fallbackApkSize
        val apkUrl = if (exactApkName != null) exactApkUrl else fallbackApkUrl
        val apkSha256 = if (exactApkName != null) exactApkSha256 else fallbackApkSha256

        return UpdateCheckResult.UpdateAvailable(
            currentVersion = currentVersionName,
            release = ReleaseUpdateInfo(
                version = latestSemVer.toString(),
                tagName = tagName,
                publishedDate = publishedDate,
                htmlUrl = htmlUrl,
                releaseNotes = releaseNotes,
                apkName = apkName,
                apkSizeBytes = apkSize,
                apkDownloadUrl = apkUrl,
                apkSha256 = apkSha256,
                checksumsUrl = checksumsUrl,
            ),
        )
    }

    internal fun parseStableSemVer(raw: String?): SemVer? {
        if (raw.isNullOrBlank()) return null
        var s = raw.trim()
        if (s.startsWith('v') || s.startsWith('V')) {
            s = s.substring(1)
        }
        val plusIdx = s.indexOf('+')
        if (plusIdx >= 0) {
            s = s.substring(0, plusIdx)
        }
        if (s.isEmpty() || '-' in s) return null

        val parts = s.split('.')
        if (parts.size != 3) return null
        val nums = IntArray(3)
        for (i in 0 until 3) {
            val part = parts[i]
            if (part.isEmpty() || part.any { it !in '0'..'9' }) return null
            val parsed = part.toIntOrNull() ?: return null
            if (parsed < 0) return null
            nums[i] = parsed
        }
        return SemVer(nums[0], nums[1], nums[2])
    }

    internal fun parseSha256Digest(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        var s = raw.trim()
        if (s.startsWith("sha256:", ignoreCase = true)) {
            s = s.substring(7).trim()
        }
        if (s.length != 64) return null
        val validHex = s.all { ch ->
            ch in '0'..'9' || ch in 'a'..'f' || ch in 'A'..'F'
        }
        return if (validHex) s.lowercase(Locale.ROOT) else null
    }

    internal fun isAllowedGitHubDownloadUrl(raw: String?): Boolean {
        if (raw == null || !isAllowedGitHubUrl(raw)) return false
        val downloadPrefix = "$REPO_HOME_URL/releases/download/"
        if (!raw.startsWith(downloadPrefix)) return false
        val tail = raw.removePrefix(downloadPrefix)
        val segments = tail.split('/')
        return segments.size >= 2 && segments.all { it.isNotEmpty() }
    }

    internal fun isAllowedGitHubUrl(raw: String?): Boolean {
        if (raw.isNullOrEmpty()) return false
        for (ch in raw) {
            if (ch.code <= 0x20 || ch.code >= 0x7F || ch in FORBIDDEN_RAW_URL_CHARS) {
                return false
            }
        }
        if (raw != REPO_HOME_URL && !raw.startsWith("$REPO_HOME_URL/")) {
            return false
        }
        val parsed = runCatching { URI(raw) }.getOrNull() ?: return false
        if (parsed.scheme != "https" ||
            parsed.host != "github.com" ||
            parsed.rawUserInfo != null ||
            parsed.port != -1 ||
            parsed.rawQuery != null ||
            parsed.rawFragment != null
        ) {
            return false
        }

        val suffix = if (raw == REPO_HOME_URL || raw == "$REPO_HOME_URL/") {
            ""
        } else {
            raw.removePrefix("$REPO_HOME_URL/")
        }
        if (suffix.isNotEmpty()) {
            val segments = suffix.split('/')
            for (seg in segments) {
                if (seg.isEmpty()) return false
                val decoded = decodePercentSegmentStrict(seg) ?: return false
                if (decoded == "." || decoded == "..") return false
                for (ch in decoded) {
                    if (ch.code <= 0x20 ||
                        ch == '\u007F' ||
                        Character.isISOControl(ch) ||
                        ch.isWhitespace() ||
                        ch in FORBIDDEN_DECODED_SEGMENT_CHARS
                    ) {
                        return false
                    }
                }
            }
        }

        val decodedPath = parsed.path ?: return false
        val normalizedPath = parsed.normalize().path ?: return false
        val validDecodedPath = decodedPath == "/Antelope-E/FolioKey" ||
            decodedPath.startsWith("/Antelope-E/FolioKey/")
        val validNormalizedPath = normalizedPath == "/Antelope-E/FolioKey" ||
            normalizedPath.startsWith("/Antelope-E/FolioKey/")
        return validDecodedPath && validNormalizedPath
    }

    private fun decodePercentSegmentStrict(segment: String): String? {
        val out = ByteArrayOutputStream(segment.length)
        var i = 0
        while (i < segment.length) {
            val ch = segment[i]
            if (ch == '%') {
                if (i + 2 >= segment.length) return null
                val hi = Character.digit(segment[i + 1], 16)
                val lo = Character.digit(segment[i + 2], 16)
                if (hi < 0 || lo < 0) return null
                out.write((hi shl 4) or lo)
                i += 3
            } else {
                out.write(ch.code)
                i += 1
            }
        }
        return runCatching {
            val decoder = Charsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            decoder.decode(ByteBuffer.wrap(out.toByteArray())).toString()
        }.getOrNull()
    }

    private fun extractPublishedDate(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim()
        if (trimmed.length < 10) return null
        val candidate = trimmed.substring(0, 10)
        val valid = candidate.length == 10 &&
            candidate[4] == '-' &&
            candidate[7] == '-' &&
            candidate.indices.all { idx ->
                idx == 4 || idx == 7 || candidate[idx] in '0'..'9'
            }
        return if (valid) candidate else null
    }

    internal fun sanitizeReleaseNotes(raw: String?): String {
        if (raw.isNullOrBlank()) return ""
        val normalized = raw
            .replace("\r\n", "\n")
            .replace('\r', '\n')
        val filtered = StringBuilder(minOf(normalized.length, MAX_RELEASE_NOTES_CHARS + 16))
        var newlineRun = 0
        for (ch in normalized) {
            if (ch == '\n') {
                newlineRun += 1
                if (newlineRun <= 2) {
                    filtered.append('\n')
                }
            } else if (ch == '\t' || (!Character.isISOControl(ch) && ch != '\u007F')) {
                newlineRun = 0
                filtered.append(ch)
            }
        }
        val trimmed = filtered.toString().trim()
        return if (trimmed.length > MAX_RELEASE_NOTES_CHARS) {
            var cut = MAX_RELEASE_NOTES_CHARS
            if (cut > 0 && cut < trimmed.length && Character.isHighSurrogate(trimmed[cut - 1])) {
                cut -= 1
            }
            trimmed.substring(0, cut).trimEnd() + "…"
        } else {
            trimmed
        }
    }

    fun openAllowedUrl(context: Context, rawUrl: String): Boolean {
        if (!isAllowedGitHubUrl(rawUrl)) return false
        return try {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl)).apply {
                addCategory(Intent.CATEGORY_BROWSABLE)
                if (context !is Activity) {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            }
            context.startActivity(intent)
            true
        } catch (_: Throwable) {
            false
        }
    }

    fun formatByteSize(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        return when {
            bytes >= 1024L * 1024L -> String.format(Locale.ROOT, "%.2f MiB", bytes / 1_048_576.0)
            bytes >= 1024L -> String.format(Locale.ROOT, "%.1f KB", bytes / 1024.0)
            else -> "$bytes B"
        }
    }

    private fun readResponseWithLimit(conn: HttpsURLConnection, maxBytes: Int): ResponseReadResult {
        val stream = conn.inputStream ?: return ResponseReadResult.Ok(ByteArray(0))
        val deadlineMs = SystemClock.elapsedRealtime() + TOTAL_READ_TIMEOUT_MS
        return stream.use { input ->
            val buffer = ByteArray(READ_CHUNK_BYTES)
            val out = ByteArrayOutputStream()
            var total = 0
            while (true) {
                if (SystemClock.elapsedRealtime() >= deadlineMs) {
                    return ResponseReadResult.TimedOut
                }
                val read = input.read(buffer)
                if (read < 0) break
                if (SystemClock.elapsedRealtime() >= deadlineMs) {
                    return ResponseReadResult.TimedOut
                }
                total += read
                if (total > maxBytes) {
                    return ResponseReadResult.TooLarge
                }
                out.write(buffer, 0, read)
            }
            ResponseReadResult.Ok(out.toByteArray())
        }
    }
}
