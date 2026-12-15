package com.antelopee.foliokey.sync

import com.antelopee.foliokey.ffi.FfiEntryInput
import com.antelopee.foliokey.ffi.FfiException
import com.antelopee.foliokey.ffi.FfiPairingInfo
import com.antelopee.foliokey.ffi.parseOtpauthUriPreview
import com.antelopee.foliokey.ffi.parsePairingUri
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

sealed interface QrRouteResult {
    data class PairingUri(val rawUri: String, val info: FfiPairingInfo) : QrRouteResult
    data class OtpEntry(val input: FfiEntryInput) : QrRouteResult
    data class Unsupported(val message: String) : QrRouteResult
    data class Error(val message: String) : QrRouteResult
}

object QrUriRouter {

    suspend fun route(rawText: String, nowUnixSecs: ULong): QrRouteResult = withContext(Dispatchers.IO) {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) {
            return@withContext QrRouteResult.Unsupported(MSG_UNRECOGNIZED)
        }
        val lower = trimmed.lowercase()
        when {
            lower.startsWith("foliokey-pair://") -> {
                try {
                    val info = parsePairingUri(trimmed, nowUnixSecs)
                    QrRouteResult.PairingUri(trimmed, info)
                } catch (_: FfiException.PairingExpired) {
                    QrRouteResult.Error("配对二维码已过期，请在电脑端重新生成")
                } catch (_: FfiException.InvalidUri) {
                    QrRouteResult.Error("配对口令无效，请在电脑端重新生成")
                } catch (_: FfiException.InvalidInput) {
                    QrRouteResult.Error("配对口令无效，请在电脑端重新生成")
                } catch (_: Throwable) {
                    QrRouteResult.Error("无法解析配对二维码")
                }
            }

            lower.startsWith("otpauth://") -> {
                try {
                    val parsed = parseOtpauthUriPreview(trimmed)
                    QrRouteResult.OtpEntry(parsed)
                } catch (_: FfiException.InvalidUri) {
                    QrRouteResult.Error("无法识别该导入链接，请检查格式是否正确")
                } catch (_: FfiException.InvalidInput) {
                    QrRouteResult.Error("无法识别该导入链接，请检查格式是否正确")
                } catch (_: Throwable) {
                    QrRouteResult.Error("无法识别该导入链接，请检查格式是否正确")
                }
            }

            lower.startsWith("otpauth-migration://") -> {
                QrRouteResult.Unsupported(
                    "暂不支持 Google Authenticator 批量导出码，请改用 Aegis JSON 导入或逐条扫描单个二维码",
                )
            }

            else -> QrRouteResult.Unsupported(MSG_UNRECOGNIZED)
        }
    }

    private const val MSG_UNRECOGNIZED = "未识别为有效的两步验证或配对二维码"
}
