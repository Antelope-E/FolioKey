package com.antelopee.foliokey.ui.sheets

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy
import com.antelopee.foliokey.ffi.FfiImportSummary
import com.antelopee.foliokey.ui.components.FolioSegmentedControl
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AegisTransferSheet(
    flagSecureEnabled: Boolean,
    isBusy: Boolean,
    isImportingAegis: Boolean,
    aegisImportError: String?,
    importFileName: String?,
    importEncrypted: Boolean,
    importLoaded: Boolean,
    importSummary: FfiImportSummary?,
    onPickImportFile: () -> Unit,
    onClearImportBuffer: () -> Unit,
    onClearImportError: () -> Unit,
    onRunImport: (importPassword: String?, overwriteExisting: Boolean) -> Unit,
    onStartExport: (exportPassword: String, suggestedFileName: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var selectedTab by remember { mutableIntStateOf(0) }
    var importPassword by remember { mutableStateOf("") }
    var overwriteExisting by remember { mutableStateOf(false) }

    var exportPassword by remember { mutableStateOf("") }
    var exportConfirm by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }

    val effectiveImportError = localError ?: aegisImportError

    fun clearLocalPasswords() {
        importPassword = ""
        exportPassword = ""
        exportConfirm = ""
    }

    DisposableEffect(Unit) {
        onDispose { clearLocalPasswords() }
    }

    ModalBottomSheet(
        onDismissRequest = {
            if (!isImportingAegis) {
                clearLocalPasswords()
                onClearImportError()
                onClearImportBuffer()
                onDismiss()
            }
        },
        sheetState = sheetState,
        containerColor = fk.card,
        contentColor = fk.textPrimary,
        shape = RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp),
        properties = ModalBottomSheetProperties(
            securePolicy = if (flagSecureEnabled) {
                SecureFlagPolicy.SecureOn
            } else {
                SecureFlagPolicy.SecureOff
            },
        ),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
        ) {
            Text(
                text = "Aegis 备份导入 / 导出",
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(12.dp))

            FolioSegmentedControl(
                items = listOf(0 to "导入备份", 1 to "加密导出"),
                selectedValue = selectedTab,
                enabled = !isImportingAegis,
                onSelect = { tab ->
                    selectedTab = tab
                    localError = null
                    clearLocalPasswords()
                    onClearImportError()
                    if (tab == 1) {
                        onClearImportBuffer()
                    }
                },
            )

            Spacer(modifier = Modifier.height(16.dp))

            if (selectedTab == 0) {
                OutlinedButton(
                    onClick = {
                        localError = null
                        onClearImportError()
                        onPickImportFile()
                    },
                    enabled = !isBusy && !isImportingAegis,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Outlined.UploadFile, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = importFileName ?: "选择 Aegis JSON 文件",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }

                if (importLoaded) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = if (importEncrypted) "文件已加密，请提供备份密码" else "明文 Aegis JSON 备份",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.bodySmall,
                    )
                    if (importEncrypted) {
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = importPassword,
                            onValueChange = {
                                importPassword = it
                                localError = null
                                onClearImportError()
                            },
                            label = { Text("Aegis 备份密码") },
                            singleLine = true,
                            enabled = !isImportingAegis,
                            isError = effectiveImportError != null,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                if (!effectiveImportError.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    InlineImportErrorBanner(message = effectiveImportError)
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("覆盖冲突条目", fontWeight = FontWeight.Medium)
                        Text(
                            text = "关闭时保留本地已有重复账号",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Switch(
                        checked = overwriteExisting,
                        enabled = !isImportingAegis,
                        onCheckedChange = { overwriteExisting = it },
                    )
                }

                importSummary?.let { summary ->
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "导入完成：新增 ${summary.imported}，更新 ${summary.updated}，跳过 ${summary.skipped}",
                        color = fk.success,
                        style = MaterialTheme.typography.bodyMedium,
                    )
                }

                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = {
                        if (!importLoaded) {
                            localError = "请先选择要导入的 Aegis JSON 文件"
                            return@Button
                        }
                        if (importEncrypted && importPassword.isEmpty()) {
                            localError = "该 Aegis 备份已加密，请输入对应的导出密码"
                            return@Button
                        }
                        localError = null
                        onRunImport(
                            if (importEncrypted) importPassword else null,
                            overwriteExisting,
                        )
                    },
                    enabled = !isBusy && !isImportingAegis && importLoaded,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (isImportingAegis) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            color = LocalContentColor.current,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("正在解密导入...")
                    } else {
                        Text("开始导入")
                    }
                }
            } else {
                Text(
                    text = "导出为加密备份文件，兼容 Aegis 与桌面端",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                Spacer(modifier = Modifier.height(12.dp))
                OutlinedTextField(
                    value = exportPassword,
                    onValueChange = {
                        exportPassword = it
                        localError = null
                    },
                    label = { Text("设置导出加密密码") },
                    singleLine = true,
                    isError = localError != null,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedTextField(
                    value = exportConfirm,
                    onValueChange = {
                        exportConfirm = it
                        localError = null
                    },
                    label = { Text("确认导出密码") },
                    singleLine = true,
                    isError = localError != null,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (!localError.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    InlineImportErrorBanner(message = localError.orEmpty())
                }

                Spacer(modifier = Modifier.height(16.dp))
                Button(
                    onClick = {
                        if (exportPassword.isEmpty()) {
                            localError = "导出密码不能为空"
                            return@Button
                        }
                        if (exportPassword != exportConfirm) {
                            localError = "两次输入的导出密码不一致"
                            return@Button
                        }
                        onStartExport(exportPassword, "foliokey-aegis-backup.json")
                    },
                    enabled = !isBusy,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Icon(Icons.Outlined.Download, contentDescription = null)
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("选择导出位置并保存")
                }
            }
        }
    }
}

@Composable
fun InlineImportErrorBanner(
    message: String,
    modifier: Modifier = Modifier,
) {
    val fk = LocalFolioKeyColors.current
    Surface(
        color = fk.danger.copy(alpha = 0.12f),
        shape = RoundedCornerShape(10.dp),
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, fk.danger.copy(alpha = 0.45f), RoundedCornerShape(10.dp)),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
        ) {
            Icon(
                imageVector = Icons.Outlined.ErrorOutline,
                contentDescription = null,
                tint = fk.danger,
                modifier = Modifier.size(18.dp),
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = message,
                color = fk.danger,
                style = MaterialTheme.typography.bodySmall,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}
