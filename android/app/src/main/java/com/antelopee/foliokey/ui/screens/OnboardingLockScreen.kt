package com.antelopee.foliokey.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.UploadFile
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.util.JsonReader
import android.util.JsonToken
import com.antelopee.foliokey.ui.components.BrandLogo
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioSegmentedControl
import com.antelopee.foliokey.ui.sheets.InlineImportErrorBanner
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import java.io.ByteArrayInputStream
import java.io.InputStreamReader

@Composable
fun OnboardingScreen(
    biometricAvailable: Boolean,
    isBusy: Boolean,
    isImportingAegis: Boolean,
    authError: String?,
    aegisImportError: String?,
    selectedFileName: String?,
    isAegisEncrypted: Boolean,
    isAegisLoaded: Boolean,
    onPickAegisFile: () -> Unit,
    onClearAegisFile: () -> Unit,
    onClearError: () -> Unit,
    onClearImportError: () -> Unit,
    onCreateVault: (password: String, enableBiometric: Boolean) -> Unit,
    onImportAegisVault: (
        masterPassword: String,
        aegisPassword: String?,
        enableBiometric: Boolean,
    ) -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    var selectedTab by rememberSaveable { mutableIntStateOf(0) }

    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var enableBiometric by rememberSaveable { mutableStateOf(biometricAvailable) }
    var aegisPassword by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }
    var localAegisError by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            password = ""
            confirmPassword = ""
            aegisPassword = ""
            showPassword = false
        }
    }

    val effectiveError = localError ?: authError
    val effectiveImportError = localAegisError ?: aegisImportError
    val strength = remember(password) { evaluatePasswordStrength(password) }
    val inputsEnabled = !isBusy && !isImportingAegis

    fun submitOnboarding() {
        if (!inputsEnabled) return
        if (password.isEmpty()) {
            localError = "请输入主密码"
            return
        }
        if (password != confirmPassword) {
            localError = "两次输入的主密码不一致"
            return
        }
        if (selectedTab == 0) {
            onCreateVault(password, enableBiometric)
        } else {
            if (!isAegisLoaded) {
                localAegisError = "请先选择 Aegis JSON 文件"
                return
            }
            if (isAegisEncrypted && aegisPassword.isEmpty()) {
                localAegisError = "该 Aegis 备份已加密，请输入对应的导出密码"
                return
            }
            localAegisError = null
            onImportAegisVault(
                password,
                if (isAegisEncrypted) aegisPassword else null,
                enableBiometric,
            )
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(fk.canvas)
            .safeDrawingPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            color = fk.card,
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, fk.border, RoundedCornerShape(20.dp)),
        ) {
            Column(
                modifier = Modifier.padding(22.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                BrandLogo(size = 56.dp)
                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "FolioKey",
                    color = fk.textPrimary,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = "离线加密两步验证保险库",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                Spacer(modifier = Modifier.height(18.dp))

                FolioSegmentedControl(
                    items = listOf(0 to "新建保险库", 1 to "从备份导入"),
                    selectedValue = selectedTab,
                    enabled = !isBusy && !isImportingAegis,
                    onSelect = { tab ->
                        selectedTab = tab
                        localError = null
                        localAegisError = null
                        if (tab == 0) {
                            onClearAegisFile()
                        }
                        onClearImportError()
                        onClearError()
                    },
                )

                Spacer(modifier = Modifier.height(18.dp))

                if (selectedTab == 1) {
                    OutlinedButton(
                        onClick = {
                            localError = null
                            localAegisError = null
                            onClearImportError()
                            onClearError()
                            onPickAegisFile()
                        },
                        enabled = !isBusy && !isImportingAegis,
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Outlined.UploadFile, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = selectedFileName ?: "选择 Aegis JSON 备份文件",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    if (isAegisLoaded) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = if (isAegisEncrypted) {
                                "检测到加密 Aegis 备份，请输入原备份密码"
                            } else {
                                "检测到明文 Aegis JSON 备份"
                            },
                            color = fk.textSecondary,
                            fontSize = 12.sp,
                        )
                        if (isAegisEncrypted) {
                            Spacer(modifier = Modifier.height(10.dp))
                            OutlinedTextField(
                                value = aegisPassword,
                                onValueChange = {
                                    aegisPassword = it
                                    localAegisError = null
                                    onClearImportError()
                                    onClearError()
                                },
                                label = { Text("Aegis 备份密码") },
                                singleLine = true,
                                enabled = !isBusy && !isImportingAegis,
                                isError = effectiveImportError != null,
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    imeAction = ImeAction.Next,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    }
                    if (!effectiveImportError.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        InlineImportErrorBanner(message = effectiveImportError)
                    }
                    Spacer(modifier = Modifier.height(12.dp))
                }

                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        localError = null
                        onClearError()
                    },
                    label = { Text(if (selectedTab == 0) "设置主密码" else "设置本机保险库主密码") },
                    singleLine = true,
                    enabled = inputsEnabled,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                imageVector = if (showPassword) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (showPassword) "隐藏密码" else "显示密码",
                            )
                        }
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Next,
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (password.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        LinearProgressIndicator(
                            progress = { strength.progress },
                            color = when (strength.level) {
                                1 -> fk.danger
                                2 -> fk.warning
                                else -> fk.success
                            },
                            trackColor = fk.border,
                            modifier = Modifier
                                .weight(1f)
                                .height(5.dp)
                                .clip(RoundedCornerShape(999.dp)),
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = strength.label,
                            color = fk.textSecondary,
                            fontSize = 12.sp,
                        )
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))

                OutlinedTextField(
                    value = confirmPassword,
                    onValueChange = {
                        confirmPassword = it
                        localError = null
                        onClearError()
                    },
                    label = { Text("确认主密码") },
                    singleLine = true,
                    enabled = inputsEnabled,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(
                        onDone = { submitOnboarding() },
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (biometricAvailable) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable(enabled = inputsEnabled) {
                                enableBiometric = !enableBiometric
                            }
                            .padding(vertical = 4.dp),
                    ) {
                        Text(
                            text = "启用生物识别快捷解锁",
                            color = fk.textPrimary,
                            style = MaterialTheme.typography.bodyMedium,
                            modifier = Modifier.weight(1f),
                        )
                        Switch(
                            checked = enableBiometric,
                            onCheckedChange = { enableBiometric = it },
                            enabled = inputsEnabled,
                        )
                    }
                }

                if (!effectiveError.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = effectiveError,
                        color = fk.danger,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                Spacer(modifier = Modifier.height(16.dp))

                Button(
                    onClick = { submitOnboarding() },
                    enabled = inputsEnabled,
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
                    } else if (isBusy) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            color = LocalContentColor.current,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("正在加密初始化…")
                    } else {
                        Text(if (selectedTab == 0) "创建并解锁" else "导入并建库")
                    }
                }
            }
        }
    }
}

@Composable
fun LockScreen(
    quickUnlockReady: Boolean,
    isBusy: Boolean,
    authError: String?,
    pendingSyncMetaRebuildPrompt: Boolean,
    flagSecureEnabled: Boolean,
    onClearError: () -> Unit,
    onUnlockWithPassword: (String) -> Unit,
    onTriggerBiometric: () -> Unit,
    onConfirmRebuildSyncMeta: () -> Unit,
    onDismissRebuildSyncMeta: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    var password by remember { mutableStateOf("") }
    var showPassword by remember { mutableStateOf(false) }
    var autoPrompted by rememberSaveable { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            password = ""
            showPassword = false
        }
    }

    LaunchedEffect(quickUnlockReady) {
        if (quickUnlockReady && !autoPrompted) {
            autoPrompted = true
            onTriggerBiometric()
        }
    }

    if (pendingSyncMetaRebuildPrompt) {
        FolioDialog(
            title = "同步元数据已损坏",
            flagSecureEnabled = flagSecureEnabled,
            dismissOnBackPress = !isBusy,
            dismissOnClickOutside = !isBusy,
            onDismissRequest = onDismissRebuildSyncMeta,
            confirmText = "归档并重建解锁",
            confirmLoading = isBusy,
            confirmLoadingText = "正在恢复…",
            onConfirm = onConfirmRebuildSyncMeta,
            dismissEnabled = !isBusy,
        ) {
            Text(
                text = "主保险库数据完好，仅本地同步元数据文件（sync_meta.enc）损坏或校验失败。确认后将把损坏文件备份归档，并重新生成同步元数据以恢复解锁（可能需要与电脑端重新同步自定义排序与分组状态）。",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(fk.canvas)
            .safeDrawingPadding()
            .imePadding()
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        contentAlignment = Alignment.Center,
    ) {
        Surface(
            color = fk.card,
            shape = RoundedCornerShape(20.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, fk.border, RoundedCornerShape(20.dp)),
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                BrandLogo(size = 60.dp)
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = "解锁 FolioKey",
                    color = fk.textPrimary,
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = "保险库已安全锁定",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                Spacer(modifier = Modifier.height(22.dp))

                OutlinedTextField(
                    value = password,
                    onValueChange = {
                        password = it
                        onClearError()
                    },
                    label = { Text("主密码") },
                    singleLine = true,
                    enabled = !isBusy,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    trailingIcon = {
                        IconButton(onClick = { showPassword = !showPassword }) {
                            Icon(
                                imageVector = if (showPassword) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (showPassword) "隐藏密码" else "显示密码",
                            )
                        }
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(
                        onDone = {
                            if (!isBusy && password.isNotEmpty()) {
                                onUnlockWithPassword(password)
                            }
                        },
                    ),
                    modifier = Modifier.fillMaxWidth(),
                )

                if (!authError.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = authError,
                        color = fk.danger,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }

                Spacer(modifier = Modifier.height(16.dp))

                Button(
                    onClick = { onUnlockWithPassword(password) },
                    enabled = !isBusy && password.isNotEmpty(),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(48.dp),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            color = LocalContentColor.current,
                            modifier = Modifier.size(20.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("正在解密…")
                    } else {
                        Text("解锁保险库")
                    }
                }

                if (quickUnlockReady) {
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedButton(
                        onClick = onTriggerBiometric,
                        enabled = !isBusy,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(46.dp),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Icon(Icons.Outlined.Fingerprint, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("使用生物识别快捷解锁")
                    }
                }
            }
        }
    }
}

private data class PasswordStrength(
    val level: Int,
    val progress: Float,
    val label: String,
)

private fun evaluatePasswordStrength(password: String): PasswordStrength {
    var score = 0
    if (password.length >= 8) score++
    if (password.length >= 12) score++
    if (password.any { it.isUpperCase() } && password.any { it.isLowerCase() }) score++
    if (password.any { it.isDigit() }) score++
    if (password.any { !it.isLetterOrDigit() }) score++

    return when {
        password.length < 6 || score <= 1 -> PasswordStrength(1, 0.30f, "较弱")
        score <= 3 -> PasswordStrength(2, 0.65f, "中等")
        else -> PasswordStrength(3, 1.0f, "较强")
    }
}

fun detectEncryptedAegisJson(bytes: ByteArray): Boolean = runCatching {
    JsonReader(InputStreamReader(ByteArrayInputStream(bytes), Charsets.UTF_8)).use { reader ->
        if (reader.peek() != JsonToken.BEGIN_OBJECT) return false
        var hasEncryptedSlots = false
        var hasStringDb = false
        reader.beginObject()
        while (reader.hasNext()) {
            val key = reader.nextName()
            when (key) {
                "header" -> {
                    if (reader.peek() == JsonToken.BEGIN_OBJECT) {
                        reader.beginObject()
                        while (reader.hasNext()) {
                            val headerKey = reader.nextName()
                            if (headerKey == "slots" && reader.peek() == JsonToken.BEGIN_ARRAY) {
                                reader.beginArray()
                                if (reader.hasNext()) {
                                    hasEncryptedSlots = true
                                }
                                while (reader.hasNext()) {
                                    reader.skipValue()
                                }
                                reader.endArray()
                            } else {
                                reader.skipValue()
                            }
                        }
                        reader.endObject()
                    } else {
                        reader.skipValue()
                    }
                }
                "db" -> {
                    if (reader.peek() == JsonToken.STRING) {
                        hasStringDb = true
                    }
                    reader.skipValue()
                }
                else -> reader.skipValue()
            }
            if (hasEncryptedSlots && hasStringDb) {
                return true
            }
        }
        reader.endObject()
        hasEncryptedSlots && hasStringDb
    }
}.getOrDefault(false)
