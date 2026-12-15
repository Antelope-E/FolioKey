package com.antelopee.foliokey.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.antelopee.foliokey.data.AppSettings
import com.antelopee.foliokey.data.CardDensity
import com.antelopee.foliokey.data.NextOtpMode
import com.antelopee.foliokey.data.TapBehavior
import com.antelopee.foliokey.data.ThemeMode
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioSegmentedControl
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    settings: AppSettings,
    biometricAvailable: Boolean,
    trustedPeerCount: Int,
    isBusy: Boolean,
    onBack: () -> Unit,
    onSetThemeMode: (ThemeMode) -> Unit,
    onSetGridColumns: (Int) -> Unit,
    onSetCardDensity: (CardDensity) -> Unit,
    onSetTapBehavior: (TapBehavior) -> Unit,
    onSetHideCodesByDefault: (Boolean) -> Unit,
    onSetNextOtpMode: (NextOtpMode) -> Unit,
    onSetClipboardClearSecs: (Int) -> Unit,
    onSetAutoLockMinutes: (Int) -> Unit,
    onSetFlagSecureEnabled: (Boolean) -> Unit,
    onEnableBiometric: (password: String, onDone: (Boolean) -> Unit) -> Unit,
    onDisableBiometric: () -> Unit,
    onChangeMasterPassword: (current: String, next: String, onSuccess: () -> Unit) -> Unit,
    onOpenAegisTransfer: () -> Unit,
    onOpenLanSync: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current

    var showChangePasswordDialog by remember { mutableStateOf(false) }
    var showBiometricPasswordDialog by remember { mutableStateOf(false) }
    var biometricPasswordInput by remember { mutableStateOf("") }

    Scaffold(
        containerColor = fk.canvas,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = fk.canvas,
                    titleContentColor = fk.textPrimary,
                ),
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "返回")
                    }
                },
                title = { Text("设置", fontWeight = FontWeight.SemiBold) },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            SettingsSection(title = "外观与显示") {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("主题模式", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { ThemeMode.entries.map { it to it.label } },
                        selectedValue = settings.themeMode,
                        onSelect = onSetThemeMode,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                val effectiveColumns = settings.gridColumns.coerceIn(1, 3)
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("列表列数", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { listOf(1 to "1 列", 2 to "2 列", 3 to "3 列") },
                        selectedValue = effectiveColumns,
                        onSelect = onSetGridColumns,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("卡片密度", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { CardDensity.entries.map { it to it.label } },
                        selectedValue = settings.cardDensity,
                        onSelect = onSetCardDensity,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("点击聚焦行为", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { TapBehavior.entries.map { it to it.label } },
                        selectedValue = settings.tapBehavior,
                        onSelect = onSetTapBehavior,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                SettingsSwitchRow(
                    title = "默认隐藏验证码",
                    subtitle = "解锁后默认以圆点遮罩显示动态码，点击卡片即可聚焦查看",
                    checked = settings.hideCodesByDefault,
                    onCheckedChange = onSetHideCodesByDefault,
                )
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("下一周期验证码预显示", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember {
                            listOf(
                                NextOtpMode.OFF to "关闭",
                                NextOtpMode.THRESHOLD to "临近切换",
                                NextOtpMode.ALWAYS to "始终显示",
                            )
                        },
                        selectedValue = settings.nextOtpMode,
                        onSelect = onSetNextOtpMode,
                    )
                }
            }

            SettingsSection(title = "安全与隐私") {
                SettingsSwitchRow(
                    title = "防截屏与后台隐匿",
                    subtitle = "阻止系统截屏、录屏及最近任务预览页泄露密钥",
                    checked = settings.flagSecureEnabled,
                    onCheckedChange = onSetFlagSecureEnabled,
                )
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                SettingsSwitchRow(
                    title = "生物识别快捷解锁",
                    subtitle = if (biometricAvailable) {
                        "通过指纹或面容安全解锁（由设备安全芯片保护）"
                    } else {
                        "当前设备未配置可用的生物识别凭据"
                    },
                    checked = settings.biometricUnlockEnabled,
                    enabled = biometricAvailable && !isBusy,
                    onCheckedChange = { enable ->
                        if (enable) {
                            biometricPasswordInput = ""
                            showBiometricPasswordDialog = true
                        } else {
                            onDisableBiometric()
                        }
                    },
                )
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("剪贴板自动清空", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { listOf(10 to "10秒", 15 to "15秒", 30 to "30秒", 0 to "不清空") },
                        selectedValue = settings.clipboardClearSecs,
                        onSelect = onSetClipboardClearSecs,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("无操作 / 后台自动锁定", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                    Spacer(modifier = Modifier.height(10.dp))
                    FolioSegmentedControl(
                        items = remember { listOf(1 to "1分钟", 5 to "5分钟", 15 to "15分钟", 0 to "不自动") },
                        selectedValue = settings.autoLockMinutes,
                        onSelect = onSetAutoLockMinutes,
                    )
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showChangePasswordDialog = true }
                        .padding(16.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("修改主密码", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                        Text(
                            text = "重新加密本地保险库并同步更新生物识别托管凭据",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                }
            }

            SettingsSection(title = "数据与同步") {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenAegisTransfer)
                        .padding(16.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Aegis JSON 导入 / 导出", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                        Text(
                            text = "与 Aegis 及 FolioKey 桌面端无损互导加密备份",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(onClick = onOpenLanSync)
                        .padding(16.dp),
                ) {
                    Icon(Icons.Outlined.Sync, contentDescription = null, tint = fk.accent)
                    Spacer(modifier = Modifier.width(12.dp))
                    Column(modifier = Modifier.weight(1f)) {
                        Text("局域网同步", fontWeight = FontWeight.Medium, color = fk.textPrimary)
                        Text(
                            text = if (trustedPeerCount > 0) {
                                "已配对 $trustedPeerCount 台电脑 · 点击管理或立即同步"
                            } else {
                                "扫码配对桌面端进行双向加密同步"
                            },
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                    Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    if (showBiometricPasswordDialog) {
        FolioDialog(
            title = "验证当前主密码",
            flagSecureEnabled = settings.flagSecureEnabled,
            onDismissRequest = {
                biometricPasswordInput = ""
                showBiometricPasswordDialog = false
            },
            confirmText = "下一步",
            confirmEnabled = biometricPasswordInput.isNotEmpty() && !isBusy,
            onConfirm = {
                val pwd = biometricPasswordInput
                biometricPasswordInput = ""
                showBiometricPasswordDialog = false
                onEnableBiometric(pwd) {}
            },
        ) {
            OutlinedTextField(
                value = biometricPasswordInput,
                onValueChange = { biometricPasswordInput = it },
                label = { Text("当前主密码") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showChangePasswordDialog) {
        var currentPwd by remember { mutableStateOf("") }
        var newPwd by remember { mutableStateOf("") }
        var confirmPwd by remember { mutableStateOf("") }
        var localErr by remember { mutableStateOf<String?>(null) }

        fun clearChangePasswordFields() {
            currentPwd = ""
            newPwd = ""
            confirmPwd = ""
            localErr = null
        }

        FolioDialog(
            title = "修改主密码",
            flagSecureEnabled = settings.flagSecureEnabled,
            onDismissRequest = {
                clearChangePasswordFields()
                showChangePasswordDialog = false
            },
            confirmText = "确认修改",
            confirmEnabled = !isBusy,
            confirmLoading = isBusy,
            onConfirm = {
                if (currentPwd.isEmpty() || newPwd.isEmpty()) {
                    localErr = "密码不能为空"
                    return@FolioDialog
                }
                if (newPwd != confirmPwd) {
                    localErr = "两次输入的新密码不一致"
                    return@FolioDialog
                }
                val cur = currentPwd
                val next = newPwd
                clearChangePasswordFields()
                onChangeMasterPassword(cur, next) {
                    showChangePasswordDialog = false
                }
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = currentPwd,
                    onValueChange = {
                        currentPwd = it
                        localErr = null
                    },
                    label = { Text("当前主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newPwd,
                    onValueChange = {
                        newPwd = it
                        localErr = null
                    },
                    label = { Text("新主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = confirmPwd,
                    onValueChange = {
                        confirmPwd = it
                        localErr = null
                    },
                    label = { Text("确认新主密码") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!localErr.isNullOrBlank()) {
                    Text(
                        text = localErr.orEmpty(),
                        color = fk.danger,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }
}

@Composable
private fun SettingsSection(
    title: String,
    content: @Composable () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    Column(modifier = Modifier.fillMaxWidth()) {
        Text(
            text = title,
            color = fk.textSecondary,
            style = MaterialTheme.typography.labelLarge,
            modifier = Modifier.padding(horizontal = 4.dp, vertical = 6.dp),
        )
        Surface(
            color = fk.card,
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, fk.border, RoundedCornerShape(16.dp)),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun SettingsSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    enabled: Boolean = true,
    onCheckedChange: (Boolean) -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = enabled) { onCheckedChange(!checked) }
            .padding(16.dp),
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                fontWeight = FontWeight.Medium,
                color = if (enabled) fk.textPrimary else fk.textMuted,
            )
            Text(
                text = subtitle,
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
        )
    }
}
