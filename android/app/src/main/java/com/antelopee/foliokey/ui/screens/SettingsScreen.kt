package com.antelopee.foliokey.ui.screens

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.ChevronRight
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.CircularProgressIndicator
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
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.antelopee.foliokey.BuildConfig
import com.antelopee.foliokey.data.AppSettings
import com.antelopee.foliokey.data.CardDensity
import com.antelopee.foliokey.data.NextOtpMode
import com.antelopee.foliokey.data.TapBehavior
import com.antelopee.foliokey.data.ThemeMode
import com.antelopee.foliokey.security.CrashLogHandler
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioSegmentedControl
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.update.UpdateChecker
import com.antelopee.foliokey.update.UpdateUiState

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun SettingsScreen(
    settings: AppSettings,
    biometricAvailable: Boolean,
    trustedPeerCount: Int,
    isBusy: Boolean,
    updateCheckState: UpdateUiState,
    crashLogSizeBytes: Long,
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
    onCheckForUpdates: (onUpdateFound: () -> Unit) -> Unit,
    onSetAutoCheckUpdates: (Boolean) -> Unit,
    onRefreshCrashLog: () -> Unit,
    onLoadCrashLog: suspend () -> CrashLogHandler.CrashLogSnapshot,
    onClearCrashLog: (onCleared: () -> Unit) -> Unit,
    onCopyPlainText: (label: String, text: String, successToast: String) -> Unit,
    onOpenExternalUrl: (String) -> Unit,
) {
    val fk = LocalFolioKeyColors.current

    var showChangePasswordDialog by remember { mutableStateOf(false) }
    var showBiometricPasswordDialog by remember { mutableStateOf(false) }
    var biometricPasswordInput by remember { mutableStateOf("") }
    var showUpdateDialog by remember { mutableStateOf(false) }
    var showCrashLogDialog by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        onRefreshCrashLog()
    }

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

            SettingsSection(title = "关于与更新") {
                val isCheckingUpdate = updateCheckState is UpdateUiState.Checking
                val availableUpdate = updateCheckState as? UpdateUiState.UpdateAvailable
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable(enabled = !isCheckingUpdate) {
                            if (availableUpdate != null) {
                                showUpdateDialog = true
                            } else {
                                onCheckForUpdates { showUpdateDialog = true }
                            }
                        }
                        .padding(16.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "检查更新",
                            fontWeight = FontWeight.Medium,
                            color = fk.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "GitHub Releases",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        if (updateCheckState is UpdateUiState.Error) {
                            Spacer(modifier = Modifier.height(2.dp))
                            Text(
                                text = updateCheckState.message,
                                color = fk.danger,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    when {
                        isCheckingUpdate -> {
                            CircularProgressIndicator(
                                strokeWidth = 2.dp,
                                color = fk.accent,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "检查中…",
                                color = fk.textSecondary,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                            )
                        }

                        availableUpdate != null -> {
                            Box(
                                modifier = Modifier
                                    .size(7.dp)
                                    .clip(CircleShape)
                                    .background(fk.accent),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "发现 v${availableUpdate.release.version}",
                                color = fk.accent,
                                fontWeight = FontWeight.Medium,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                            )
                            Spacer(modifier = Modifier.width(2.dp))
                            Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                        }

                        else -> {
                            Text(
                                text = "v${BuildConfig.VERSION_NAME}",
                                color = fk.textSecondary,
                                style = MaterialTheme.typography.bodySmall,
                                maxLines = 1,
                            )
                            Spacer(modifier = Modifier.width(2.dp))
                            Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                        }
                    }
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                SettingsSwitchRow(
                    title = "启动时自动检查更新",
                    subtitle = "每天最多检查一次",
                    checked = settings.autoCheckUpdates,
                    onCheckedChange = onSetAutoCheckUpdates,
                )
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { showCrashLogDialog = true }
                        .padding(16.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "崩溃日志",
                            fontWeight = FontWeight.Medium,
                            color = fk.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = "查看或清除异常记录",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(
                        text = if (crashLogSizeBytes <= 0L) {
                            "无记录"
                        } else {
                            UpdateChecker.formatByteSize(crashLogSizeBytes)
                        },
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                    )
                    Spacer(modifier = Modifier.width(2.dp))
                    Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .combinedClickable(
                            onClick = { onOpenExternalUrl(UpdateChecker.REPO_HOME_URL) },
                            onLongClick = {
                                onCopyPlainText(
                                    "FolioKey Repository",
                                    UpdateChecker.REPO_HOME_URL,
                                    "已复制链接",
                                )
                            },
                        )
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "项目主页",
                            fontWeight = FontWeight.Medium,
                            color = fk.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Text(
                            text = UpdateChecker.REPO_DISPLAY_URL,
                            color = fk.accent,
                            style = MaterialTheme.typography.bodySmall,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    IconButton(
                        onClick = {
                            onCopyPlainText(
                                "FolioKey Repository",
                                UpdateChecker.REPO_HOME_URL,
                                "已复制链接",
                            )
                        },
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ContentCopy,
                            contentDescription = "复制链接",
                            tint = fk.textSecondary,
                            modifier = Modifier.size(18.dp),
                        )
                    }
                    Icon(Icons.Outlined.ChevronRight, contentDescription = null, tint = fk.textMuted)
                }
                HorizontalDivider(color = fk.border, modifier = Modifier.padding(start = 16.dp))
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                ) {
                    Text(
                        text = "开源协议",
                        fontWeight = FontWeight.Medium,
                        color = fk.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = "GPL-3.0-only",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.bodySmall,
                        maxLines = 1,
                    )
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

    val availableUpdateState = updateCheckState as? UpdateUiState.UpdateAvailable
    if (showUpdateDialog && availableUpdateState != null) {
        val release = availableUpdateState.release
        val metaParts = listOfNotNull(
            release.publishedDate,
            release.apkSizeBytes?.let { UpdateChecker.formatByteSize(it) },
        )
        val subtitleText = if (metaParts.isNotEmpty()) {
            metaParts.joinToString(" · ")
        } else {
            "当前 v${availableUpdateState.currentVersion}"
        }
        FolioDialog(
            title = "发现新版本 v${release.version}",
            subtitle = subtitleText,
            flagSecureEnabled = settings.flagSecureEnabled,
            onDismissRequest = { showUpdateDialog = false },
            dismissText = "稍后再说",
            confirmText = "前往 GitHub 下载",
            onConfirm = {
                showUpdateDialog = false
                onOpenExternalUrl(release.apkDownloadUrl ?: release.htmlUrl)
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (release.releaseNotes.isNotBlank()) {
                    Surface(
                        color = fk.input,
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 220.dp),
                    ) {
                        Text(
                            text = release.releaseNotes,
                            color = fk.textPrimary,
                            fontSize = 12.5.sp,
                            lineHeight = 18.sp,
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                                .padding(12.dp),
                        )
                    }
                }
                Surface(
                    color = fk.input,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Column(
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                        modifier = Modifier.padding(12.dp),
                    ) {
                        if (release.apkSha256 != null) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    text = "SHA-256",
                                    color = fk.textSecondary,
                                    style = MaterialTheme.typography.labelSmall,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    onClick = {
                                        onCopyPlainText(
                                            "FolioKey APK SHA-256",
                                            release.apkSha256,
                                            "已复制 SHA-256",
                                        )
                                    },
                                ) {
                                    Text("复制", color = fk.accent, fontSize = 12.sp)
                                }
                            }
                            Text(
                                text = release.apkSha256,
                                color = fk.textPrimary,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                lineHeight = 15.sp,
                            )
                        } else {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(4.dp),
                            ) {
                                Text(
                                    text = "SHA-256：见",
                                    color = fk.textSecondary,
                                    fontSize = 12.sp,
                                )
                                if (release.checksumsUrl != null) {
                                    Text(
                                        text = "SHA256SUMS.txt",
                                        color = fk.accent,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.Medium,
                                        modifier = Modifier.clickable {
                                            onOpenExternalUrl(release.checksumsUrl)
                                        },
                                    )
                                } else {
                                    Text(
                                        text = "SHA256SUMS.txt",
                                        color = fk.textSecondary,
                                        fontSize = 12.sp,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showCrashLogDialog) {
        var loadingLog by remember { mutableStateOf(true) }
        var logSnapshot by remember {
            mutableStateOf(CrashLogHandler.CrashLogSnapshot(exists = false, sizeBytes = 0L, content = ""))
        }

        LaunchedEffect(showCrashLogDialog) {
            loadingLog = true
            logSnapshot = onLoadCrashLog()
            loadingLog = false
        }

        FolioDialog(
            title = "崩溃日志",
            subtitle = if (logSnapshot.exists) {
                UpdateChecker.formatByteSize(logSnapshot.sizeBytes)
            } else {
                "无记录"
            },
            flagSecureEnabled = settings.flagSecureEnabled,
            onDismissRequest = { showCrashLogDialog = false },
            customActions = {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp, Alignment.End),
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    TextButton(
                        enabled = !loadingLog && logSnapshot.exists,
                        onClick = {
                            onClearCrashLog {
                                logSnapshot = CrashLogHandler.CrashLogSnapshot(
                                    exists = false,
                                    sizeBytes = 0L,
                                    content = "",
                                )
                            }
                        },
                    ) {
                        Text(
                            text = "清空",
                            color = if (!loadingLog && logSnapshot.exists) fk.danger else fk.textMuted,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    TextButton(
                        enabled = !loadingLog && logSnapshot.content.isNotBlank(),
                        onClick = {
                            onCopyPlainText(
                                "FolioKey Crash Log",
                                logSnapshot.content,
                                "已复制崩溃日志",
                            )
                        },
                    ) {
                        Text(
                            text = "复制",
                            color = if (!loadingLog && logSnapshot.content.isNotBlank()) fk.accent else fk.textMuted,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    Spacer(modifier = Modifier.weight(1f))
                    TextButton(onClick = { showCrashLogDialog = false }) {
                        Text("关闭", color = fk.textPrimary, fontWeight = FontWeight.Medium)
                    }
                }
            },
        ) {
            Surface(
                color = fk.input,
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 100.dp, max = 300.dp),
            ) {
                when {
                    loadingLog -> {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(100.dp),
                        ) {
                            CircularProgressIndicator(
                                strokeWidth = 2.dp,
                                color = fk.accent,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    }

                    !logSnapshot.exists || logSnapshot.content.isBlank() -> {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(100.dp)
                                .padding(16.dp),
                        ) {
                            Text(
                                text = "暂无异常记录",
                                color = fk.textMuted,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }

                    else -> {
                        Text(
                            text = logSnapshot.content,
                            color = fk.textPrimary,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.5.sp,
                            lineHeight = 14.5.sp,
                            modifier = Modifier
                                .fillMaxWidth()
                                .verticalScroll(rememberScrollState())
                                .padding(12.dp),
                        )
                    }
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
