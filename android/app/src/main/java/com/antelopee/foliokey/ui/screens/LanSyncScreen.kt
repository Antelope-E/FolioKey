package com.antelopee.foliokey.ui.screens

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.Sync
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.antelopee.foliokey.security.TrustedPeerUiModel
import com.antelopee.foliokey.sync.DiscoveredLanDesktop
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioDropdownItem
import com.antelopee.foliokey.ui.components.FolioDropdownMenu
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LanSyncScreen(
    localDeviceName: String,
    trustedPeers: List<TrustedPeerUiModel>,
    discoveredDesktops: List<DiscoveredLanDesktop>,
    isScanning: Boolean,
    syncingPeerIds: Set<String>,
    flagSecureEnabled: Boolean,
    onBack: () -> Unit,
    onStartDiscovery: () -> Unit,
    onStopDiscovery: () -> Unit,
    onRefreshDiscovery: () -> Unit,
    onRenameLocalDevice: (String) -> Unit,
    onScanPairingQr: () -> Unit,
    onSubmitPairingUri: (String) -> Unit,
    onSyncPeer: (peerDeviceId: String, manualHost: String?, manualPort: Int?) -> Unit,
    onRemovePeer: (peerDeviceId: String) -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val clipboardManager = LocalClipboardManager.current

    val latestOnStart by rememberUpdatedState(onStartDiscovery)
    val latestOnStop by rememberUpdatedState(onStopDiscovery)
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_START -> latestOnStart()
                Lifecycle.Event.ON_STOP -> latestOnStop()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        if (lifecycleOwner.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)) {
            latestOnStart()
        }
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            latestOnStop()
        }
    }

    var showRenameDialog by remember { mutableStateOf(false) }
    var renameInput by remember { mutableStateOf("") }
    var showPastePairingDialog by remember { mutableStateOf(false) }
    var pasteInput by remember { mutableStateOf("") }
    var manualSyncPeer by remember { mutableStateOf<TrustedPeerUiModel?>(null) }
    var manualHostInput by remember { mutableStateOf("") }
    var manualPortInput by remember { mutableStateOf("") }
    var manualPortError by remember { mutableStateOf<String?>(null) }
    var pendingUnpairPeer by remember { mutableStateOf<TrustedPeerUiModel?>(null) }
    var selectedUnpairedDesktop by remember { mutableStateOf<DiscoveredLanDesktop?>(null) }

    val unpairedDesktops = remember(discoveredDesktops, trustedPeers) {
        val trustedIds = trustedPeers.mapTo(HashSet(trustedPeers.size * 2)) { it.peerDeviceId }
        discoveredDesktops.filter { it.deviceId !in trustedIds }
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
                title = { Text("局域网同步", fontWeight = FontWeight.SemiBold) },
                actions = {
                    IconButton(onClick = onRefreshDiscovery) {
                        Icon(
                            imageVector = Icons.Outlined.Refresh,
                            contentDescription = "刷新局域网发现",
                            tint = fk.textSecondary,
                        )
                    }
                },
            )
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Subtle live discovery status strip
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 4.dp),
            ) {
                DiscoveryPulseDot(
                    active = isScanning,
                    activeColor = fk.success,
                    idleColor = fk.textMuted,
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = if (isScanning) {
                        "正在寻找同一 Wi-Fi 下的电脑…"
                    } else {
                        "局域网自动发现已暂停"
                    },
                    color = fk.textSecondary,
                    fontSize = 12.5.sp,
                )
            }

            if (trustedPeers.isEmpty()) {
                // Onboarding empty hero: single solid primary blue CTA
                Surface(
                    color = fk.card,
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, fk.border, RoundedCornerShape(16.dp)),
                ) {
                    Column(
                        horizontalAlignment = Alignment.CenterHorizontally,
                        modifier = Modifier.padding(horizontal = 20.dp, vertical = 26.dp),
                    ) {
                        Box(
                            contentAlignment = Alignment.Center,
                            modifier = Modifier
                                .size(52.dp)
                                .clip(RoundedCornerShape(14.dp))
                                .background(fk.accent.copy(alpha = if (fk.isDark) 0.16f else 0.10f)),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.Computer,
                                contentDescription = null,
                                tint = fk.accent,
                                modifier = Modifier.size(26.dp),
                            )
                        }
                        Spacer(modifier = Modifier.height(14.dp))
                        Text(
                            text = "尚未配对电脑端",
                            color = fk.textPrimary,
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "在 Windows FolioKey 桌面端开启「局域网同步」后，扫码即可建立端到端加密双向同步。",
                            color = fk.textSecondary,
                            style = MaterialTheme.typography.bodySmall,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(modifier = Modifier.height(18.dp))
                        Button(
                            onClick = onScanPairingQr,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = fk.accent,
                                contentColor = Color.White,
                            ),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.QrCodeScanner,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp),
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("扫码配对电脑", maxLines = 1, softWrap = false)
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        OutlinedButton(
                            onClick = {
                                pasteInput = ""
                                showPastePairingDialog = true
                            },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, fk.border),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(44.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.ContentPaste,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("粘贴配对口令", maxLines = 1, softWrap = false)
                        }
                    }
                }
            } else {
                // Visual lead: paired desktop cards with clean two-row layout and tonal sync button
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "已配对电脑 (${trustedPeers.size})",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                    trustedPeers.forEach { peer ->
                        val liveMdns = discoveredDesktops.firstOrNull { it.deviceId == peer.peerDeviceId }
                        val isSyncing = peer.peerDeviceId in syncingPeerIds

                        PairedDesktopCard(
                            peer = peer,
                            liveMdns = liveMdns,
                            isSyncing = isSyncing,
                            onSyncNow = { onSyncPeer(peer.peerDeviceId, null, null) },
                            onOpenManualSync = {
                                manualSyncPeer = peer
                                manualHostInput = liveMdns?.host ?: peer.lastHosts.firstOrNull().orEmpty()
                                manualPortInput = (liveMdns?.port ?: peer.lastPort).toString()
                                manualPortError = null
                            },
                            onRequestUnpair = { pendingUnpairPeer = peer },
                        )
                    }
                }
            }

            if (unpairedDesktops.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "附近可配对的电脑 (${unpairedDesktops.size})",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                    Surface(
                        color = fk.card,
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, fk.border, RoundedCornerShape(16.dp)),
                    ) {
                        Column {
                            unpairedDesktops.forEachIndexed { idx, desktop ->
                                if (idx > 0) {
                                    HorizontalDivider(
                                        color = fk.border,
                                        modifier = Modifier.padding(start = 16.dp),
                                    )
                                }
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clickable { selectedUnpairedDesktop = desktop }
                                        .padding(14.dp),
                                ) {
                                    Box(
                                        contentAlignment = Alignment.Center,
                                        modifier = Modifier
                                            .size(34.dp)
                                            .clip(RoundedCornerShape(10.dp))
                                            .background(fk.accent.copy(alpha = if (fk.isDark) 0.16f else 0.10f)),
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Computer,
                                            contentDescription = null,
                                            tint = fk.accent,
                                            modifier = Modifier.size(18.dp),
                                        )
                                    }
                                    Spacer(modifier = Modifier.width(12.dp))
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = desktop.deviceName,
                                            color = fk.textPrimary,
                                            fontWeight = FontWeight.Medium,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        Text(
                                            text = "同一 Wi-Fi 在线 · 点击扫码绑定",
                                            color = fk.textSecondary,
                                            fontSize = 12.sp,
                                        )
                                    }
                                    Text(
                                        text = "配对",
                                        color = fk.accent,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                }
                            }
                        }
                    }
                }
            }

            if (trustedPeers.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "添加新电脑",
                        color = fk.textSecondary,
                        style = MaterialTheme.typography.labelLarge,
                        modifier = Modifier.padding(horizontal = 4.dp),
                    )
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        OutlinedButton(
                            onClick = onScanPairingQr,
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, fk.border),
                            contentPadding = PaddingValues(horizontal = 12.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.QrCodeScanner,
                                contentDescription = null,
                                modifier = Modifier.size(17.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("扫码配对", maxLines = 1, softWrap = false)
                        }

                        OutlinedButton(
                            onClick = {
                                pasteInput = ""
                                showPastePairingDialog = true
                            },
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, fk.border),
                            contentPadding = PaddingValues(horizontal = 12.dp),
                            modifier = Modifier
                                .weight(1f)
                                .height(44.dp),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.ContentPaste,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp),
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("粘贴口令", maxLines = 1, softWrap = false)
                        }
                    }
                }
            }

            // Lightweight clickable local device name row
            Surface(
                color = fk.card,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, fk.border, RoundedCornerShape(14.dp))
                    .clip(RoundedCornerShape(14.dp))
                    .clickable {
                        renameInput = localDeviceName
                        showRenameDialog = true
                    },
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Smartphone,
                        contentDescription = null,
                        tint = fk.textSecondary,
                        modifier = Modifier.size(18.dp),
                    )
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(
                        text = "本机设备名称",
                        color = fk.textSecondary,
                        fontSize = 13.5.sp,
                    )
                    Spacer(modifier = Modifier.width(12.dp))
                    Text(
                        text = localDeviceName.ifBlank { "Android Phone" },
                        color = fk.textPrimary,
                        fontWeight = FontWeight.Medium,
                        fontSize = 13.5.sp,
                        textAlign = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f),
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Icon(
                        imageVector = Icons.Outlined.Edit,
                        contentDescription = "修改设备名称",
                        tint = fk.textMuted,
                        modifier = Modifier.size(15.dp),
                    )
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
        }
    }

    if (showRenameDialog) {
        FolioDialog(
            title = "修改本机设备名称",
            flagSecureEnabled = flagSecureEnabled,
            onDismissRequest = { showRenameDialog = false },
            confirmText = "保存",
            confirmEnabled = renameInput.isNotBlank(),
            onConfirm = {
                onRenameLocalDevice(renameInput)
                showRenameDialog = false
            },
        ) {
            OutlinedTextField(
                value = renameInput,
                onValueChange = { renameInput = it },
                label = { Text("在电脑端显示的设备名") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    if (showPastePairingDialog) {
        FolioDialog(
            title = "粘贴配对口令",
            flagSecureEnabled = flagSecureEnabled,
            onDismissRequest = {
                pasteInput = ""
                showPastePairingDialog = false
            },
            confirmText = "解析配对",
            confirmEnabled = pasteInput.isNotBlank(),
            onConfirm = {
                val trimmed = pasteInput.trim()
                pasteInput = ""
                showPastePairingDialog = false
                onSubmitPairingUri(trimmed)
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "粘贴从电脑端复制的配对口令：",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = pasteInput,
                    onValueChange = { pasteInput = it },
                    label = { Text("输入或粘贴配对口令") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
                TextButton(
                    onClick = {
                        val clip = clipboardManager.getText()?.text
                        if (!clip.isNullOrBlank()) {
                            pasteInput = clip.trim()
                        }
                    },
                    modifier = Modifier.align(Alignment.End),
                ) {
                    Text("从剪贴板填入")
                }
            }
        }
    }

    manualSyncPeer?.let { peer ->
        FolioDialog(
            title = "手动输入地址同步",
            flagSecureEnabled = flagSecureEnabled,
            onDismissRequest = { manualSyncPeer = null },
            confirmText = "开始同步",
            onConfirm = {
                val host = manualHostInput.trim()
                val port = manualPortInput.toIntOrNull()
                if (host.isEmpty()) {
                    manualPortError = "请输入有效的局域网 IP 或主机名"
                    return@FolioDialog
                }
                if (port == null || port !in 1..65535) {
                    manualPortError = "端口号需在 1 到 65535 之间"
                    return@FolioDialog
                }
                manualSyncPeer = null
                onSyncPeer(peer.peerDeviceId, host, port)
            },
        ) {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    text = "未自动发现「${peer.peerDeviceName}」时，可直接输入电脑局域网地址连接：",
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                )
                OutlinedTextField(
                    value = manualHostInput,
                    onValueChange = {
                        manualHostInput = it
                        manualPortError = null
                    },
                    label = { Text("电脑 IP 或主机名") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = manualPortInput,
                    onValueChange = {
                        manualPortInput = it.filter(Char::isDigit)
                        manualPortError = null
                    },
                    label = { Text("同步端口") },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!manualPortError.isNullOrBlank()) {
                    Text(
                        text = manualPortError.orEmpty(),
                        color = fk.danger,
                        style = MaterialTheme.typography.bodySmall,
                    )
                }
            }
        }
    }

    pendingUnpairPeer?.let { peer ->
        FolioDialog(
            title = "解除配对",
            flagSecureEnabled = flagSecureEnabled,
            onDismissRequest = { pendingUnpairPeer = null },
            confirmText = "确认解除",
            confirmDestructive = true,
            onConfirm = {
                onRemovePeer(peer.peerDeviceId)
                pendingUnpairPeer = null
            },
        ) {
            Text(
                text = "确定解除与「${peer.peerDeviceName}」的加密同步绑定吗？不会删除本地账号。",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }

    selectedUnpairedDesktop?.let { desktop ->
        FolioDialog(
            title = desktop.deviceName,
            flagSecureEnabled = flagSecureEnabled,
            onDismissRequest = { selectedUnpairedDesktop = null },
            confirmText = "扫码配对",
            dismissText = "关闭",
            onConfirm = {
                selectedUnpairedDesktop = null
                onScanPairingQr()
            },
        ) {
            Text(
                text = "已在同一 Wi-Fi 发现该电脑。请在电脑端 FolioKey 中点击「添加移动设备」显示配对二维码，然后扫码绑定。",
                color = fk.textSecondary,
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
private fun PairedDesktopCard(
    peer: TrustedPeerUiModel,
    liveMdns: DiscoveredLanDesktop?,
    isSyncing: Boolean,
    onSyncNow: () -> Unit,
    onOpenManualSync: () -> Unit,
    onRequestUnpair: () -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    var menuExpanded by remember { mutableStateOf(false) }

    val syncStatusLabel = remember(peer.lastSyncedAtUnix, isSyncing) {
        if (isSyncing) "正在同步…" else formatRelativeSyncLabel(peer.lastSyncedAtUnix)
    }

    Surface(
        color = fk.card,
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, fk.border, RoundedCornerShape(16.dp)),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 13.dp),
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(36.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(
                        if (liveMdns != null) {
                            fk.accent.copy(alpha = if (fk.isDark) 0.18f else 0.11f)
                        } else {
                            fk.input
                        },
                    ),
            ) {
                Icon(
                    imageVector = Icons.Outlined.Computer,
                    contentDescription = null,
                    tint = if (liveMdns != null) fk.accent else fk.textSecondary,
                    modifier = Modifier.size(19.dp),
                )
            }
            Spacer(modifier = Modifier.width(12.dp))

            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = peer.peerDeviceName,
                    color = fk.textPrimary,
                    fontWeight = FontWeight.SemiBold,
                    fontSize = 15.sp,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Spacer(modifier = Modifier.height(3.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (liveMdns != null) {
                        Box(
                            modifier = Modifier
                                .size(7.dp)
                                .clip(CircleShape)
                                .background(fk.success),
                        )
                        Spacer(modifier = Modifier.width(5.dp))
                        Text(
                            text = "在线 · $syncStatusLabel",
                            color = fk.textSecondary,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    } else {
                        Text(
                            text = syncStatusLabel,
                            color = fk.textMuted,
                            fontSize = 12.sp,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.width(8.dp))

            Surface(
                onClick = onSyncNow,
                enabled = !isSyncing,
                color = fk.accent.copy(alpha = if (fk.isDark) 0.18f else 0.11f),
                shape = RoundedCornerShape(10.dp),
                tonalElevation = 0.dp,
                modifier = Modifier.height(34.dp),
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 12.dp),
                ) {
                    if (isSyncing) {
                        CircularProgressIndicator(
                            strokeWidth = 2.dp,
                            color = fk.accent,
                            modifier = Modifier.size(14.dp),
                        )
                    } else {
                        Text(
                            text = "同步",
                            color = fk.accent,
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                        )
                    }
                }
            }

            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    modifier = Modifier.size(32.dp),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.MoreVert,
                        contentDescription = "更多操作",
                        tint = fk.textMuted,
                        modifier = Modifier.size(18.dp),
                    )
                }
                FolioDropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false },
                ) {
                    FolioDropdownItem(
                        text = "手动输入地址同步",
                        icon = Icons.Outlined.Sync,
                        onClick = {
                            menuExpanded = false
                            onOpenManualSync()
                        },
                    )
                    FolioDropdownItem(
                        text = "解除配对",
                        icon = Icons.Outlined.LinkOff,
                        textColor = fk.danger,
                        iconTint = fk.danger,
                        onClick = {
                            menuExpanded = false
                            onRequestUnpair()
                        },
                    )
                }
            }
        }
    }
}

private fun formatRelativeSyncLabel(lastSyncedAtUnix: Long?): String {
    if (lastSyncedAtUnix == null || lastSyncedAtUnix <= 0L) return "尚未同步"
    val nowSec = (System.currentTimeMillis() / 1_000L).coerceAtLeast(0L)
    val diffSec = (nowSec - lastSyncedAtUnix).coerceAtLeast(0L)
    return when {
        diffSec < 60L -> "刚刚同步"
        diffSec < 3_600L -> "${diffSec / 60L} 分钟前同步"
        diffSec < 86_400L -> "${diffSec / 3_600L} 小时前同步"
        else -> {
            val fmt = SimpleDateFormat("MM-dd HH:mm", Locale.getDefault())
            "上次同步 ${fmt.format(Date(lastSyncedAtUnix * 1_000L))}"
        }
    }
}

@Composable
private fun DiscoveryPulseDot(
    active: Boolean,
    activeColor: Color,
    idleColor: Color,
) {
    val transition = rememberInfiniteTransition(label = "lanPulse")
    val pulseAlpha by transition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 900),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulseAlpha",
    )
    Box(
        modifier = Modifier
            .size(8.dp)
            .clip(CircleShape)
            .background(if (active) activeColor else idleColor)
            .graphicsLayer {
                alpha = if (active) pulseAlpha else 1f
            },
    )
}
