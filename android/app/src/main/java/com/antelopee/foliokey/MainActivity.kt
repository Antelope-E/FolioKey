package com.antelopee.foliokey

import android.Manifest
import android.content.ActivityNotFoundException
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.antelopee.foliokey.ffi.FfiFolderNode
import com.antelopee.foliokey.ffi.FfiVaultEntry
import com.antelopee.foliokey.ui.components.FolioDialog
import com.antelopee.foliokey.ui.components.FolioToastOverlay
import com.antelopee.foliokey.ui.dialogs.QrExportDialog
import com.antelopee.foliokey.ui.screens.LanSyncScreen
import com.antelopee.foliokey.ui.screens.LockScreen
import com.antelopee.foliokey.ui.screens.MainVaultScreen
import com.antelopee.foliokey.ui.screens.OnboardingScreen
import com.antelopee.foliokey.ui.screens.QrScanMode
import com.antelopee.foliokey.ui.screens.QrScannerScreen
import com.antelopee.foliokey.ui.screens.SettingsScreen
import com.antelopee.foliokey.ui.sheets.AegisTransferSheet
import com.antelopee.foliokey.ui.sheets.EntryEditorSheet
import com.antelopee.foliokey.ui.theme.FolioKeyTheme
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import com.antelopee.foliokey.ui.theme.isThemeDark
import com.antelopee.foliokey.update.UpdateChecker
import com.antelopee.foliokey.viewmodel.LockState
import com.antelopee.foliokey.viewmodel.PendingPickerKind
import com.antelopee.foliokey.viewmodel.VaultFilter
import com.antelopee.foliokey.viewmodel.VaultViewModel

class MainActivity : FragmentActivity() {

    private val viewModel: VaultViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        setContent {
            val uiState by viewModel.uiState.collectAsStateWithLifecycle()
            val darkTheme = isThemeDark(uiState.settings.themeMode)

            LaunchedEffect(uiState.settings.flagSecureEnabled) {
                if (uiState.settings.flagSecureEnabled) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
            }

            LaunchedEffect(darkTheme) {
                val style = if (darkTheme) {
                    SystemBarStyle.dark(Color.TRANSPARENT)
                } else {
                    SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
                }
                enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
            }

            FolioKeyTheme(themeMode = uiState.settings.themeMode) {
                FolioKeyAppRoot(
                    activity = this@MainActivity,
                    viewModel = viewModel,
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        viewModel.onAppForegrounded()
    }

    override fun onStop() {
        viewModel.onAppBackgrounded()
        super.onStop()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            viewModel.onWindowFocused()
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        viewModel.onUserInteraction()
    }
}

private object AppRoutes {
    const val MAIN = "main"
    const val SETTINGS = "settings"
    const val LAN_SYNC = "lan_sync"
    const val QR_ADD = "qr_add"
    const val QR_PAIR = "qr_pair"
}

@Composable
private fun FolioKeyAppRoot(
    activity: FragmentActivity,
    viewModel: VaultViewModel,
) {
    val uiState by viewModel.uiState.collectAsStateWithLifecycle()
    val fk = LocalFolioKeyColors.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var routeStackRaw by rememberSaveable { mutableStateOf(AppRoutes.MAIN) }
    val routeStack = routeStackRaw.split(',').filter { it.isNotEmpty() }.ifEmpty { listOf(AppRoutes.MAIN) }
    val currentRoute = routeStack.last()

    fun pushRoute(route: String) {
        if (routeStack.lastOrNull() != route) {
            routeStackRaw = (routeStack + route).joinToString(",")
        }
    }

    fun popRoute() {
        if (routeStack.size > 1) {
            routeStackRaw = routeStack.dropLast(1).joinToString(",")
        }
    }

    fun resetToMain() {
        routeStackRaw = AppRoutes.MAIN
    }

    var showAegisTransfer by rememberSaveable { mutableStateOf(false) }
    val editingEntry = remember(uiState.editingEntryUuid, uiState.entries) {
        val targetUuid = uiState.editingEntryUuid ?: return@remember null
        uiState.entries.firstOrNull { it.uuid == targetUuid }
    }
    var qrResetNonce by remember { mutableIntStateOf(0) }

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(activity, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var cameraPermissionRequested by rememberSaveable { mutableStateOf(false) }

    DisposableEffect(lifecycleOwner, activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                hasCameraPermission = ContextCompat.checkSelfPermission(
                    activity,
                    Manifest.permission.CAMERA,
                ) == PackageManager.PERMISSION_GRANTED
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    fun handleUriResult(rawText: String, fromScanner: Boolean) {
        viewModel.routeScannedOrPastedUri(
            rawText = rawText,
            onOpenOtpEditor = {
                if (currentRoute == AppRoutes.QR_ADD || currentRoute == AppRoutes.QR_PAIR) {
                    popRoute()
                }
                viewModel.openNewEntryEditor(clearPrefill = false)
            },
            onPairingReady = {
                if (currentRoute == AppRoutes.QR_ADD || currentRoute == AppRoutes.QR_PAIR) {
                    popRoute()
                }
            },
            onRejected = { msg ->
                viewModel.showToastMessage(msg, isError = true)
                if (fromScanner) {
                    qrResetNonce++
                }
            },
        )
    }

    fun handleGalleryQrUri(uri: Uri?) {
        viewModel.decodeQrFromGalleryUri(
            uri = uri,
            onOpenOtpEditor = {
                if (currentRoute == AppRoutes.QR_ADD || currentRoute == AppRoutes.QR_PAIR) {
                    popRoute()
                }
                viewModel.openNewEntryEditor(clearPrefill = false)
            },
            onPairingReady = {
                if (currentRoute == AppRoutes.QR_ADD || currentRoute == AppRoutes.QR_PAIR) {
                    popRoute()
                }
            },
            onError = { msg ->
                viewModel.showToastMessage(msg, isError = true)
                qrResetNonce++
            },
        )
    }

    // Top-level hoisted permission, gallery & SAF launchers (never conditionally mounted).
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
    }

    val pickQrMediaLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia(),
    ) { uri: Uri? ->
        handleGalleryQrUri(uri)
    }

    val openImageDocLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        handleGalleryQrUri(uri)
    }

    val openDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri: Uri? ->
        viewModel.onImportFilePicked(uri)
    }

    val getContentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.GetContent(),
    ) { uri: Uri? ->
        viewModel.onImportFilePicked(uri)
    }

    val createDocumentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri: Uri? ->
        viewModel.onExportTargetPicked(uri) {
            showAegisTransfer = false
        }
    }

    fun requestCameraPermission() {
        cameraPermissionRequested = true
        viewModel.armExternalExemption()
        try {
            cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
        } catch (_: Throwable) {
            viewModel.showToastMessage("无法发起相机权限请求，请在系统设置中开启", isError = true)
        }
    }

    fun openAppPermissionSettings() {
        viewModel.armExternalExemption()
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", activity.packageName, null),
        )
        runCatching { activity.startActivity(intent) }.onFailure {
            viewModel.showToastMessage("无法打开系统应用设置", isError = true)
        }
    }

    fun launchGalleryQrPicker() {
        viewModel.armExternalExemption()
        try {
            pickQrMediaLauncher.launch(
                PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly),
            )
        } catch (_: ActivityNotFoundException) {
            try {
                openImageDocLauncher.launch(arrayOf("image/*"))
            } catch (_: Throwable) {
                viewModel.showToastMessage("系统未安装可用的相册或图片选择器", isError = true)
            }
        } catch (_: SecurityException) {
            try {
                openImageDocLauncher.launch(arrayOf("image/*"))
            } catch (_: Throwable) {
                viewModel.showToastMessage("系统拒绝访问图片选择器权限", isError = true)
            }
        }
    }

    LaunchedEffect(currentRoute, hasCameraPermission) {
        val isScanner = currentRoute == AppRoutes.QR_ADD || currentRoute == AppRoutes.QR_PAIR
        if (isScanner && !hasCameraPermission && !cameraPermissionRequested) {
            requestCameraPermission()
        }
    }

    fun launchImportPicker(kind: PendingPickerKind) {
        viewModel.prepareImportPicker(kind)
        try {
            openDocumentLauncher.launch(arrayOf("*/*"))
        } catch (_: ActivityNotFoundException) {
            try {
                getContentLauncher.launch("*/*")
            } catch (_: ActivityNotFoundException) {
                viewModel.onExternalPickerLaunchFailed("系统未安装可用的文件选择器")
            } catch (_: SecurityException) {
                viewModel.onExternalPickerLaunchFailed("系统拒绝打开文件选择器权限")
            }
        } catch (_: SecurityException) {
            try {
                getContentLauncher.launch("*/*")
            } catch (_: ActivityNotFoundException) {
                viewModel.onExternalPickerLaunchFailed("系统未安装可用的文件选择器")
            } catch (_: SecurityException) {
                viewModel.onExternalPickerLaunchFailed("系统拒绝打开文件选择器权限")
            }
        }
    }

    fun launchExportPicker(exportPassword: String, suggestedFileName: String) {
        viewModel.prepareExportPicker(exportPassword)
        try {
            createDocumentLauncher.launch(suggestedFileName)
        } catch (_: ActivityNotFoundException) {
            viewModel.onExternalPickerLaunchFailed("系统未安装可用的文件保存器")
        } catch (_: SecurityException) {
            viewModel.onExternalPickerLaunchFailed("系统拒绝访问文件保存器权限")
        }
    }

    LaunchedEffect(uiState.lockState) {
        if (uiState.lockState != LockState.UNLOCKED) {
            resetToMain()
            showAegisTransfer = false
            viewModel.closeEntryEditor()
            viewModel.clearWorkspaceImportSummary()
            viewModel.dismissPendingPairing()
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        when (uiState.lockState) {
            LockState.LOADING -> {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .fillMaxSize()
                        .background(fk.canvas),
                ) {
                    CircularProgressIndicator(color = fk.accent)
                }
            }

            LockState.ONBOARDING -> {
                OnboardingScreen(
                    biometricAvailable = uiState.biometricAvailable,
                    isBusy = uiState.isBusy,
                    isImportingAegis = uiState.isImportingAegis,
                    authError = uiState.authError,
                    aegisImportError = uiState.aegisImportError,
                    selectedFileName = uiState.onboardingAegisFileName,
                    isAegisEncrypted = uiState.onboardingAegisEncrypted,
                    isAegisLoaded = uiState.onboardingAegisLoaded,
                    onPickAegisFile = { launchImportPicker(PendingPickerKind.ONBOARDING_AEGIS_IMPORT) },
                    onClearAegisFile = viewModel::wipeOnboardingImportBuffer,
                    onClearError = viewModel::clearAuthError,
                    onClearImportError = viewModel::clearAegisImportError,
                    onCreateVault = { pwd, enableBio ->
                        viewModel.createNewVault(activity, pwd, enableBio)
                    },
                    onImportAegisVault = { masterPwd, aegisPwd, enableBio ->
                        viewModel.createVaultWithAegisImport(activity, masterPwd, aegisPwd, enableBio)
                    },
                )
            }

            LockState.LOCKED -> {
                LockScreen(
                    quickUnlockReady = uiState.quickUnlockReady,
                    isBusy = uiState.isBusy,
                    authError = uiState.authError,
                    pendingSyncMetaRebuildPrompt = uiState.pendingSyncMetaRebuildPrompt,
                    flagSecureEnabled = uiState.settings.flagSecureEnabled,
                    onClearError = viewModel::clearAuthError,
                    onUnlockWithPassword = viewModel::unlockWithPassword,
                    onTriggerBiometric = { viewModel.unlockWithBiometric(activity) },
                    onConfirmRebuildSyncMeta = viewModel::confirmRebuildSyncMetaAndUnlock,
                    onDismissRebuildSyncMeta = viewModel::dismissSyncMetaRebuildPrompt,
                )
            }

            LockState.UNLOCKED -> {
                BackHandler(enabled = routeStack.size > 1) {
                    popRoute()
                }

                when (currentRoute) {
                    AppRoutes.SETTINGS -> {
                        SettingsScreen(
                            settings = uiState.settings,
                            biometricAvailable = uiState.biometricAvailable,
                            trustedPeerCount = uiState.trustedPeers.size,
                            isBusy = uiState.isBusy,
                            updateCheckState = uiState.updateCheckState,
                            crashLogSizeBytes = uiState.crashLogSizeBytes,
                            onBack = { popRoute() },
                            onSetThemeMode = viewModel::setThemeMode,
                            onSetGridColumns = viewModel::setGridColumns,
                            onSetCardDensity = viewModel::setCardDensity,
                            onSetTapBehavior = viewModel::setTapBehavior,
                            onSetHideCodesByDefault = viewModel::setHideCodesByDefault,
                            onSetNextOtpMode = viewModel::setNextOtpMode,
                            onSetClipboardClearSecs = viewModel::setClipboardClearSecs,
                            onSetAutoLockMinutes = viewModel::setAutoLockMinutes,
                            onSetFlagSecureEnabled = viewModel::setFlagSecureEnabled,
                            onEnableBiometric = { pwd, done ->
                                viewModel.enableBiometricQuickUnlock(activity, pwd, done)
                            },
                            onDisableBiometric = viewModel::disableBiometricQuickUnlock,
                            onChangeMasterPassword = { currentPwd, newPwd, onDone ->
                                viewModel.changeMasterPassword(activity, currentPwd, newPwd, onDone)
                            },
                            onOpenAegisTransfer = {
                                viewModel.clearFocus()
                                showAegisTransfer = true
                            },
                            onOpenLanSync = {
                                viewModel.clearFocus()
                                pushRoute(AppRoutes.LAN_SYNC)
                            },
                            onCheckForUpdates = viewModel::checkForUpdatesManually,
                            onSetAutoCheckUpdates = viewModel::setAutoCheckUpdates,
                            onRefreshCrashLog = viewModel::refreshCrashLogStatus,
                            onLoadCrashLog = viewModel::loadCrashLogSnapshot,
                            onClearCrashLog = viewModel::clearCrashLog,
                            onCopyPlainText = viewModel::copyPlainText,
                            onOpenExternalUrl = { url ->
                                if (!UpdateChecker.isAllowedGitHubUrl(url)) {
                                    viewModel.showToastMessage("链接无效", isError = true)
                                } else {
                                    viewModel.armExternalExemption(durationMs = 30_000L)
                                    val launched = UpdateChecker.openAllowedUrl(activity, url)
                                    if (!launched) {
                                        viewModel.clearExternalExemption()
                                        viewModel.showToastMessage("无法打开浏览器", isError = true)
                                    }
                                }
                            },
                        )
                    }

                    AppRoutes.LAN_SYNC -> {
                        LanSyncScreen(
                            localDeviceName = uiState.settings.localDeviceName,
                            trustedPeers = uiState.trustedPeers,
                            discoveredDesktops = uiState.discoveredDesktops,
                            isScanning = uiState.isLanScanning,
                            syncingPeerIds = uiState.syncingPeerIds,
                            flagSecureEnabled = uiState.settings.flagSecureEnabled,
                            onBack = { popRoute() },
                            onStartDiscovery = viewModel::startLanDiscovery,
                            onStopDiscovery = viewModel::stopLanDiscovery,
                            onRefreshDiscovery = viewModel::refreshLanDiscovery,
                            onRenameLocalDevice = viewModel::updateLocalDeviceName,
                            onScanPairingQr = {
                                qrResetNonce = 0
                                pushRoute(AppRoutes.QR_PAIR)
                            },
                            onSubmitPairingUri = { uriText ->
                                handleUriResult(uriText, fromScanner = false)
                            },
                            onSyncPeer = viewModel::syncWithPeer,
                            onRemovePeer = viewModel::removeTrustedPeer,
                        )
                    }

                    AppRoutes.QR_ADD, AppRoutes.QR_PAIR -> {
                        val scanMode = if (currentRoute == AppRoutes.QR_PAIR) {
                            QrScanMode.PAIR_DESKTOP
                        } else {
                            QrScanMode.ADD_ACCOUNT
                        }
                        val canRequest = !cameraPermissionRequested ||
                            ActivityCompat.shouldShowRequestPermissionRationale(
                                activity,
                                Manifest.permission.CAMERA,
                            )
                        QrScannerScreen(
                            mode = scanMode,
                            hasCameraPermission = hasCameraPermission,
                            canRequestPermission = canRequest,
                            resetNonce = qrResetNonce,
                            onBack = { popRoute() },
                            onRequestCameraPermission = ::requestCameraPermission,
                            onOpenAppSettings = ::openAppPermissionSettings,
                            onPickImageFromGallery = ::launchGalleryQrPicker,
                            onQrDecoded = { rawText ->
                                handleUriResult(rawText, fromScanner = true)
                            },
                        )
                    }

                    else -> {
                        MainVaultScreen(
                            uiState = uiState,
                            onSelectFilter = viewModel::setFilter,
                            onSearchQueryChange = viewModel::setSearchQuery,
                            onSetGridColumns = viewModel::setGridColumns,
                            onSetCardDensity = viewModel::setCardDensity,
                            onToggleGlobalMask = viewModel::toggleGlobalMask,
                            onCardClick = viewModel::onCardClicked,
                            onClearFocus = viewModel::clearFocus,
                            onDismissToast = viewModel::dismissToast,
                            onToggleCardReveal = viewModel::toggleCardReveal,
                            onCopyCode = viewModel::copyOtpCode,
                            onToggleFavorite = viewModel::toggleFavorite,
                            onIncrementHotp = viewModel::incrementHotp,
                            onSwapVisibleEntries = viewModel::swapVisibleEntriesInMemory,
                            onCommitEntryOrder = viewModel::commitEntryOrder,
                            onDiscardEntryOrder = viewModel::discardPendingEntryOrder,
                            onCommitSiblingFolderOrder = viewModel::commitSiblingFolderOrder,
                            onAddEntry = {
                                viewModel.openNewEntryEditor(clearPrefill = true)
                            },
                            onOpenQrScannerForAdd = {
                                viewModel.clearFocus()
                                qrResetNonce = 0
                                pushRoute(AppRoutes.QR_ADD)
                            },
                            onSubmitPastedUri = { uriText ->
                                handleUriResult(uriText, fromScanner = false)
                            },
                            onEditEntry = { entry ->
                                viewModel.openEditEntryEditor(entry.uuid)
                            },
                            onExportEntryQr = viewModel::openEntryQr,
                            onDeleteEntry = viewModel::deleteEntry,
                            onRenameFolder = viewModel::renameFolder,
                            onDeleteFolder = viewModel::deleteFolder,
                            onOpenLanSync = {
                                viewModel.clearFocus()
                                pushRoute(AppRoutes.LAN_SYNC)
                            },
                            onOpenAegisTransfer = {
                                viewModel.clearFocus()
                                showAegisTransfer = true
                            },
                            onOpenSettings = {
                                viewModel.clearFocus()
                                pushRoute(AppRoutes.SETTINGS)
                            },
                            onLockVault = { viewModel.lockVault(silent = false) },
                        )
                    }
                }

                if (uiState.showEditorSheet) {
                    val suggestedFolders = remember(uiState.folderTree) {
                        collectFolderPaths(uiState.folderTree?.roots.orEmpty())
                    }
                    val defaultFolder = (uiState.activeFilter as? VaultFilter.Folder)?.path
                    EntryEditorSheet(
                        editingEntry = editingEntry,
                        initialPrefill = uiState.prefillEntryInput,
                        suggestedFolders = suggestedFolders,
                        defaultFolder = defaultFolder,
                        flagSecureEnabled = uiState.settings.flagSecureEnabled,
                        isBusy = uiState.isBusy,
                        onParseOtpauthUri = viewModel::parseOtpauthPreview,
                        onSave = { uuid, input ->
                            viewModel.saveEntry(uuid, input) {
                                viewModel.closeEntryEditor()
                            }
                        },
                        onDismiss = {
                            viewModel.closeEntryEditor()
                        },
                    )
                }

                if (showAegisTransfer) {
                    AegisTransferSheet(
                        flagSecureEnabled = uiState.settings.flagSecureEnabled,
                        isBusy = uiState.isBusy,
                        isImportingAegis = uiState.isImportingAegis,
                        aegisImportError = uiState.aegisImportError,
                        importFileName = uiState.workspaceAegisFileName,
                        importEncrypted = uiState.workspaceAegisEncrypted,
                        importLoaded = uiState.workspaceAegisLoaded,
                        importSummary = uiState.workspaceImportSummary,
                        onPickImportFile = { launchImportPicker(PendingPickerKind.WORKSPACE_AEGIS_IMPORT) },
                        onClearImportBuffer = viewModel::wipeWorkspaceImportBuffer,
                        onClearImportError = viewModel::clearAegisImportError,
                        onRunImport = { importPwd, overwrite ->
                            viewModel.runWorkspaceAegisImport(importPwd, overwrite) {
                                viewModel.clearWorkspaceImportSummary()
                                showAegisTransfer = false
                            }
                        },
                        onStartExport = ::launchExportPicker,
                        onDismiss = {
                            viewModel.clearAegisImportError()
                            viewModel.wipeWorkspaceImportBuffer()
                            viewModel.clearWorkspaceImportSummary()
                            showAegisTransfer = false
                        },
                    )
                }

                uiState.activeQrExport?.let { qrState ->
                    QrExportDialog(
                        state = qrState,
                        flagSecureEnabled = uiState.settings.flagSecureEnabled,
                        onDismiss = viewModel::closeEntryQr,
                    )
                }

                uiState.pendingPairing?.let { pending ->
                    val info = pending.info
                    val endpointPreview = info.hosts.firstOrNull()?.let { "$it:${info.port}" } ?: "端口 ${info.port}"
                    FolioDialog(
                        title = "确认配对电脑",
                        flagSecureEnabled = uiState.settings.flagSecureEnabled,
                        dismissOnBackPress = !uiState.isPairing,
                        dismissOnClickOutside = !uiState.isPairing,
                        onDismissRequest = {
                            if (!uiState.isPairing) {
                                viewModel.dismissPendingPairing()
                            }
                        },
                        confirmText = "确认配对并同步",
                        confirmLoading = uiState.isPairing,
                        confirmLoadingText = "正在配对…",
                        onConfirm = {
                            viewModel.confirmPendingPairing {
                                if (currentRoute != AppRoutes.LAN_SYNC) {
                                    pushRoute(AppRoutes.LAN_SYNC)
                                }
                            }
                        },
                        dismissEnabled = !uiState.isPairing,
                    ) {
                        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = info.serverDeviceName.ifBlank { "FolioKey 桌面端" },
                                color = fk.textPrimary,
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.titleMedium,
                            )
                            Text(
                                text = "同步地址：$endpointPreview",
                                color = fk.textSecondary,
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text(
                                text = "确认后将建立端到端加密信任，并立即完成首次双向同步。",
                                color = fk.textSecondary,
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    }
                }
            }
        }

        FolioToastOverlay(
            toast = uiState.toastPill,
            modifier = Modifier.align(Alignment.TopCenter),
        )
    }
}

private const val MAX_FOLDER_TRAVERSAL_DEPTH = 16

private fun collectFolderPaths(nodes: List<FfiFolderNode>): List<String> {
    if (nodes.isEmpty()) return emptyList()
    val out = mutableListOf<String>()
    val stack = ArrayDeque<Pair<FfiFolderNode, Int>>()
    for (i in nodes.lastIndex downTo 0) {
        stack.addLast(nodes[i] to 0)
    }
    while (stack.isNotEmpty()) {
        val (node, depth) = stack.removeLast()
        out.add(node.fullPath)
        if (depth < MAX_FOLDER_TRAVERSAL_DEPTH && node.children.isNotEmpty()) {
            val nextDepth = depth + 1
            for (i in node.children.lastIndex downTo 0) {
                stack.addLast(node.children[i] to nextDepth)
            }
        }
    }
    return out
}
