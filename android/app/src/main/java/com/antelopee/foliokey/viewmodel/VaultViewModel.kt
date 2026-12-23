package com.antelopee.foliokey.viewmodel

import android.app.Application
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ContentResolver
import android.content.Context
import android.net.Uri
import android.os.SystemClock
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.util.Log
import androidx.biometric.BiometricPrompt
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.viewModelScope
import com.antelopee.foliokey.BuildConfig
import com.antelopee.foliokey.data.AppSettings
import com.antelopee.foliokey.data.CardDensity
import com.antelopee.foliokey.data.NextOtpMode
import com.antelopee.foliokey.data.OrderingUtils
import com.antelopee.foliokey.data.SettingsRepository
import com.antelopee.foliokey.data.TapBehavior
import com.antelopee.foliokey.data.ThemeMode
import com.antelopee.foliokey.ffi.FfiDeleteFolderMode
import com.antelopee.foliokey.ffi.FfiEntryInput
import com.antelopee.foliokey.ffi.FfiException
import com.antelopee.foliokey.ffi.FfiFolderNode
import com.antelopee.foliokey.ffi.FfiFolderOrderBucket
import com.antelopee.foliokey.ffi.FfiFolderTree
import com.antelopee.foliokey.ffi.FfiImportSummary
import com.antelopee.foliokey.ffi.FfiOtpSnapshot
import com.antelopee.foliokey.ffi.FfiOtpType
import com.antelopee.foliokey.ffi.FfiPairingInfo
import com.antelopee.foliokey.ffi.FfiQrMatrix
import com.antelopee.foliokey.ffi.FfiVaultEntry
import com.antelopee.foliokey.ffi.FolioKeySession
import com.antelopee.foliokey.ffi.pairWithDesktop
import com.antelopee.foliokey.ffi.parseOtpauthUriPreview
import com.antelopee.foliokey.ffi.vaultExists
import com.antelopee.foliokey.security.BiometricHelper
import com.antelopee.foliokey.security.CrashLogHandler
import com.antelopee.foliokey.security.KeystoreTransientException
import com.antelopee.foliokey.security.KeystoreVault
import com.antelopee.foliokey.security.QuickUnlockDecryptResult
import com.antelopee.foliokey.security.QuickUnlockPrepareResult
import com.antelopee.foliokey.security.SecureClipboard
import com.antelopee.foliokey.security.SyncPeerRepository
import com.antelopee.foliokey.security.TrustedPeerUiModel
import com.antelopee.foliokey.sync.DiscoveredLanDesktop
import com.antelopee.foliokey.sync.LanDiscoveryManager
import com.antelopee.foliokey.sync.LanEndpointCandidate
import com.antelopee.foliokey.sync.QrImageDecoder
import com.antelopee.foliokey.sync.QrRouteResult
import com.antelopee.foliokey.sync.QrUriRouter
import com.antelopee.foliokey.sync.SyncPresenceManager
import com.antelopee.foliokey.ui.screens.detectEncryptedAegisJson
import com.antelopee.foliokey.update.UpdateCheckResult
import com.antelopee.foliokey.update.UpdateChecker
import com.antelopee.foliokey.update.UpdateUiState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.ProviderException
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext

enum class LockState {
    LOADING,
    ONBOARDING,
    LOCKED,
    UNLOCKED,
}

enum class PendingPickerKind {
    NONE,
    ONBOARDING_AEGIS_IMPORT,
    WORKSPACE_AEGIS_IMPORT,
    WORKSPACE_AEGIS_EXPORT,
}

sealed interface VaultFilter {
    data object All : VaultFilter
    data object Favorites : VaultFilter
    data object Unfiled : VaultFilter
    data class Folder(val path: String) : VaultFilter
}

data class QrExportState(
    val uuid: String,
    val title: String,
    val subtitle: String,
    val matrix: FfiQrMatrix,
)

enum class ToastKind {
    SUCCESS,
    INFO,
    ERROR,
}

data class FolioToastState(
    val text: String,
    val kind: ToastKind,
    val seq: Int,
)

data class PendingPairingConfirmation(
    val rawUri: String,
    val info: FfiPairingInfo,
)

data class VaultUiState(
    val lockState: LockState = LockState.LOADING,
    val settings: AppSettings = AppSettings(),
    val entries: List<FfiVaultEntry> = emptyList(),
    val otps: Map<String, FfiOtpSnapshot> = emptyMap(),
    val folderTree: FfiFolderTree? = null,
    val activeFilter: VaultFilter = VaultFilter.All,
    val searchQuery: String = "",
    val globalMasked: Boolean = true,
    val revealedUuids: Set<String> = emptySet(),
    val focusedUuid: String? = null,
    val activeQrExport: QrExportState? = null,
    val isBusy: Boolean = false,
    val authError: String? = null,
    val toastPill: FolioToastState? = null,
    val biometricAvailable: Boolean = false,
    val quickUnlockReady: Boolean = false,
    val lastCopiedUuid: String? = null,
    val copiedPulseSeq: Int = 0,
    val inMemoryEntryOrder: List<String>? = null,
    val inMemoryFolderOrder: Map<String, List<String>>? = null,
    val onboardingAegisFileName: String? = null,
    val onboardingAegisEncrypted: Boolean = false,
    val onboardingAegisLoaded: Boolean = false,
    val workspaceAegisFileName: String? = null,
    val workspaceAegisEncrypted: Boolean = false,
    val workspaceAegisLoaded: Boolean = false,
    val workspaceImportSummary: FfiImportSummary? = null,
    val isImportingAegis: Boolean = false,
    val aegisImportError: String? = null,
    val trustedPeers: List<TrustedPeerUiModel> = emptyList(),
    val discoveredDesktops: List<DiscoveredLanDesktop> = emptyList(),
    val isLanScanning: Boolean = false,
    val syncingPeerIds: Set<String> = emptySet(),
    val isPairing: Boolean = false,
    val pendingPairing: PendingPairingConfirmation? = null,
    val prefillEntryInput: FfiEntryInput? = null,
    val showEditorSheet: Boolean = false,
    val editingEntryUuid: String? = null,
    val pendingSyncMetaRebuildPrompt: Boolean = false,
    val updateCheckState: UpdateUiState = UpdateUiState.Idle,
    val crashLogSizeBytes: Long = 0L,
) {
    val hasAvailableUpdate: Boolean
        get() = updateCheckState is UpdateUiState.UpdateAvailable
}

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private class PeerSyncSlot {
        val mutex = Mutex()
        val stateLock = Any()
        var inFlight: Boolean = false
        var pendingTrigger: Boolean = false
        var pendingSilent: Boolean = true
        var lastVaultChangedSyncElapsed: Long = 0L
        var throttledJob: Job? = null
        var activeSyncJob: Job? = null
        var revoked: Boolean = false
    }

    private val appContext = application.applicationContext
    private val vaultDir = File(appContext.filesDir, "vault").apply { mkdirs() }
    private val settingsRepository = SettingsRepository(appContext)
    private val keystoreVault = KeystoreVault(appContext)
    private val secureClipboard = SecureClipboard(
        context = appContext,
        scope = viewModelScope,
        onSavePending = { record -> settingsRepository.savePendingClipboardClear(record) },
        onReadPending = { settingsRepository.readPendingClipboardClear() },
        onClearPending = { settingsRepository.clearPendingClipboardClear() },
    )
    private val syncPeerRepository = SyncPeerRepository(keystoreVault)
    private val lanDiscoveryManager = LanDiscoveryManager(appContext)

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    @Volatile
    private var session: FolioKeySession? = null
    private val sessionEpoch = AtomicLong(0L)
    private val authInFlight = AtomicBoolean(false)
    private var deviceId: String = ""
    private var hasVaultFile: Boolean = false
    private var otpTickerJob: Job? = null
    private var inactivityTickerJob: Job? = null
    private var backgroundLockJob: Job? = null
    private var copiedBadgeJob: Job? = null
    private var toastJob: Job? = null
    private var focusJob: Job? = null
    private var toastSeqCounter: Int = 0
    private var lastToastText: String? = null
    private var lastToastKind: ToastKind? = null
    private var lastToastAtElapsed: Long = 0L
    private val revealJobs = mutableMapOf<String, Job>()
    private val peerSyncSlots = ConcurrentHashMap<String, PeerSyncSlot>()
    private val updateCheckInFlight = AtomicBoolean(false)
    @Volatile
    private var autoUpdateCheckScheduled: Boolean = false
    @Volatile
    private var autoUpdateRequestStarted: Boolean = false
    private var autoUpdateCheckJob: Job? = null

    private var backgroundedAtElapsed: Long? = null
    private var lastInteractionElapsed: Long = SystemClock.elapsedRealtime()
    @Volatile
    private var isForeground: Boolean = false
    private var lastPeriodBuckets: Map<UInt, ULong> = emptyMap()

    // SAF picker management & sensitive temporary buffers (never exposed as raw bytes in UI state).
    private var pendingPickerKind: PendingPickerKind = PendingPickerKind.NONE
    private var pickerExemptUntilElapsed: Long = 0L
    private var onboardingAegisBytes: ByteArray? = null
    private var workspaceAegisBytes: ByteArray? = null
    private var pendingExportPassword: String? = null
    private var pendingSyncMetaRebuildPassword: ByteArray? = null

    private class SafeImportReadException(message: String) : IOException(message)

    private val coroutineExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable is CancellationException) return@CoroutineExceptionHandler
        Log.e(TAG, "Unhandled coroutine error: ${throwable.javaClass.simpleName}")
        _uiState.update {
            it.copy(
                isBusy = false,
                isImportingAegis = false,
                isPairing = false,
            )
        }
        showToast(mapErrorMessage(throwable), ToastKind.ERROR)
    }

    private fun safeLaunch(
        context: CoroutineContext = EmptyCoroutineContext,
        start: CoroutineStart = CoroutineStart.DEFAULT,
        block: suspend CoroutineScope.() -> Unit,
    ): Job = viewModelScope.launch(coroutineExceptionHandler + context, start = start, block = block)

    private fun launchSettingUpdate(block: suspend () -> Unit) {
        safeLaunch {
            try {
                block()
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Settings update error: ${t.javaClass.simpleName}")
                showToast(mapErrorMessage(t), ToastKind.ERROR)
            }
        }
    }

    private suspend fun isSessionActiveOnIo(candidate: FolioKeySession): Boolean {
        if (session !== candidate) return false
        return withContext(Dispatchers.IO) {
            session === candidate && runCatching { !candidate.isLocked() }.getOrDefault(false)
        }
    }

    private fun isActivitySafeForBiometric(activity: FragmentActivity): Boolean =
        !activity.isFinishing &&
            !activity.isDestroyed &&
            activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED)

    private val syncPresenceManager = SyncPresenceManager(
        context = appContext,
        scope = viewModelScope,
        syncPeerRepository = syncPeerRepository,
        lanDiscoveryManager = lanDiscoveryManager,
        resolveLocalDeviceId = {
            deviceId.ifBlank { ensureResolvedDeviceId() }
        },
        onSyncTrigger = { peerId, triggerId, reason, triggeredAtUnix ->
            safeLaunch {
                handleSignalSyncTrigger(peerId, triggerId, reason, triggeredAtUnix)
            }
        },
    )

    init {
        safeLaunch {
            try {
                settingsRepository.settingsFlow.collect { settings ->
                    val hasSecret = runCatching {
                        withContext(Dispatchers.IO) { keystoreVault.hasQuickUnlockSecret() }
                    }.getOrDefault(false)
                    _uiState.update { state ->
                        state.copy(
                            settings = settings,
                            quickUnlockReady = hasVaultFile &&
                                settings.biometricUnlockEnabled &&
                                hasSecret &&
                                state.biometricAvailable,
                        )
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Settings flow error: ${t.javaClass.simpleName}")
            }
        }
        initializeVaultState()
        safeLaunch {
            lanDiscoveryManager.discovered.collect { desktops ->
                _uiState.update { it.copy(discoveredDesktops = desktops) }
            }
        }
        safeLaunch {
            lanDiscoveryManager.isScanning.collect { scanning ->
                _uiState.update { it.copy(isLanScanning = scanning) }
            }
        }
    }

    private fun initializeVaultState() {
        safeLaunch {
            try {
                val resolvedDeviceId = runCatching {
                    withContext(Dispatchers.IO) { ensureResolvedDeviceId() }
                }.getOrDefault("")
                runCatching {
                    withContext(Dispatchers.IO) { settingsRepository.ensureLocalDeviceName() }
                }
                if (resolvedDeviceId.isNotBlank()) {
                    deviceId = resolvedDeviceId
                }
                val currentSettings = runCatching {
                    settingsRepository.settingsFlow.first()
                }.getOrDefault(AppSettings())
                var ffiInitFailed = false
                val (exists, hasSecret, crashLogSize) = withContext(Dispatchers.IO) {
                    val vExists = try {
                        vaultExists(vaultDir.absolutePath)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (t: Throwable) {
                        ffiInitFailed = true
                        Log.e(TAG, "FFI init/vaultExists failed: ${t.javaClass.simpleName}")
                        File(vaultDir, "vault.aegis.json").isFile
                    }
                    val sExists = runCatching { keystoreVault.hasQuickUnlockSecret() }.getOrDefault(false)
                    val cSize = runCatching { CrashLogHandler.getStatusSizeBytes(appContext) }.getOrDefault(0L)
                    Triple(vExists, sExists, cSize)
                }
                hasVaultFile = exists
                val bioAvailable = runCatching { BiometricHelper.canAuthenticate(appContext) }.getOrDefault(false)

                _uiState.update {
                    it.copy(
                        lockState = if (exists) LockState.LOCKED else LockState.ONBOARDING,
                        settings = currentSettings,
                        globalMasked = currentSettings.hideCodesByDefault,
                        biometricAvailable = bioAvailable,
                        quickUnlockReady = exists && currentSettings.biometricUnlockEnabled && bioAvailable && hasSecret,
                        authError = if (ffiInitFailed) FFI_INIT_ERROR_MESSAGE else it.authError,
                        crashLogSizeBytes = crashLogSize,
                    )
                }
                maybeScheduleAutoUpdateCheck(currentSettings)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.e(TAG, "Init vault state error: ${t.javaClass.simpleName}")
                val exists = withContext(Dispatchers.IO) {
                    try {
                        vaultExists(vaultDir.absolutePath)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (ffiErr: Throwable) {
                        Log.e(TAG, "FFI init/vaultExists failed: ${ffiErr.javaClass.simpleName}")
                        File(vaultDir, "vault.aegis.json").isFile
                    }
                }
                hasVaultFile = exists
                _uiState.update {
                    it.copy(
                        lockState = if (exists) LockState.LOCKED else LockState.ONBOARDING,
                        authError = mapErrorMessage(t),
                    )
                }
            }
        }
    }

    private suspend fun ensureResolvedDeviceId(): String {
        val allowPrefixUpgrade = !keystoreVault.hasSyncPeersFile()
        return settingsRepository.ensureDeviceId(upgradeBareUuidIfAllowed = allowPrefixUpgrade)
            .also { deviceId = it }
    }

    fun refreshBiometricCapability() {
        safeLaunch {
            val bioAvailable = runCatching { BiometricHelper.canAuthenticate(appContext) }.getOrDefault(false)
            val hasSecret = runCatching {
                withContext(Dispatchers.IO) { keystoreVault.hasQuickUnlockSecret() }
            }.getOrDefault(false)
            _uiState.update { state ->
                state.copy(
                    biometricAvailable = bioAvailable,
                    quickUnlockReady = hasVaultFile && state.settings.biometricUnlockEnabled && bioAvailable && hasSecret,
                )
            }
        }
    }

    fun onWindowFocused() {
        secureClipboard.onAppForegrounded()
    }

    fun onAppForegrounded() {
        isForeground = true
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        lastInteractionElapsed = SystemClock.elapsedRealtime()
        secureClipboard.onAppForegrounded()

        val bgAt = backgroundedAtElapsed
        backgroundedAtElapsed = null

        val exemptUntil = pickerExemptUntilElapsed
        val isPickerExempt = exemptUntil > 0L && SystemClock.elapsedRealtime() <= exemptUntil
        if (isPickerExempt) {
            pickerExemptUntilElapsed = 0L
        }

        val state = _uiState.value
        if (state.lockState == LockState.UNLOCKED) {
            val timeoutMinutes = state.settings.autoLockMinutes
            if (!isPickerExempt && timeoutMinutes > 0 && bgAt != null) {
                val elapsedMs = SystemClock.elapsedRealtime() - bgAt
                if (elapsedMs >= timeoutMinutes * 60_000L) {
                    lockVault(silent = true)
                    return
                }
            }
            startOtpRolloverTicker()
            startInactivityMonitor()
            refreshOtpsNow()
            updatePresenceState()
        }
        refreshBiometricCapability()
        maybeScheduleAutoUpdateCheck(_uiState.value.settings)
    }

    fun onAppBackgrounded() {
        isForeground = false
        val nowElapsed = SystemClock.elapsedRealtime()
        backgroundedAtElapsed = nowElapsed
        if (!autoUpdateRequestStarted) {
            autoUpdateCheckJob?.cancel()
            autoUpdateCheckJob = null
            autoUpdateCheckScheduled = false
        }
        syncPresenceManager.stopAll()
        lanDiscoveryManager.stopAll()
        clearTransientUiStates()
        otpTickerJob?.cancel()
        otpTickerJob = null
        inactivityTickerJob?.cancel()
        inactivityTickerJob = null

        wipePendingSyncMetaRebuildPassword()
        val isPickerExempt = pickerExemptUntilElapsed > nowElapsed
        val state = _uiState.value
        if (!isPickerExempt) {
            pendingExportPassword = null
            _uiState.update {
                it.copy(
                    prefillEntryInput = null,
                    pendingPairing = null,
                    pendingSyncMetaRebuildPrompt = false,
                    globalMasked = state.settings.hideCodesByDefault,
                )
            }
            if (state.lockState == LockState.UNLOCKED && state.settings.autoLockMinutes > 0) {
                val timeoutMs = state.settings.autoLockMinutes * 60_000L
                val expectedEpoch = sessionEpoch.get()
                backgroundLockJob?.cancel()
                backgroundLockJob = safeLaunch {
                    delay(timeoutMs)
                    if (!isForeground &&
                        sessionEpoch.get() == expectedEpoch &&
                        _uiState.value.lockState == LockState.UNLOCKED
                    ) {
                        lockVault(silent = true)
                    }
                }
            }
        } else {
            _uiState.update { it.copy(pendingSyncMetaRebuildPrompt = false) }
        }
    }

    fun onUserInteraction() {
        lastInteractionElapsed = SystemClock.elapsedRealtime()
    }

    fun clearAuthError() {
        _uiState.update { it.copy(authError = null) }
    }

    fun dismissToast() {
        toastJob?.cancel()
        toastJob = null
        if (_uiState.value.toastPill != null) {
            _uiState.update { it.copy(toastPill = null) }
        }
    }

    fun clearAegisImportError() {
        _uiState.update { it.copy(aegisImportError = null) }
    }

    fun armExternalExemption(durationMs: Long = PICKER_EXEMPTION_MS) {
        onUserInteraction()
        pickerExemptUntilElapsed = SystemClock.elapsedRealtime() + durationMs
    }

    fun clearExternalExemption() {
        pickerExemptUntilElapsed = 0L
    }

    fun prepareImportPicker(kind: PendingPickerKind) {
        onUserInteraction()
        pendingPickerKind = kind
        pickerExemptUntilElapsed = SystemClock.elapsedRealtime() + PICKER_EXEMPTION_MS
    }

    fun prepareExportPicker(exportPassword: String) {
        onUserInteraction()
        pendingPickerKind = PendingPickerKind.WORKSPACE_AEGIS_EXPORT
        pendingExportPassword = exportPassword
        pickerExemptUntilElapsed = SystemClock.elapsedRealtime() + PICKER_EXEMPTION_MS
    }

    fun onExternalPickerLaunchFailed(message: String) {
        pendingPickerKind = PendingPickerKind.NONE
        pendingExportPassword = null
        pickerExemptUntilElapsed = 0L
        if (_uiState.value.lockState == LockState.UNLOCKED) {
            showToast(message, isError = true)
        } else {
            _uiState.update { it.copy(authError = message) }
        }
    }

    fun onImportFilePicked(uri: Uri?) {
        pickerExemptUntilElapsed = 0L
        lastInteractionElapsed = SystemClock.elapsedRealtime()
        val targetKind = pendingPickerKind
        pendingPickerKind = PendingPickerKind.NONE

        if (targetKind == PendingPickerKind.NONE) {
            if (uri != null) {
                val msg = "应用已重新初始化，请重新选择备份文件"
                if (_uiState.value.lockState == LockState.UNLOCKED) {
                    showToast(msg, ToastKind.INFO)
                } else {
                    _uiState.update { it.copy(authError = msg) }
                }
            }
            return
        }
        if (uri == null || (targetKind != PendingPickerKind.ONBOARDING_AEGIS_IMPORT &&
                targetKind != PendingPickerKind.WORKSPACE_AEGIS_IMPORT)
        ) {
            return
        }

        val expectedEpoch = sessionEpoch.get()
        val expectedLockState = _uiState.value.lockState
        safeLaunch {
            val readResult = withContext(Dispatchers.IO) {
                runCatching {
                    val resolver = appContext.contentResolver
                    val displayName = resolveDisplayName(resolver, uri) ?: "aegis-backup.json"
                    val bytes = readStreamWithLimit(resolver, uri, MAX_IMPORT_BYTES)
                    val encrypted = detectEncryptedAegisJson(bytes)
                    Triple(displayName, bytes, encrypted)
                }
            }

            readResult.onSuccess { (displayName, bytes, encrypted) ->
                if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != expectedLockState) {
                    Arrays.fill(bytes, 0.toByte())
                    return@onSuccess
                }
                if (targetKind == PendingPickerKind.ONBOARDING_AEGIS_IMPORT) {
                    wipeOnboardingImportBuffer()
                    onboardingAegisBytes = bytes
                    _uiState.update {
                        it.copy(
                            onboardingAegisFileName = displayName,
                            onboardingAegisEncrypted = encrypted,
                            onboardingAegisLoaded = true,
                            authError = null,
                            aegisImportError = null,
                        )
                    }
                } else {
                    wipeWorkspaceImportBuffer()
                    workspaceAegisBytes = bytes
                    _uiState.update {
                        it.copy(
                            workspaceAegisFileName = displayName,
                            workspaceAegisEncrypted = encrypted,
                            workspaceAegisLoaded = true,
                            workspaceImportSummary = null,
                            aegisImportError = null,
                        )
                    }
                }
            }.onFailure { err ->
                if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != expectedLockState) {
                    return@onFailure
                }
                val msg = if (err is SafeImportReadException && !err.message.isNullOrBlank()) {
                    err.message.orEmpty()
                } else {
                    "读取备份文件失败，请重新选择有效文件"
                }
                if (targetKind == PendingPickerKind.ONBOARDING_AEGIS_IMPORT) {
                    _uiState.update { it.copy(authError = msg) }
                } else {
                    showToast(msg, isError = true)
                }
            }
        }
    }

    fun onExportTargetPicked(uri: Uri?, onExportDone: () -> Unit) {
        pickerExemptUntilElapsed = 0L
        lastInteractionElapsed = SystemClock.elapsedRealtime()
        val wasExportPending = pendingPickerKind == PendingPickerKind.WORKSPACE_AEGIS_EXPORT
        if (wasExportPending) {
            pendingPickerKind = PendingPickerKind.NONE
        }
        val exportPassword = pendingExportPassword
        pendingExportPassword = null

        if (uri == null) {
            return
        }
        if (!wasExportPending || exportPassword.isNullOrEmpty()) {
            safeLaunch(Dispatchers.IO) {
                runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
            }
            showToast("导出会话已重置，请重新发起导出", ToastKind.INFO)
            return
        }
        val activeSession = session ?: run {
            safeLaunch(Dispatchers.IO) {
                runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
            }
            showToast("保险库未解锁", isError = true)
            return
        }

        val expectedEpoch = sessionEpoch.get()
        safeLaunch {
            _uiState.update { it.copy(isBusy = true) }
            val result = withContext(Dispatchers.IO) {
                var exportedBytes: ByteArray? = null
                try {
                    if (session !== activeSession || sessionEpoch.get() != expectedEpoch) {
                        throw FfiException.VaultLocked()
                    }
                    exportedBytes = activeSession.exportAegisEncryptedJson(exportPassword)
                    val outStream = try {
                        appContext.contentResolver.openOutputStream(uri, "wt")
                    } catch (_: IllegalArgumentException) {
                        appContext.contentResolver.openOutputStream(uri, "w")
                    } catch (_: UnsupportedOperationException) {
                        appContext.contentResolver.openOutputStream(uri, "w")
                    } ?: throw IOException("无法打开导出文件输出流")
                    outStream.use { out ->
                        out.write(exportedBytes)
                        out.flush()
                    }
                    Result.success(Unit)
                } catch (ce: CancellationException) {
                    withContext(NonCancellable) {
                        runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
                    }
                    throw ce
                } catch (t: Throwable) {
                    runCatching { DocumentsContract.deleteDocument(appContext.contentResolver, uri) }
                    Result.failure(t)
                } finally {
                    exportedBytes?.let { Arrays.fill(it, 0.toByte()) }
                }
            }
            _uiState.update { it.copy(isBusy = false) }
            result.onSuccess {
                showToast("已导出加密 Aegis Vault 文件")
                onExportDone()
            }.onFailure { err ->
                handleSessionError(err)
            }
        }
    }

    fun clearWorkspaceImportSummary() {
        if (_uiState.value.workspaceImportSummary != null) {
            _uiState.update { it.copy(workspaceImportSummary = null) }
        }
    }

    fun openNewEntryEditor(clearPrefill: Boolean = true) {
        onUserInteraction()
        clearFocus()
        if (clearPrefill) {
            clearPrefillEntryInput()
        }
        _uiState.update { it.copy(showEditorSheet = true, editingEntryUuid = null) }
    }

    fun openEditEntryEditor(uuid: String) {
        onUserInteraction()
        clearFocus()
        clearPrefillEntryInput()
        _uiState.update { it.copy(showEditorSheet = true, editingEntryUuid = uuid) }
    }

    fun closeEntryEditor() {
        _uiState.update {
            it.copy(
                showEditorSheet = false,
                editingEntryUuid = null,
                prefillEntryInput = null,
            )
        }
    }

    fun wipeOnboardingImportBuffer() {
        onboardingAegisBytes?.let { Arrays.fill(it, 0.toByte()) }
        onboardingAegisBytes = null
        _uiState.update {
            it.copy(
                onboardingAegisFileName = null,
                onboardingAegisEncrypted = false,
                onboardingAegisLoaded = false,
                aegisImportError = null,
            )
        }
    }

    fun wipeWorkspaceImportBuffer() {
        workspaceAegisBytes?.let { Arrays.fill(it, 0.toByte()) }
        workspaceAegisBytes = null
        _uiState.update {
            it.copy(
                workspaceAegisFileName = null,
                workspaceAegisEncrypted = false,
                workspaceAegisLoaded = false,
                workspaceImportSummary = null,
                aegisImportError = null,
            )
        }
    }

    fun createNewVault(
        activity: FragmentActivity,
        password: String,
        enableBiometric: Boolean,
    ) {
        if (password.isBlank()) {
            _uiState.update { it.copy(authError = "请输入主密码") }
            return
        }
        if (!authInFlight.compareAndSet(false, true)) return
        safeLaunch {
            _uiState.update { it.copy(isBusy = true, authError = null) }
            try {
                val created = withContext(Dispatchers.IO) {
                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                    FolioKeySession.createNewVault(vaultDir.absolutePath, password, ensuredId)
                }
                hasVaultFile = true
                attachUnlockedSession(created)
                if (enableBiometric && BiometricHelper.canAuthenticate(activity)) {
                    bindBiometricCredential(activity, password) { bound ->
                        showToast(if (bound) "保险库已创建并启用生物识别解锁" else "保险库已创建（未完成生物识别绑定）")
                    }
                } else {
                    settingsRepository.setBiometricUnlockEnabled(false)
                    showToast("保险库已创建")
                }
            } catch (ce: CancellationException) {
                _uiState.update { it.copy(isBusy = false) }
                throw ce
            } catch (t: Throwable) {
                Log.e(TAG, "Vault auth operation failed: ${t.javaClass.simpleName}")
                _uiState.update { it.copy(isBusy = false, authError = mapErrorMessage(t)) }
            } finally {
                authInFlight.set(false)
            }
        }
    }

    fun createVaultWithAegisImport(
        activity: FragmentActivity,
        masterPassword: String,
        aegisPassword: String?,
        enableBiometric: Boolean,
    ) {
        if (masterPassword.isBlank()) {
            _uiState.update { it.copy(authError = "请设置保险库主密码") }
            return
        }
        val aegisBytes = onboardingAegisBytes
        if (aegisBytes == null || aegisBytes.isEmpty()) {
            _uiState.update { it.copy(aegisImportError = "请先选择 Aegis JSON 文件") }
            return
        }
        val isEncrypted = _uiState.value.onboardingAegisEncrypted
        if (isEncrypted && aegisPassword.isNullOrEmpty()) {
            _uiState.update { it.copy(aegisImportError = "该 Aegis 备份已加密，请输入对应的导出密码") }
            return
        }
        if (!authInFlight.compareAndSet(false, true)) return
        safeLaunch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    isImportingAegis = true,
                    authError = null,
                    aegisImportError = null,
                )
            }
            var createdSession: FolioKeySession? = null
            val existingNamesBeforeCreate = withContext(Dispatchers.IO) {
                vaultDir.list()?.toSet() ?: emptySet()
            }
            suspend fun rollbackCreatedVault() {
                val toRollback = createdSession ?: return
                createdSession = null
                withContext(NonCancellable + Dispatchers.IO) {
                    runCatching { toRollback.lock() }
                    runCatching { toRollback.close() }
                    vaultDir.listFiles()?.forEach { file ->
                        if (file.name !in existingNamesBeforeCreate) {
                            file.deleteRecursively()
                        }
                    }
                }
            }
            try {
                val (newSession, summary) = withContext(Dispatchers.IO) {
                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                    val s = FolioKeySession.createNewVault(vaultDir.absolutePath, masterPassword, ensuredId)
                    createdSession = s
                    s to s.importAegisJson(aegisBytes, aegisPassword?.ifEmpty { null }, false)
                }
                hasVaultFile = true
                wipeOnboardingImportBuffer()
                _uiState.update { it.copy(isImportingAegis = false, aegisImportError = null) }
                attachUnlockedSession(newSession)
                if (enableBiometric && BiometricHelper.canAuthenticate(activity)) {
                    bindBiometricCredential(activity, masterPassword) { bound ->
                        val suffix = if (bound) "，已启用生物识别" else ""
                        showToast("已建库并导入 ${summary.imported} 条账号$suffix")
                    }
                } else {
                    settingsRepository.setBiometricUnlockEnabled(false)
                    showToast("已建库并导入 ${summary.imported} 条账号")
                }
            } catch (ce: CancellationException) {
                rollbackCreatedVault()
                _uiState.update { it.copy(isBusy = false, isImportingAegis = false) }
                throw ce
            } catch (t: Throwable) {
                rollbackCreatedVault()
                val errMsg = mapAegisImportError(
                    t = t,
                    isEncrypted = isEncrypted,
                    passwordProvided = !aegisPassword.isNullOrEmpty(),
                )
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        isImportingAegis = false,
                        aegisImportError = errMsg,
                    )
                }
            } finally {
                authInFlight.set(false)
            }
        }
    }

    fun unlockWithPassword(password: String) {
        if (password.isEmpty()) {
            _uiState.update { it.copy(authError = "请输入主密码") }
            return
        }
        if (!authInFlight.compareAndSet(false, true)) return
        safeLaunch {
            _uiState.update { it.copy(isBusy = true, authError = null) }
            try {
                val opened = withContext(Dispatchers.IO) {
                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                    FolioKeySession.openVault(vaultDir.absolutePath, password, ensuredId)
                }
                hasVaultFile = true
                attachUnlockedSession(opened)
            } catch (ce: CancellationException) {
                _uiState.update { it.copy(isBusy = false) }
                throw ce
            } catch (corrupt: FfiException.SyncMetaCorrupted) {
                Log.w(TAG, "Sync meta corrupted on unlock: ${corrupt.javaClass.simpleName}")
                storePendingSyncMetaRebuildPassword(password.toByteArray(Charsets.UTF_8))
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        authError = null,
                        pendingSyncMetaRebuildPrompt = true,
                    )
                }
            } catch (t: Throwable) {
                Log.e(TAG, "Vault auth operation failed: ${t.javaClass.simpleName}")
                _uiState.update { it.copy(isBusy = false, authError = mapErrorMessage(t)) }
            } finally {
                authInFlight.set(false)
            }
        }
    }

    fun dismissSyncMetaRebuildPrompt() {
        wipePendingSyncMetaRebuildPassword()
        _uiState.update { it.copy(pendingSyncMetaRebuildPrompt = false) }
    }

    fun confirmRebuildSyncMetaAndUnlock() {
        val pwdBytes = pendingSyncMetaRebuildPassword ?: run {
            _uiState.update {
                it.copy(
                    pendingSyncMetaRebuildPrompt = false,
                    authError = "恢复会话已过期，请重新输入主密码",
                )
            }
            return
        }
        if (!authInFlight.compareAndSet(false, true)) return
        pendingSyncMetaRebuildPassword = null
        safeLaunch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    authError = null,
                    pendingSyncMetaRebuildPrompt = false,
                )
            }
            try {
                val opened = withContext(Dispatchers.IO) {
                    val password = String(pwdBytes, Charsets.UTF_8)
                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                    FolioKeySession.openVaultRebuildSyncMeta(vaultDir.absolutePath, password, ensuredId)
                }
                hasVaultFile = true
                attachUnlockedSession(opened)
                showToast("同步元数据已归档并重建", ToastKind.INFO)
            } catch (ce: CancellationException) {
                _uiState.update { it.copy(isBusy = false) }
                throw ce
            } catch (t: Throwable) {
                Log.e(TAG, "Rebuild sync meta failed: ${t.javaClass.simpleName}")
                _uiState.update { it.copy(isBusy = false, authError = mapErrorMessage(t)) }
            } finally {
                Arrays.fill(pwdBytes, 0.toByte())
                authInFlight.set(false)
            }
        }
    }

    private fun storePendingSyncMetaRebuildPassword(bytes: ByteArray) {
        wipePendingSyncMetaRebuildPassword()
        pendingSyncMetaRebuildPassword = bytes
    }

    private fun wipePendingSyncMetaRebuildPassword() {
        pendingSyncMetaRebuildPassword?.let { Arrays.fill(it, 0.toByte()) }
        pendingSyncMetaRebuildPassword = null
    }

    fun unlockWithBiometric(activity: FragmentActivity) {
        if (!isActivitySafeForBiometric(activity)) {
            return
        }
        if (!BiometricHelper.canAuthenticate(activity)) {
            _uiState.update { it.copy(authError = "当前设备未配置强生物识别，请使用主密码") }
            return
        }
        if (!authInFlight.compareAndSet(false, true)) return
        safeLaunch {
            var handedOffToPrompt = false
            try {
                val prepareResult = withContext(Dispatchers.IO) {
                    keystoreVault.prepareQuickUnlockDecryptCipher()
                }
                val (decryptCipher, ciphertext) = when (prepareResult) {
                    QuickUnlockPrepareResult.Missing,
                    QuickUnlockPrepareResult.PermanentlyInvalidated -> {
                        runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                        _uiState.update {
                            it.copy(
                                quickUnlockReady = false,
                                authError = "生物识别凭据已失效（可能因指纹变更或密钥重置），请使用主密码解锁并在设置中重绑",
                            )
                        }
                        return@safeLaunch
                    }
                    is QuickUnlockPrepareResult.TransientError -> {
                        Log.w(TAG, "Quick unlock prepare transient: ${prepareResult.causeName}")
                        _uiState.update {
                            it.copy(authError = "系统安全模块暂时不可用，请重试或改用主密码解锁")
                        }
                        return@safeLaunch
                    }
                    is QuickUnlockPrepareResult.Ready -> prepareResult.cipher to prepareResult.ciphertext
                }
                if (!isActivitySafeForBiometric(activity)) {
                    return@safeLaunch
                }

                BiometricHelper.authenticate(
                    activity = activity,
                    title = "解锁 FolioKey 保险库",
                    subtitle = "验证强生物识别以解密本机硬件托管凭据",
                    negativeButtonText = "改用主密码",
                    cryptoObject = BiometricPrompt.CryptoObject(decryptCipher),
                    onSuccess = { cryptoResult ->
                        safeLaunch {
                            var passwordBytes: ByteArray? = null
                            var transferPasswordToRebuild = false
                            try {
                                _uiState.update { it.copy(isBusy = true, authError = null) }
                                val activeCipher = cryptoResult?.cipher ?: decryptCipher
                                val decryptResult = withContext(Dispatchers.IO) {
                                    keystoreVault.decryptQuickUnlockWithAuthenticatedCipher(activeCipher, ciphertext)
                                }
                                val resolvedBytes = when (decryptResult) {
                                    is QuickUnlockDecryptResult.Ok -> decryptResult.bytes
                                    QuickUnlockDecryptResult.PermanentlyCorrupted -> {
                                        runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                                        _uiState.update {
                                            it.copy(
                                                isBusy = false,
                                                quickUnlockReady = false,
                                                authError = "生物识别凭据校验失败并已归档，请使用主密码解锁",
                                            )
                                        }
                                        return@safeLaunch
                                    }
                                    is QuickUnlockDecryptResult.TransientError -> {
                                        Log.w(TAG, "Quick unlock decrypt transient: ${decryptResult.causeName}")
                                        _uiState.update {
                                            it.copy(
                                                isBusy = false,
                                                authError = "系统安全模块暂时不可用，请重试或改用主密码解锁",
                                            )
                                        }
                                        return@safeLaunch
                                    }
                                }
                                passwordBytes = resolvedBytes
                                val opened = withContext(Dispatchers.IO) {
                                    val password = String(resolvedBytes, Charsets.UTF_8)
                                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                                    FolioKeySession.openVault(vaultDir.absolutePath, password, ensuredId)
                                }
                                hasVaultFile = true
                                attachUnlockedSession(opened)
                            } catch (ce: CancellationException) {
                                _uiState.update { it.copy(isBusy = false) }
                                throw ce
                            } catch (corrupt: FfiException.SyncMetaCorrupted) {
                                Log.w(TAG, "Sync meta corrupted on biometric unlock: ${corrupt.javaClass.simpleName}")
                                val bytes = passwordBytes
                                if (bytes != null) {
                                    transferPasswordToRebuild = true
                                    storePendingSyncMetaRebuildPassword(bytes)
                                }
                                _uiState.update {
                                    it.copy(
                                        isBusy = false,
                                        authError = null,
                                        pendingSyncMetaRebuildPrompt = bytes != null,
                                    )
                                }
                            } catch (t: Throwable) {
                                Log.e(TAG, "Vault auth operation failed: ${t.javaClass.simpleName}")
                                if (t is FfiException.InvalidPassword) {
                                    runCatching { withContext(Dispatchers.IO) { keystoreVault.clearQuickUnlockSecret() } }
                                    runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                                }
                                _uiState.update {
                                    it.copy(
                                        isBusy = false,
                                        authError = if (t is FfiException.InvalidPassword) {
                                            "托管凭据与当前主密码不匹配，请使用主密码解锁"
                                        } else {
                                            mapErrorMessage(t)
                                        },
                                    )
                                }
                            } finally {
                                if (!transferPasswordToRebuild) {
                                    passwordBytes?.let { Arrays.fill(it, 0.toByte()) }
                                }
                                authInFlight.set(false)
                            }
                        }
                    },
                    onError = { message ->
                        authInFlight.set(false)
                        _uiState.update { it.copy(authError = "生物识别失败：$message") }
                    },
                    onCancelled = {
                        authInFlight.set(false)
                        // Keep lock screen responsive for master password entry.
                    },
                )
                handedOffToPrompt = true
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.e(TAG, "Biometric unlock launch failed: ${t.javaClass.simpleName}")
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        authError = "无法启动生物识别验证，请重试或改用主密码解锁",
                    )
                }
            } finally {
                if (!handedOffToPrompt) {
                    authInFlight.set(false)
                }
            }
        }
    }

    private suspend fun attachUnlockedSession(newSession: FolioKeySession) {
        val currentSettings = settingsRepository.settingsFlow.first()
        val nowSec = nowUnixSecs()
        var peersTransientError = false
        val snapshot = withContext(Dispatchers.IO) {
            val entries = newSession.listEntries()
            val folderTree = newSession.getFolderTree()
            val otps = newSession.getAllOtps(nowSec).associateBy { it.uuid }
            val peers = try {
                syncPeerRepository.listPeers()
            } catch (e: KeystoreTransientException) {
                peersTransientError = true
                Log.w(TAG, "Peer store transient on unlock: ${e.javaClass.simpleName}")
                emptyList()
            }

            val metaEntryOrder = newSession.getEntryOrder()
            val resolvedEntryOrder = if (metaEntryOrder.isNotEmpty()) {
                metaEntryOrder
            } else if (currentSettings.entryOrder.isNotEmpty()) {
                runCatching {
                    newSession.setEntryOrder(currentSettings.entryOrder, nowSec)
                    newSession.getEntryOrder()
                }.getOrElse { currentSettings.entryOrder }
            } else {
                emptyList()
            }

            val metaFolderOrder = bucketsToFolderOrderMap(newSession.getFolderOrders())
            val resolvedFolderOrder = if (metaFolderOrder.isNotEmpty()) {
                metaFolderOrder
            } else if (currentSettings.folderOrder.isNotEmpty()) {
                runCatching {
                    for ((parentPath, items) in currentSettings.folderOrder) {
                        if (items.isNotEmpty()) {
                            newSession.setFolderOrder(parentPath, items, nowSec)
                        }
                    }
                    bucketsToFolderOrderMap(newSession.getFolderOrders())
                }.getOrElse { currentSettings.folderOrder }
            } else {
                emptyMap()
            }

            Triple(
                Triple(entries, folderTree, otps),
                peers,
                resolvedEntryOrder to resolvedFolderOrder,
            )
        }
        val (entryTriple, peers, resolvedOrders) = snapshot
        val (resolvedEntryOrder, resolvedFolderOrder) = resolvedOrders

        val entryChangedForDs = resolvedEntryOrder != currentSettings.entryOrder
        val folderChangedForDs = resolvedFolderOrder != currentSettings.folderOrder
        if (entryChangedForDs || folderChangedForDs) {
            settingsRepository.setOrders(
                entryOrder = if (entryChangedForDs) resolvedEntryOrder else null,
                folderOrder = if (folderChangedForDs) resolvedFolderOrder else null,
            )
        }

        sessionEpoch.incrementAndGet()
        session?.let { old ->
            withContext(Dispatchers.IO) {
                runCatching { old.lock() }
                runCatching { old.close() }
            }
        }
        session = newSession
        wipePendingSyncMetaRebuildPassword()
        updatePeriodBuckets(entryTriple.first, nowSec)
        lastInteractionElapsed = SystemClock.elapsedRealtime()
        _uiState.update { state ->
            state.copy(
                lockState = LockState.UNLOCKED,
                settings = state.settings.copy(
                    entryOrder = resolvedEntryOrder,
                    folderOrder = resolvedFolderOrder,
                ),
                entries = entryTriple.first,
                folderTree = entryTriple.second,
                otps = entryTriple.third,
                trustedPeers = peers,
                globalMasked = currentSettings.hideCodesByDefault,
                revealedUuids = emptySet(),
                isBusy = false,
                authError = null,
                pendingSyncMetaRebuildPrompt = false,
                showEditorSheet = false,
                editingEntryUuid = null,
            )
        }
        if (peersTransientError) {
            showToast("配对设备存储暂时不可用，请稍后重试", ToastKind.INFO)
        }
        if (isForeground) {
            startOtpRolloverTicker()
            startInactivityMonitor()
        }
        updatePresenceState()
    }

    fun lockVault(silent: Boolean = false) {
        // Clear sensitive clipboard first while the window still holds foreground focus.
        secureClipboard.clearNow()
        val lockEpoch = sessionEpoch.incrementAndGet()
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        syncPresenceManager.stopAll()
        lanDiscoveryManager.stopAll()
        cancelAllPeerSyncThrottleJobs()
        otpTickerJob?.cancel()
        otpTickerJob = null
        inactivityTickerJob?.cancel()
        inactivityTickerJob = null
        copiedBadgeJob?.cancel()
        copiedBadgeJob = null
        toastJob?.cancel()
        toastJob = null
        focusJob?.cancel()
        focusJob = null
        revealJobs.values.forEach { it.cancel() }
        revealJobs.clear()
        lastPeriodBuckets = emptyMap()
        pendingPickerKind = PendingPickerKind.NONE
        pendingExportPassword = null
        pickerExemptUntilElapsed = 0L

        wipePendingSyncMetaRebuildPassword()
        wipeActiveQrMatrix()
        wipeOnboardingImportBuffer()
        wipeWorkspaceImportBuffer()

        val activeSession = session
        session = null
        safeLaunch(Dispatchers.IO) {
            runCatching { activeSession?.lock() }
            runCatching { activeSession?.close() }
            val exists = try {
                vaultExists(vaultDir.absolutePath)
            } catch (ce: CancellationException) {
                throw ce
            } catch (ffiErr: Throwable) {
                Log.e(TAG, "FFI vaultExists on lock failed: ${ffiErr.javaClass.simpleName}")
                File(vaultDir, "vault.aegis.json").isFile
            }
            val hasSecret = runCatching { keystoreVault.hasQuickUnlockSecret() }.getOrDefault(false)
            if (sessionEpoch.get() != lockEpoch) return@safeLaunch
            hasVaultFile = exists
            _uiState.update { state ->
                if (sessionEpoch.get() != lockEpoch) {
                    state
                } else {
                    state.copy(
                        lockState = if (exists) LockState.LOCKED else LockState.ONBOARDING,
                        quickUnlockReady = exists &&
                            state.settings.biometricUnlockEnabled &&
                            hasSecret &&
                            state.biometricAvailable,
                    )
                }
            }
        }

        _uiState.update { state ->
            state.copy(
                lockState = if (hasVaultFile) LockState.LOCKED else LockState.ONBOARDING,
                entries = emptyList(),
                otps = emptyMap(),
                folderTree = null,
                revealedUuids = emptySet(),
                focusedUuid = null,
                activeQrExport = null,
                searchQuery = "",
                activeFilter = VaultFilter.All,
                lastCopiedUuid = null,
                toastPill = null,
                inMemoryEntryOrder = null,
                inMemoryFolderOrder = null,
                isBusy = false,
                isImportingAegis = false,
                aegisImportError = null,
                authError = null,
                trustedPeers = emptyList(),
                discoveredDesktops = emptyList(),
                isLanScanning = false,
                syncingPeerIds = emptySet(),
                isPairing = false,
                pendingPairing = null,
                prefillEntryInput = null,
                showEditorSheet = false,
                editingEntryUuid = null,
                pendingSyncMetaRebuildPrompt = false,
                workspaceImportSummary = null,
            )
        }
        if (!silent) {
            showToast("保险库已锁定", ToastKind.INFO)
        }
    }

    fun setFilter(filter: VaultFilter) {
        onUserInteraction()
        clearFocus()
        _uiState.update { it.copy(activeFilter = filter) }
    }

    fun setSearchQuery(query: String) {
        onUserInteraction()
        clearFocus()
        _uiState.update { it.copy(searchQuery = query) }
    }

    fun clearFocus() {
        focusJob?.cancel()
        focusJob = null
        if (_uiState.value.focusedUuid != null) {
            _uiState.update { it.copy(focusedUuid = null) }
        }
    }

    fun clearRevealedCards() {
        revealJobs.values.forEach { it.cancel() }
        revealJobs.clear()
        if (_uiState.value.revealedUuids.isNotEmpty()) {
            _uiState.update { it.copy(revealedUuids = emptySet()) }
        }
    }

    fun discardPendingEntryOrder() {
        if (_uiState.value.inMemoryEntryOrder != null) {
            _uiState.update { it.copy(inMemoryEntryOrder = null) }
        }
    }

    fun discardPendingFolderOrder() {
        if (_uiState.value.inMemoryFolderOrder != null) {
            _uiState.update { it.copy(inMemoryFolderOrder = null) }
        }
    }

    fun clearTransientUiStates() {
        clearFocus()
        clearRevealedCards()
        dismissToast()
        discardPendingEntryOrder()
        discardPendingFolderOrder()
        closeEntryQr()
    }

    private fun armFocus(uuid: String) {
        focusJob?.cancel()
        _uiState.update { it.copy(focusedUuid = uuid) }
        focusJob = safeLaunch {
            delay(8_000L)
            _uiState.update { state ->
                if (state.focusedUuid == uuid) state.copy(focusedUuid = null) else state
            }
            focusJob = null
        }
    }

    fun onCardClicked(entry: FfiVaultEntry) {
        onUserInteraction()
        if (entry.otpType == FfiOtpType.OTHER) {
            showToast("该条目为非标准类型，暂不支持生成动态码", ToastKind.INFO)
            return
        }
        val state = _uiState.value
        val rawCode = state.otps[entry.uuid]?.code
        when (state.settings.tapBehavior) {
            TapBehavior.FOCUS_AND_COPY -> {
                armFocus(entry.uuid)
                if (!rawCode.isNullOrBlank()) {
                    copyOtpCode(entry.uuid, rawCode, false)
                }
            }
            TapBehavior.FOCUS_ONLY_THEN_COPY -> {
                if (state.focusedUuid != entry.uuid) {
                    armFocus(entry.uuid)
                } else {
                    armFocus(entry.uuid)
                    if (!rawCode.isNullOrBlank()) {
                        copyOtpCode(entry.uuid, rawCode, false)
                    }
                }
            }
        }
    }

    fun toggleGlobalMask() {
        onUserInteraction()
        clearFocus()
        revealJobs.values.forEach { it.cancel() }
        revealJobs.clear()
        _uiState.update { state ->
            state.copy(
                globalMasked = !state.globalMasked,
                revealedUuids = emptySet(),
            )
        }
    }

    fun toggleCardReveal(uuid: String) {
        if (!_uiState.value.globalMasked) return
        onUserInteraction()
        val state = _uiState.value
        if (state.focusedUuid == uuid) {
            clearFocus()
            revealJobs.remove(uuid)?.cancel()
            _uiState.update { it.copy(revealedUuids = it.revealedUuids - uuid) }
            return
        }
        val currentlyRevealed = uuid in state.revealedUuids
        revealJobs.remove(uuid)?.cancel()
        if (currentlyRevealed) {
            _uiState.update { it.copy(revealedUuids = it.revealedUuids - uuid) }
            return
        }
        _uiState.update { it.copy(revealedUuids = it.revealedUuids + uuid) }
        revealJobs[uuid] = safeLaunch {
            delay(8_000L)
            _uiState.update { it.copy(revealedUuids = it.revealedUuids - uuid) }
            revealJobs.remove(uuid)
        }
    }

    fun copyOtpCode(uuid: String, code: String, isNextCode: Boolean = false) {
        onUserInteraction()
        if (code.isBlank()) return
        val clearSecs = _uiState.value.settings.clipboardClearSecs
        secureClipboard.copySensitive("FolioKey OTP", code, clearSecs)
        if (!isNextCode) {
            copiedBadgeJob?.cancel()
            _uiState.update {
                it.copy(
                    lastCopiedUuid = uuid,
                    copiedPulseSeq = it.copiedPulseSeq + 1,
                )
            }
            copiedBadgeJob = safeLaunch {
                delay(500L)
                _uiState.update {
                    if (it.lastCopiedUuid == uuid) it.copy(lastCopiedUuid = null) else it
                }
            }
        }

        val bannerText = when {
            isNextCode && clearSecs > 0 -> "已复制下一周期码 · ${clearSecs}秒后清空"
            isNextCode -> "已复制下一周期码"
            clearSecs > 0 -> "已复制 · ${clearSecs}秒后清空"
            else -> "已复制"
        }
        showToast(bannerText, ToastKind.SUCCESS)
    }

    fun incrementHotp(uuid: String) {
        onUserInteraction()
        val activeSession = session ?: return
        safeLaunch {
            try {
                withContext(Dispatchers.IO) {
                    activeSession.incrementHotp(uuid)
                }
                reloadWorkspace(activeSession)
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    fun toggleFavorite(uuid: String) {
        onUserInteraction()
        val activeSession = session ?: return
        safeLaunch {
            try {
                withContext(Dispatchers.IO) {
                    activeSession.toggleFavorite(uuid)
                }
                reloadWorkspace(activeSession)
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    suspend fun parseOtpauthPreview(uri: String): Result<FfiEntryInput> = withContext(Dispatchers.IO) {
        runCatching {
            parseOtpauthUriPreview(uri.trim())
        }
    }

    fun saveEntry(editingUuid: String?, input: FfiEntryInput, onSuccess: () -> Unit) {
        onUserInteraction()
        if (editingUuid == null && input.otpType == FfiOtpType.OTHER) {
            showToast("新建账号不支持非标准 OTP 类型", isError = true)
            return
        }
        val activeSession = session ?: return
        safeLaunch {
            _uiState.update { it.copy(isBusy = true) }
            try {
                withContext(Dispatchers.IO) {
                    if (editingUuid == null) {
                        activeSession.addEntry(input)
                    } else {
                        activeSession.updateEntry(editingUuid, input)
                    }
                }
                reloadWorkspace(activeSession)
                _uiState.update { it.copy(isBusy = false) }
                showToast(if (editingUuid == null) "已添加账号" else "已更新账号")
                onSuccess()
            } catch (t: Throwable) {
                _uiState.update { it.copy(isBusy = false) }
                handleSessionError(t)
            }
        }
    }

    fun deleteEntry(uuid: String) {
        onUserInteraction()
        clearFocus()
        dismissToast()
        revealJobs.remove(uuid)?.cancel()
        _uiState.update { it.copy(revealedUuids = it.revealedUuids - uuid) }
        val activeSession = session ?: return
        safeLaunch {
            try {
                withContext(Dispatchers.IO) {
                    activeSession.deleteEntry(uuid)
                }
                val prunedOrder = OrderingUtils.onDeleteEntryOrder(_uiState.value.settings.entryOrder, uuid)
                if (prunedOrder != _uiState.value.settings.entryOrder) {
                    settingsRepository.setEntryOrder(prunedOrder)
                }
                reloadWorkspace(activeSession)
                mirrorOrdersFromSessionToDataStore(activeSession)
                showToast("已删除账号")
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    fun renameFolder(oldPrefix: String, newPrefix: String) {
        onUserInteraction()
        val activeSession = session ?: return
        val trimmedNew = newPrefix.trim()
        if (trimmedNew.isEmpty()) {
            showToast("目录名称不能为空", isError = true)
            return
        }
        safeLaunch {
            try {
                withContext(Dispatchers.IO) {
                    activeSession.renameFolder(oldPrefix, trimmedNew)
                }
                val remapped = OrderingUtils.onRenameFolderOrder(
                    _uiState.value.settings.folderOrder,
                    oldPrefix,
                    trimmedNew,
                )
                if (remapped != _uiState.value.settings.folderOrder) {
                    settingsRepository.setFolderOrder(remapped)
                }
                val currentFilter = _uiState.value.activeFilter
                if (currentFilter is VaultFilter.Folder) {
                    val normalizedNew = trimmedNew.trim('/')
                    if (currentFilter.path == oldPrefix) {
                        _uiState.update { it.copy(activeFilter = VaultFilter.Folder(normalizedNew)) }
                    } else if (currentFilter.path.startsWith("$oldPrefix/")) {
                        val suffix = currentFilter.path.removePrefix(oldPrefix)
                        _uiState.update { it.copy(activeFilter = VaultFilter.Folder("$normalizedNew$suffix")) }
                    }
                }
                reloadWorkspace(activeSession)
                mirrorOrdersFromSessionToDataStore(activeSession)
                showToast("目录已重命名")
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    fun deleteFolder(prefix: String, mode: FfiDeleteFolderMode) {
        onUserInteraction()
        val activeSession = session ?: return
        safeLaunch {
            try {
                withContext(Dispatchers.IO) {
                    activeSession.deleteFolder(prefix, mode)
                }
                val prunedFolderOrder = OrderingUtils.onDeleteFolderOrder(
                    _uiState.value.settings.folderOrder,
                    prefix,
                )
                if (prunedFolderOrder != _uiState.value.settings.folderOrder) {
                    settingsRepository.setFolderOrder(prunedFolderOrder)
                }
                val currentFilter = _uiState.value.activeFilter
                if (currentFilter is VaultFilter.Folder &&
                    (currentFilter.path == prefix || currentFilter.path.startsWith("$prefix/"))
                ) {
                    _uiState.update { it.copy(activeFilter = VaultFilter.All) }
                }
                reloadWorkspace(activeSession)
                mirrorOrdersFromSessionToDataStore(activeSession)
                showToast(
                    if (mode == FfiDeleteFolderMode.MOVE_TO_UNFILED) {
                        "已移除目录并将账号归入未分组"
                    } else {
                        "已删除目录及所属账号"
                    },
                )
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    fun openEntryQr(entry: FfiVaultEntry) {
        onUserInteraction()
        clearFocus()
        val activeSession = session ?: return
        val expectedEpoch = sessionEpoch.get()
        safeLaunch {
            try {
                val matrix = withContext(Dispatchers.IO) {
                    if (session !== activeSession || sessionEpoch.get() != expectedEpoch || activeSession.isLocked()) {
                        return@withContext null
                    }
                    activeSession.exportEntryQrMatrix(entry.uuid)
                } ?: return@safeLaunch
                if (sessionEpoch.get() != expectedEpoch ||
                    session !== activeSession ||
                    !isForeground ||
                    _uiState.value.lockState != LockState.UNLOCKED
                ) {
                    matrix.modules.fill(0)
                    return@safeLaunch
                }
                wipeActiveQrMatrix()
                val title = entry.issuer.ifBlank { entry.name.ifBlank { "FolioKey" } }
                val subtitle = if (entry.issuer.isNotBlank() && entry.name.isNotBlank()) entry.name else ""
                _uiState.update {
                    it.copy(
                        activeQrExport = QrExportState(
                            uuid = entry.uuid,
                            title = title,
                            subtitle = subtitle,
                            matrix = matrix,
                        ),
                    )
                }
            } catch (t: Throwable) {
                handleSessionError(t)
            }
        }
    }

    fun closeEntryQr() {
        wipeActiveQrMatrix()
        _uiState.update { it.copy(activeQrExport = null) }
    }

    private fun wipeActiveQrMatrix() {
        _uiState.value.activeQrExport?.matrix?.modules?.fill(0)
    }

    fun runWorkspaceAegisImport(
        importPassword: String?,
        overwriteExisting: Boolean,
        onSuccessClose: () -> Unit,
    ) {
        onUserInteraction()
        val activeSession = session ?: return
        val rawBytes = workspaceAegisBytes
        if (rawBytes == null || rawBytes.isEmpty()) {
            _uiState.update { it.copy(aegisImportError = "请先选择要导入的 Aegis JSON 文件") }
            return
        }
        val isEncrypted = _uiState.value.workspaceAegisEncrypted
        if (isEncrypted && importPassword.isNullOrEmpty()) {
            _uiState.update { it.copy(aegisImportError = "该 Aegis 备份已加密，请输入对应的导出密码") }
            return
        }
        safeLaunch {
            _uiState.update { it.copy(isImportingAegis = true, aegisImportError = null) }
            try {
                val summary = withContext(Dispatchers.IO) {
                    activeSession.importAegisJson(
                        rawBytes,
                        importPassword?.ifEmpty { null },
                        overwriteExisting,
                    )
                }
                wipeWorkspaceImportBuffer()
                reloadWorkspace(activeSession)
                _uiState.update {
                    it.copy(
                        isImportingAegis = false,
                        aegisImportError = null,
                        workspaceImportSummary = summary,
                    )
                }
                onSuccessClose()
                showToast("导入完成：新增 ${summary.imported}，更新 ${summary.updated}，跳过 ${summary.skipped}")
            } catch (t: Throwable) {
                if (t is FfiException.VaultLocked) {
                    _uiState.update { it.copy(isImportingAegis = false) }
                    lockVault(silent = true)
                    return@safeLaunch
                }
                val errMsg = mapAegisImportError(
                    t = t,
                    isEncrypted = isEncrypted,
                    passwordProvided = !importPassword.isNullOrEmpty(),
                )
                _uiState.update {
                    it.copy(
                        isImportingAegis = false,
                        aegisImportError = errMsg,
                    )
                }
            }
        }
    }

    fun changeMasterPassword(
        activity: FragmentActivity,
        currentPassword: String,
        newPassword: String,
        onSuccess: () -> Unit,
    ) {
        onUserInteraction()
        val activeSession = session ?: return
        if (currentPassword.isEmpty() || newPassword.isEmpty()) {
            showToast("当前密码和新密码均不能为空", isError = true)
            return
        }
        safeLaunch {
            _uiState.update { it.copy(isBusy = true) }
            try {
                withContext(Dispatchers.IO) {
                    activeSession.changePassword(currentPassword, newPassword)
                }
                _uiState.update { it.copy(isBusy = false) }
                onSuccess()
                if (_uiState.value.settings.biometricUnlockEnabled) {
                    bindBiometricCredential(activity, newPassword) { bound ->
                        if (bound) {
                            showToast("主密码与生物识别托管凭据均已更新")
                        } else {
                            safeLaunch {
                                runCatching { withContext(Dispatchers.IO) { keystoreVault.clearQuickUnlockSecret() } }
                                runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                                showToast("主密码已更新，生物识别快捷解锁已重置关闭")
                            }
                        }
                    }
                } else {
                    showToast("主密码已更新")
                }
            } catch (t: Throwable) {
                _uiState.update { it.copy(isBusy = false) }
                handleSessionError(t)
            }
        }
    }

    fun setThemeMode(mode: ThemeMode) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setThemeMode(mode) }
    }

    fun setHideCodesByDefault(enabled: Boolean) {
        onUserInteraction()
        clearFocus()
        revealJobs.values.forEach { it.cancel() }
        revealJobs.clear()
        launchSettingUpdate {
            settingsRepository.setHideCodesByDefault(enabled)
            _uiState.update { it.copy(globalMasked = enabled, revealedUuids = emptySet()) }
        }
    }

    fun setNextOtpMode(mode: NextOtpMode) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setNextOtpMode(mode) }
    }

    fun setClipboardClearSecs(secs: Int) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setClipboardClearSecs(secs) }
    }

    fun setAutoLockMinutes(minutes: Int) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setAutoLockMinutes(minutes) }
    }

    fun setFlagSecureEnabled(enabled: Boolean) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setFlagSecureEnabled(enabled) }
    }

    fun setGridColumns(columns: Int) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setGridColumns(columns) }
    }

    fun setCardDensity(density: CardDensity) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setCardDensity(density) }
    }

    fun setTapBehavior(behavior: TapBehavior) {
        onUserInteraction()
        clearFocus()
        launchSettingUpdate { settingsRepository.setTapBehavior(behavior) }
    }

    fun setAutoCheckUpdates(enabled: Boolean) {
        onUserInteraction()
        launchSettingUpdate { settingsRepository.setAutoCheckUpdates(enabled) }
    }

    private fun maybeScheduleAutoUpdateCheck(settings: AppSettings) {
        if (!settings.autoCheckUpdates ||
            autoUpdateRequestStarted ||
            autoUpdateCheckScheduled ||
            !isForeground
        ) {
            return
        }
        val nowMs = System.currentTimeMillis()
        val elapsed = nowMs - settings.lastUpdateCheckEpochMs
        if (settings.lastUpdateCheckEpochMs > 0L && elapsed in 0L until AUTO_UPDATE_CHECK_INTERVAL_MS) {
            return
        }
        autoUpdateCheckScheduled = true
        autoUpdateCheckJob?.cancel()
        autoUpdateCheckJob = safeLaunch {
            try {
                delay(AUTO_UPDATE_CHECK_DELAY_MS)
                if (!isForeground || !_uiState.value.settings.autoCheckUpdates) {
                    autoUpdateCheckScheduled = false
                    return@safeLaunch
                }
                if (autoUpdateRequestStarted) return@safeLaunch
                autoUpdateRequestStarted = true
                performUpdateCheck(manual = false, onUpdateFound = {})
            } catch (ce: CancellationException) {
                if (!autoUpdateRequestStarted) {
                    autoUpdateCheckScheduled = false
                }
                throw ce
            } finally {
                autoUpdateCheckJob = null
            }
        }
    }

    fun checkForUpdatesManually(onUpdateFound: () -> Unit = {}) {
        onUserInteraction()
        autoUpdateRequestStarted = true
        autoUpdateCheckJob?.cancel()
        autoUpdateCheckJob = null
        if (!updateCheckInFlight.compareAndSet(false, true)) return
        safeLaunch {
            try {
                performUpdateCheckInternal(manual = true, onUpdateFound = onUpdateFound)
            } finally {
                updateCheckInFlight.set(false)
            }
        }
    }

    private suspend fun performUpdateCheck(manual: Boolean, onUpdateFound: () -> Unit) {
        if (!updateCheckInFlight.compareAndSet(false, true)) return
        try {
            performUpdateCheckInternal(manual = manual, onUpdateFound = onUpdateFound)
        } finally {
            updateCheckInFlight.set(false)
        }
    }

    private suspend fun performUpdateCheckInternal(manual: Boolean, onUpdateFound: () -> Unit) {
        if (manual) {
            _uiState.update { it.copy(updateCheckState = UpdateUiState.Checking) }
        }
        val result = withContext(Dispatchers.IO) {
            UpdateChecker.checkLatestRelease(BuildConfig.VERSION_NAME)
        }
        when (result) {
            is UpdateCheckResult.UpToDate -> {
                runCatching { settingsRepository.setLastUpdateCheckEpochMs(System.currentTimeMillis()) }
                _uiState.update {
                    it.copy(updateCheckState = UpdateUiState.UpToDate(result.currentVersion))
                }
                if (manual) {
                    showToast("已是最新版本 v${result.currentVersion}", ToastKind.SUCCESS)
                }
            }

            is UpdateCheckResult.UpdateAvailable -> {
                runCatching { settingsRepository.setLastUpdateCheckEpochMs(System.currentTimeMillis()) }
                _uiState.update {
                    it.copy(
                        updateCheckState = UpdateUiState.UpdateAvailable(
                            currentVersion = result.currentVersion,
                            release = result.release,
                        ),
                    )
                }
                if (manual) {
                    onUpdateFound()
                }
            }

            is UpdateCheckResult.Error -> {
                if (manual) {
                    _uiState.update { it.copy(updateCheckState = UpdateUiState.Error(result.message)) }
                    showToast(result.message, ToastKind.ERROR)
                }
            }
        }
    }

    fun refreshCrashLogStatus() {
        safeLaunch {
            val size = withContext(Dispatchers.IO) {
                CrashLogHandler.getStatusSizeBytes(appContext)
            }
            _uiState.update { it.copy(crashLogSizeBytes = size) }
        }
    }

    suspend fun loadCrashLogSnapshot(): CrashLogHandler.CrashLogSnapshot =
        withContext(Dispatchers.IO) {
            CrashLogHandler.readLog(appContext)
        }

    fun clearCrashLog(onCleared: () -> Unit = {}) {
        onUserInteraction()
        safeLaunch {
            withContext(Dispatchers.IO) {
                CrashLogHandler.clearLog(appContext)
            }
            _uiState.update { it.copy(crashLogSizeBytes = 0L) }
            showToast("已清空崩溃日志", ToastKind.INFO)
            onCleared()
        }
    }

    fun copyPlainText(label: String, text: String, successToast: String) {
        onUserInteraction()
        if (text.isBlank()) return
        try {
            val cm = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            if (cm == null) {
                showToast("当前系统剪贴板不可用", ToastKind.ERROR)
                return
            }
            cm.setPrimaryClip(ClipData.newPlainText(label, text))
            showToast(successToast, ToastKind.SUCCESS)
        } catch (_: RuntimeException) {
            showToast("复制失败，请稍后重试", ToastKind.ERROR)
        }
    }

    fun swapVisibleEntriesInMemory(
        visibleUuidsBefore: List<String>,
        fromIndex: Int,
        toIndex: Int,
    ) {
        onUserInteraction()
        _uiState.update { state ->
            val currentGlobal = state.inMemoryEntryOrder ?: state.settings.entryOrder
            val allUuids = state.entries.map { it.uuid }
            val updatedGlobal = OrderingUtils.reorderVisibleWithSlotBackfill(
                globalOrder = currentGlobal,
                allEntryUuids = allUuids,
                visibleUuidsBefore = visibleUuidsBefore,
                fromIndex = fromIndex,
                toIndex = toIndex,
            )
            state.copy(inMemoryEntryOrder = updatedGlobal)
        }
    }

    fun commitEntryOrder() {
        val pendingOrder = _uiState.value.inMemoryEntryOrder ?: return
        val activeSession = session
        val nowSec = nowUnixSecs()
        safeLaunch {
            try {
                settingsRepository.setEntryOrder(pendingOrder)
                if (activeSession != null && isSessionActiveOnIo(activeSession)) {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            if (session === activeSession && !activeSession.isLocked()) {
                                activeSession.setEntryOrder(pendingOrder, nowSec)
                            }
                        }
                    }
                }
                _uiState.update { state ->
                    state.copy(
                        settings = state.settings.copy(entryOrder = pendingOrder),
                        inMemoryEntryOrder = if (state.inMemoryEntryOrder == pendingOrder) null else state.inMemoryEntryOrder,
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Commit entry order error: ${t.javaClass.simpleName}")
                _uiState.update { state ->
                    if (state.inMemoryEntryOrder == pendingOrder) state.copy(inMemoryEntryOrder = null) else state
                }
                showToast("排序保存失败，请稍后重试", ToastKind.ERROR)
            }
        }
    }

    fun commitSiblingFolderOrder(parentPath: String, orderedSiblingPaths: List<String>) {
        onUserInteraction()
        val updatedMap = (_uiState.value.inMemoryFolderOrder ?: _uiState.value.settings.folderOrder)
            .toMutableMap()
            .apply { put(parentPath, orderedSiblingPaths) }
        val activeSession = session
        val nowSec = nowUnixSecs()
        _uiState.update { it.copy(inMemoryFolderOrder = updatedMap) }
        safeLaunch {
            try {
                settingsRepository.setFolderOrder(updatedMap)
                if (activeSession != null && isSessionActiveOnIo(activeSession)) {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            if (session === activeSession && !activeSession.isLocked()) {
                                activeSession.setFolderOrder(parentPath, orderedSiblingPaths, nowSec)
                            }
                        }
                    }
                }
                _uiState.update { state ->
                    state.copy(
                        settings = state.settings.copy(folderOrder = updatedMap),
                        inMemoryFolderOrder = if (state.inMemoryFolderOrder == updatedMap) null else state.inMemoryFolderOrder,
                    )
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Commit folder order error: ${t.javaClass.simpleName}")
                _uiState.update { state ->
                    if (state.inMemoryFolderOrder == updatedMap) {
                        state.copy(inMemoryFolderOrder = null)
                    } else {
                        state
                    }
                }
                showToast("目录排序保存失败，请稍后重试", ToastKind.ERROR)
            }
        }
    }

    fun disableBiometricQuickUnlock() {
        onUserInteraction()
        safeLaunch {
            try {
                withContext(Dispatchers.IO) { keystoreVault.clearQuickUnlockSecret() }
                settingsRepository.setBiometricUnlockEnabled(false)
                showToast("已关闭生物识别快捷解锁")
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Disable biometric error: ${t.javaClass.simpleName}")
                showToast(mapErrorMessage(t), ToastKind.ERROR)
            }
        }
    }

    fun enableBiometricQuickUnlock(
        activity: FragmentActivity,
        masterPassword: String,
        onComplete: (Boolean) -> Unit,
    ) {
        onUserInteraction()
        if (masterPassword.isEmpty()) {
            showToast("请先输入当前主密码进行验证", isError = true)
            onComplete(false)
            return
        }
        if (!BiometricHelper.canAuthenticate(activity)) {
            showToast("当前设备未配置强生物识别", isError = true)
            onComplete(false)
            return
        }
        safeLaunch {
            _uiState.update { it.copy(isBusy = true) }
            val verified = withContext(Dispatchers.IO) {
                runCatching {
                    val ensuredId = deviceId.ifBlank { ensureResolvedDeviceId() }
                    val probe = FolioKeySession.openVault(vaultDir.absolutePath, masterPassword, ensuredId)
                    runCatching { probe.lock() }
                    runCatching { probe.close() }
                }
            }
            _uiState.update { it.copy(isBusy = false) }
            val verifyFailure = verified.exceptionOrNull()
            if (verifyFailure != null) {
                showToast(mapErrorMessage(verifyFailure), isError = true)
                onComplete(false)
                return@safeLaunch
            }

            bindBiometricCredential(activity, masterPassword) { bound ->
                if (bound) {
                    showToast("已启用硬件绑定生物识别快捷解锁")
                }
                onComplete(bound)
            }
        }
    }

    private fun bindBiometricCredential(
        activity: FragmentActivity,
        password: String,
        onDone: (Boolean) -> Unit,
    ) {
        safeLaunch {
            val cipherResult = withContext(Dispatchers.IO) {
                runCatching { keystoreVault.prepareQuickUnlockEncryptCipher() }
            }
            val encryptCipher = cipherResult.getOrNull()
            if (encryptCipher == null) {
                runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                showToast("无法初始化硬件安全密钥，请检查系统生物识别状态", isError = true)
                onDone(false)
                return@safeLaunch
            }
            if (!isActivitySafeForBiometric(activity)) {
                runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                onDone(false)
                return@safeLaunch
            }

            BiometricHelper.authenticate(
                activity = activity,
                title = "绑定生物识别快捷解锁",
                subtitle = "验证强生物识别以使用硬件密钥加密托管凭据",
                negativeButtonText = "取消",
                cryptoObject = BiometricPrompt.CryptoObject(encryptCipher),
                onSuccess = { cryptoResult ->
                    safeLaunch {
                        val activeCipher = cryptoResult?.cipher ?: encryptCipher
                        val bytes = password.toByteArray(Charsets.UTF_8)
                        val saved = try {
                            withContext(Dispatchers.IO) {
                                keystoreVault.saveQuickUnlockWithAuthenticatedCipher(activeCipher, bytes)
                            }
                            true
                        } catch (_: GeneralSecurityException) {
                            false
                        } catch (_: ProviderException) {
                            false
                        } catch (_: IOException) {
                            false
                        } catch (_: RuntimeException) {
                            false
                        } finally {
                            Arrays.fill(bytes, 0.toByte())
                        }
                        runCatching { settingsRepository.setBiometricUnlockEnabled(saved) }
                        if (!saved) {
                            showToast("硬件加密写入失败，已关闭快捷解锁", isError = true)
                        }
                        onDone(saved)
                    }
                },
                onError = { msg ->
                    safeLaunch {
                        runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                        showToast("生物识别绑定失败：$msg", isError = true)
                        onDone(false)
                    }
                },
                onCancelled = {
                    safeLaunch {
                        runCatching { settingsRepository.setBiometricUnlockEnabled(false) }
                        onDone(false)
                    }
                },
            )
        }
    }

    private suspend fun reloadWorkspace(activeSession: FolioKeySession) {
        val nowSec = nowUnixSecs()
        val snapshot = withContext(Dispatchers.IO) {
            if (session !== activeSession || activeSession.isLocked()) return@withContext null
            val entries = activeSession.listEntries()
            val folderTree = activeSession.getFolderTree()
            val otps = activeSession.getAllOtps(nowSec).associateBy { it.uuid }
            Triple(entries, folderTree, otps)
        } ?: return
        if (session !== activeSession) return
        updatePeriodBuckets(snapshot.first, nowSec)
        val validPaths = collectAllFolderPaths(snapshot.second.roots)
        _uiState.update { state ->
            val nextFilter = when (val current = state.activeFilter) {
                is VaultFilter.Folder -> if (current.path in validPaths) current else VaultFilter.All
                else -> current
            }
            state.copy(
                entries = snapshot.first,
                folderTree = snapshot.second,
                otps = snapshot.third,
                activeFilter = nextFilter,
            )
        }
    }

    private fun refreshOtpsNow() {
        val activeSession = session ?: return
        safeLaunch {
            val nowSec = nowUnixSecs()
            try {
                val otps = withContext(Dispatchers.IO) {
                    if (session !== activeSession || activeSession.isLocked()) return@withContext null
                    activeSession.getAllOtps(nowSec).associateBy { it.uuid }
                } ?: return@safeLaunch
                if (session !== activeSession) return@safeLaunch
                updatePeriodBuckets(_uiState.value.entries, nowSec)
                _uiState.update { it.copy(otps = otps) }
            } catch (t: Throwable) {
                if (t is FfiException.VaultLocked) {
                    lockVault(silent = true)
                }
            }
        }
    }

    private fun startOtpRolloverTicker() {
        otpTickerJob?.cancel()
        val expectedEpoch = sessionEpoch.get()
        otpTickerJob = safeLaunch {
            while (isActive) {
                val nowMs = System.currentTimeMillis()
                val delayToNextSec = (1_000L - (nowMs % 1_000L) + 15L).coerceIn(50L, 1_015L)
                delay(delayToNextSec)
                if (sessionEpoch.get() != expectedEpoch) break
                val activeSession = session ?: break
                val nowSec = nowUnixSecs()
                val currentEntries = _uiState.value.entries
                val currentBuckets = computePeriodBuckets(currentEntries, nowSec)
                val bucketChanged = currentBuckets.any { (period, bucket) ->
                    lastPeriodBuckets[period] != bucket
                }
                if (bucketChanged) {
                    runCatching {
                        withContext(Dispatchers.IO) {
                            if (session !== activeSession || sessionEpoch.get() != expectedEpoch || activeSession.isLocked()) {
                                return@withContext null
                            }
                            activeSession.getAllOtps(nowSec).associateBy { it.uuid }
                        }
                    }.onSuccess { updatedOtps ->
                        if (updatedOtps != null && sessionEpoch.get() == expectedEpoch && session === activeSession) {
                            lastPeriodBuckets = currentBuckets
                            _uiState.update { it.copy(otps = updatedOtps) }
                        }
                    }.onFailure { err ->
                        if (err is FfiException.VaultLocked && session === activeSession) {
                            lockVault(silent = true)
                        }
                    }
                }
            }
        }
    }

    private fun updatePeriodBuckets(entries: List<FfiVaultEntry>, nowSec: ULong) {
        lastPeriodBuckets = computePeriodBuckets(entries, nowSec)
    }

    private fun computePeriodBuckets(entries: List<FfiVaultEntry>, nowSec: ULong): Map<UInt, ULong> {
        val buckets = mutableMapOf<UInt, ULong>()
        for (entry in entries) {
            if ((entry.otpType == FfiOtpType.TOTP || entry.otpType == FfiOtpType.STEAM) && entry.period > 0u) {
                val period = entry.period
                if (period !in buckets) {
                    buckets[period] = nowSec / period.toULong()
                }
            }
        }
        return buckets
    }

    private fun collectAllFolderPaths(roots: List<FfiFolderNode>): Set<String> {
        if (roots.isEmpty()) return emptySet()
        val paths = mutableSetOf<String>()
        val stack = ArrayDeque<Pair<FfiFolderNode, Int>>()
        for (i in roots.lastIndex downTo 0) {
            stack.addLast(roots[i] to 0)
        }
        while (stack.isNotEmpty()) {
            val (node, depth) = stack.removeLast()
            paths.add(node.fullPath)
            if (depth < MAX_FOLDER_TRAVERSAL_DEPTH && node.children.isNotEmpty()) {
                val nextDepth = depth + 1
                for (i in node.children.lastIndex downTo 0) {
                    stack.addLast(node.children[i] to nextDepth)
                }
            }
        }
        return paths
    }

    private fun startInactivityMonitor() {
        inactivityTickerJob?.cancel()
        inactivityTickerJob = safeLaunch {
            while (isActive) {
                delay(5_000L)
                val state = _uiState.value
                if (state.lockState != LockState.UNLOCKED) break
                val timeoutMinutes = state.settings.autoLockMinutes
                if (timeoutMinutes > 0) {
                    val idleMs = SystemClock.elapsedRealtime() - lastInteractionElapsed
                    if (idleMs >= timeoutMinutes * 60_000L) {
                        lockVault(silent = true)
                        break
                    }
                }
            }
        }
    }

    private fun handleSessionError(t: Throwable) {
        if (t is FfiException.VaultLocked) {
            lockVault(silent = true)
            return
        }
        showToast(mapErrorMessage(t), isError = true)
    }

    fun showToastMessage(message: String, isError: Boolean = false) {
        showToast(message, if (isError) ToastKind.ERROR else ToastKind.SUCCESS)
    }

    private fun showToast(message: String, isError: Boolean) {
        showToast(message, if (isError) ToastKind.ERROR else ToastKind.SUCCESS)
    }

    private fun showToast(message: String, kind: ToastKind = ToastKind.SUCCESS) {
        val clean = message.trim()
        if (clean.isEmpty()) return
        val now = SystemClock.elapsedRealtime()
        val currentPill = _uiState.value.toastPill
        val isDuplicateWindow = currentPill != null &&
            lastToastText == clean &&
            lastToastKind == kind &&
            (now - lastToastAtElapsed) <= TOAST_DEDUPE_MS

        val seq = if (isDuplicateWindow && currentPill != null) {
            currentPill.seq
        } else {
            toastSeqCounter += 1
            toastSeqCounter
        }
        lastToastText = clean
        lastToastKind = kind
        lastToastAtElapsed = now

        if (!isDuplicateWindow) {
            _uiState.update { it.copy(toastPill = FolioToastState(text = clean, kind = kind, seq = seq)) }
        }

        val durationMs = if (kind == ToastKind.ERROR) TOAST_ERROR_DURATION_MS else TOAST_DEFAULT_DURATION_MS
        toastJob?.cancel()
        toastJob = safeLaunch {
            delay(durationMs)
            _uiState.update { state ->
                if (state.toastPill?.seq == seq) state.copy(toastPill = null) else state
            }
            toastJob = null
        }
    }

    private fun mapAegisImportError(
        t: Throwable,
        isEncrypted: Boolean,
        passwordProvided: Boolean,
    ): String = when (t) {
        is FfiException.InvalidPassword -> "导入密码错误，无法解密该备份文件，请检查后重试"
        is FfiException.CryptoException -> {
            val lower = t.detail.lowercase()
            val looksLikeWrongPassword = isEncrypted || passwordProvided ||
                listOf("decrypt", "password", "mac", "tag", "key", "slot", "aead", "cipher").any {
                    it in lower
                }
            if (looksLikeWrongPassword) {
                "导入密码错误，无法解密该备份文件，请检查后重试"
            } else {
                "备份解密失败，请检查文件或密码后重试"
            }
        }
        is FfiException.InvalidInput -> {
            val lower = t.detail.lowercase()
            if (listOf("json", "utf8", "utf-8", "parse", "format", "version", "db").any { it in lower }) {
                "文件格式无效，请选择正确的 Aegis JSON 备份文件"
            } else if (t.detail.containsCjk()) {
                t.detail
            } else {
                "文件格式无效，请选择正确的 Aegis JSON 备份文件"
            }
        }
        else -> mapErrorMessage(t)
    }

    private fun bucketsToFolderOrderMap(
        buckets: List<FfiFolderOrderBucket>,
    ): Map<String, List<String>> {
        if (buckets.isEmpty()) return emptyMap()
        val map = LinkedHashMap<String, List<String>>(buckets.size)
        for (bucket in buckets) {
            if (bucket.items.isNotEmpty()) {
                map[bucket.parentPath] = bucket.items
            }
        }
        return map
    }

    private suspend fun mirrorOrdersFromSessionToDataStore(activeSession: FolioKeySession) {
        val orders = withContext(Dispatchers.IO) {
            if (session !== activeSession || activeSession.isLocked()) return@withContext null
            activeSession.getEntryOrder() to bucketsToFolderOrderMap(activeSession.getFolderOrders())
        } ?: return
        val (metaEntryOrder, metaFolderOrder) = orders
        val currentSettings = _uiState.value.settings
        val entryChanged = metaEntryOrder != currentSettings.entryOrder
        val folderChanged = metaFolderOrder != currentSettings.folderOrder
        if (!entryChanged && !folderChanged) return

        settingsRepository.setOrders(
            entryOrder = if (entryChanged) metaEntryOrder else null,
            folderOrder = if (folderChanged) metaFolderOrder else null,
        )
        _uiState.update { state ->
            state.copy(
                settings = state.settings.copy(
                    entryOrder = if (entryChanged) metaEntryOrder else state.settings.entryOrder,
                    folderOrder = if (folderChanged) metaFolderOrder else state.settings.folderOrder,
                ),
                inMemoryEntryOrder = if (entryChanged) null else state.inMemoryEntryOrder,
                inMemoryFolderOrder = if (folderChanged) null else state.inMemoryFolderOrder,
            )
        }
    }

    private fun updatePresenceState() {
        val state = _uiState.value
        syncPresenceManager.updateDesiredState(
            isUnlocked = session != null && state.lockState == LockState.UNLOCKED,
            isForeground = isForeground,
            peers = state.trustedPeers,
        )
    }

    private fun cancelAllPeerSyncThrottleJobs() {
        val snapshot = peerSyncSlots.values.toList()
        peerSyncSlots.clear()
        snapshot.forEach { slot ->
            val throttleToCancel: Job?
            val syncToCancel: Job?
            synchronized(slot.stateLock) {
                slot.revoked = true
                throttleToCancel = slot.throttledJob
                slot.throttledJob = null
                syncToCancel = slot.activeSyncJob
                slot.activeSyncJob = null
                slot.pendingTrigger = false
                slot.inFlight = false
            }
            throttleToCancel?.cancel()
            syncToCancel?.cancel()
        }
    }

    private fun handleSignalSyncTrigger(
        peerDeviceId: String,
        @Suppress("UNUSED_PARAMETER") triggerId: String,
        reason: String,
        @Suppress("UNUSED_PARAMETER") triggeredAtUnix: ULong,
    ) {
        if (session == null || _uiState.value.lockState != LockState.UNLOCKED || !isForeground) return
        val slot = peerSyncSlots.computeIfAbsent(peerDeviceId) { PeerSyncSlot() }

        if (reason.equals("manual", ignoreCase = true)) {
            synchronized(slot.stateLock) {
                slot.throttledJob?.cancel()
                slot.throttledJob = null
            }
            enqueuePeerSync(
                peerDeviceId = peerDeviceId,
                silent = false,
                coalesceIfBusy = true,
            )
            return
        }

        // Default / "vault_changed": 5s throttle cooldown + silent merge without interrupting UI.
        synchronized(slot.stateLock) {
            val now = SystemClock.elapsedRealtime()
            val last = slot.lastVaultChangedSyncElapsed
            val elapsed = if (last == 0L) VAULT_CHANGED_COOLDOWN_MS else (now - last)
            if (elapsed >= VAULT_CHANGED_COOLDOWN_MS && !slot.inFlight && slot.throttledJob?.isActive != true) {
                slot.lastVaultChangedSyncElapsed = now
                enqueuePeerSync(
                    peerDeviceId = peerDeviceId,
                    silent = true,
                    coalesceIfBusy = true,
                )
            } else if (slot.throttledJob?.isActive != true) {
                val waitMs = (VAULT_CHANGED_COOLDOWN_MS - elapsed).coerceIn(500L, VAULT_CHANGED_COOLDOWN_MS)
                slot.throttledJob = safeLaunch {
                    delay(waitMs)
                    synchronized(slot.stateLock) {
                        slot.lastVaultChangedSyncElapsed = SystemClock.elapsedRealtime()
                        slot.throttledJob = null
                    }
                    if (session != null && _uiState.value.lockState == LockState.UNLOCKED && isForeground) {
                        enqueuePeerSync(
                            peerDeviceId = peerDeviceId,
                            silent = true,
                            coalesceIfBusy = true,
                        )
                    }
                }
            }
        }
    }

    private fun enqueuePeerSync(
        peerDeviceId: String,
        manualHost: String? = null,
        manualPort: Int? = null,
        silent: Boolean = false,
        coalesceIfBusy: Boolean = false,
    ) {
        if (session == null || _uiState.value.lockState != LockState.UNLOCKED) {
            if (!silent) showToast("保险库未解锁", isError = true)
            return
        }
        val slot = peerSyncSlots.computeIfAbsent(peerDeviceId) { PeerSyncSlot() }
        synchronized(slot.stateLock) {
            if (slot.revoked) return
            if (slot.inFlight) {
                if (coalesceIfBusy && manualHost == null) {
                    slot.pendingTrigger = true
                    if (!silent) slot.pendingSilent = false
                }
                return
            }
            slot.inFlight = true
        }

        val syncJob = safeLaunch(start = CoroutineStart.LAZY) {
            val myJob = coroutineContext[Job]
            slot.mutex.withLock {
                try {
                    var nextManualHost = manualHost
                    var nextManualPort = manualPort
                    var nextSilent = silent
                    while (true) {
                        val slotActive = synchronized(slot.stateLock) { !slot.revoked } &&
                            peerSyncSlots[peerDeviceId] === slot
                        val currentSession = session
                        if (!slotActive || currentSession == null || _uiState.value.lockState != LockState.UNLOCKED) {
                            synchronized(slot.stateLock) {
                                slot.pendingTrigger = false
                                slot.inFlight = false
                            }
                            break
                        }
                        runSinglePeerSyncLocked(
                            activeSession = currentSession,
                            slot = slot,
                            peerDeviceId = peerDeviceId,
                            manualHost = nextManualHost,
                            manualPort = nextManualPort,
                            silent = nextSilent,
                        )
                        val shouldContinue = synchronized(slot.stateLock) {
                            if (!slot.revoked && peerSyncSlots[peerDeviceId] === slot && slot.pendingTrigger) {
                                slot.pendingTrigger = false
                                val rerunSilent = slot.pendingSilent
                                slot.pendingSilent = true
                                nextManualHost = null
                                nextManualPort = null
                                nextSilent = rerunSilent
                                true
                            } else {
                                slot.inFlight = false
                                false
                            }
                        }
                        if (!shouldContinue) break
                    }
                } finally {
                    synchronized(slot.stateLock) {
                        if (slot.activeSyncJob === myJob) {
                            slot.activeSyncJob = null
                            slot.pendingTrigger = false
                            slot.inFlight = false
                        }
                    }
                }
            }
        }
        val shouldStart = synchronized(slot.stateLock) {
            if (slot.revoked || peerSyncSlots[peerDeviceId] !== slot) {
                slot.pendingTrigger = false
                slot.inFlight = false
                false
            } else {
                slot.activeSyncJob = syncJob
                true
            }
        }
        if (shouldStart) {
            syncJob.start()
        } else {
            syncJob.cancel()
        }
    }

    private suspend fun runSinglePeerSyncLocked(
        activeSession: FolioKeySession,
        slot: PeerSyncSlot,
        peerDeviceId: String,
        manualHost: String?,
        manualPort: Int?,
        silent: Boolean,
    ) {
        if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) {
            return
        }
        _uiState.update { it.copy(syncingPeerIds = it.syncingPeerIds + peerDeviceId) }
        try {
            val localId = withContext(Dispatchers.IO) {
                deviceId.ifBlank { ensureResolvedDeviceId() }
            }
            val liveMdns = _uiState.value.discoveredDesktops.firstOrNull { it.deviceId == peerDeviceId }

            val syncResult = withContext(Dispatchers.IO) {
                try {
                    if (session !== activeSession || activeSession.isLocked()) {
                        return@withContext Result.failure(FfiException.VaultLocked())
                    }
                    if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) {
                        return@withContext Result.failure(CancellationException())
                    }
                    val outcome = syncPeerRepository.withPeerLinkKey(peerDeviceId) { peer, linkKey ->
                        val cleanManualHost = manualHost?.trim()?.takeIf { it.isNotEmpty() }
                        val persistedHosts = peer.lastHosts
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .distinct()
                            .take(MAX_HOSTS_PER_CONNECT)

                        val attempts = LinkedHashSet<Pair<List<String>, Int>>()
                        if (cleanManualHost != null && manualPort != null && manualPort in 1..65535) {
                            attempts.add(listOf(cleanManualHost) to manualPort)
                        } else {
                            if (liveMdns != null) {
                                val mdnsCandidates = liveMdns.candidateEndpoints
                                    .ifEmpty { listOf(LanEndpointCandidate(liveMdns.host, liveMdns.port)) }
                                    .distinct()
                                for (candidate in mdnsCandidates) {
                                    val host = candidate.host.trim()
                                    if (host.isNotEmpty() && candidate.port in 1..65535) {
                                        attempts.add(listOf(host) to candidate.port)
                                    }
                                }
                            }
                            if (persistedHosts.isNotEmpty() && peer.lastPort in 1..65535) {
                                attempts.add(persistedHosts to peer.lastPort)
                            }
                        }

                        if (attempts.isEmpty()) {
                            throw FfiException.InvalidInput("未发现可用局域网地址，请手动指定 IP:Port 或重新扫码配对")
                        }

                        var succeededReport: com.antelopee.foliokey.ffi.FfiSyncReport? = null
                        var succeededHosts: List<String> = emptyList()
                        var succeededPort = 0
                        var lastError: Throwable? = null

                        for ((attemptHosts, attemptPort) in attempts) {
                            if (session !== activeSession || activeSession.isLocked()) {
                                throw FfiException.VaultLocked()
                            }
                            if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) {
                                throw CancellationException()
                            }
                            try {
                                val report = activeSession.syncWithDesktop(
                                    hosts = attemptHosts,
                                    port = attemptPort.toUShort(),
                                    localDeviceId = localId,
                                    expectedServerDeviceId = peer.peerDeviceId,
                                    linkKey = linkKey,
                                    nowUnix = nowUnixSecs(),
                                )
                                succeededReport = report
                                succeededHosts = (attemptHosts + persistedHosts)
                                    .map { it.trim() }
                                    .filter { it.isNotEmpty() }
                                    .distinct()
                                    .take(MAX_HOSTS_PER_CONNECT)
                                succeededPort = attemptPort
                                break
                            } catch (ce: CancellationException) {
                                throw ce
                            } catch (locked: FfiException.VaultLocked) {
                                throw locked
                            } catch (err: Throwable) {
                                lastError = err
                            }
                        }

                        val report = succeededReport
                            ?: throw (lastError ?: FfiException.NetworkException("同步连接失败"))

                        if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) {
                            throw CancellationException()
                        }
                        val refreshedPeers = syncPeerRepository.updatePeerLastSynced(
                            peerDeviceId = peer.peerDeviceId,
                            hosts = succeededHosts,
                            port = succeededPort,
                            syncedAtUnix = report.syncedAtUnix.toLong(),
                        )
                        Triple(report, refreshedPeers, peer.peerDeviceName)
                    } ?: throw FfiException.InvalidInput("未找到该电脑的本地配对凭据，请重新扫码配对")
                    Result.success(outcome)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (t: Throwable) {
                    Result.failure(t)
                }
            }

            syncResult.onSuccess { (report, refreshedPeers, peerName) ->
                if (!isSessionActiveOnIo(activeSession)) return
                if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) return
                try {
                    if (report.localChanged) {
                        reloadWorkspace(activeSession)
                    }
                    if (!isSessionActiveOnIo(activeSession)) return
                    if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) return
                    mirrorOrdersFromSessionToDataStore(activeSession)
                } catch (ce: CancellationException) {
                    throw ce
                } catch (err: Throwable) {
                    if (err is FfiException.VaultLocked) {
                        if (session === activeSession) {
                            lockVault(silent = true)
                        }
                        return
                    }
                    Log.w(TAG, "Post-sync refresh error: ${err.javaClass.simpleName}")
                    if (!silent) {
                        showToast(mapErrorMessage(err), ToastKind.ERROR)
                    }
                    return
                }
                if (!isSessionActiveOnIo(activeSession)) return
                if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) return
                val added = report.entriesAdded.toInt()
                val updated = report.entriesUpdated.toInt()
                val deleted = report.entriesDeleted.toInt()
                val parts = buildList(3) {
                    if (added > 0) add("新增 $added 项")
                    if (updated > 0) add("更新 $updated 项")
                    if (deleted > 0) add("删除 $deleted 项")
                }
                val summary = when {
                    parts.isNotEmpty() -> "已同步：${parts.joinToString("，")}"
                    report.localChanged -> "已同步最新排序与分组"
                    else -> "已是最新"
                }
                _uiState.update { state ->
                    state.copy(trustedPeers = refreshedPeers)
                }
                syncPresenceManager.notifyPeerEndpointUpdated(peerDeviceId)
                if (!silent) {
                    showToast("$peerName · $summary", ToastKind.SUCCESS)
                }
            }.onFailure { err ->
                if (err is FfiException.VaultLocked) {
                    if (session === activeSession) {
                        lockVault(silent = true)
                    }
                    return
                }
                if (synchronized(slot.stateLock) { slot.revoked } || peerSyncSlots[peerDeviceId] !== slot) return
                val msg = mapErrorMessage(err)
                if (!silent) {
                    showToast(msg, ToastKind.ERROR)
                }
            }
        } catch (ce: CancellationException) {
            throw ce
        } catch (t: Throwable) {
            if (t is FfiException.VaultLocked) {
                if (session === activeSession) {
                    lockVault(silent = true)
                }
            } else {
                Log.w(TAG, "Peer sync error: ${t.javaClass.simpleName}")
                if (!silent) {
                    showToast(mapErrorMessage(t), ToastKind.ERROR)
                }
            }
        } finally {
            _uiState.update { it.copy(syncingPeerIds = it.syncingPeerIds - peerDeviceId) }
        }
    }

    fun startLanDiscovery() {
        onUserInteraction()
        if (_uiState.value.lockState == LockState.UNLOCKED) {
            lanDiscoveryManager.start()
        }
    }

    fun stopLanDiscovery() {
        lanDiscoveryManager.stop()
    }

    fun refreshLanDiscovery() {
        onUserInteraction()
        if (_uiState.value.lockState == LockState.UNLOCKED) {
            lanDiscoveryManager.refresh()
        }
    }

    fun updateLocalDeviceName(name: String) {
        onUserInteraction()
        val trimmed = name.trim()
        if (trimmed.isEmpty()) {
            showToast("设备名称不能为空", isError = true)
            return
        }
        safeLaunch {
            try {
                settingsRepository.setLocalDeviceName(trimmed)
                showToast("本机同步名称已更新")
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Update device name error: ${t.javaClass.simpleName}")
                showToast(mapErrorMessage(t), ToastKind.ERROR)
            }
        }
    }

    fun routeScannedOrPastedUri(
        rawText: String,
        onOpenOtpEditor: (FfiEntryInput) -> Unit,
        onPairingReady: () -> Unit,
        onRejected: (String) -> Unit,
    ) {
        onUserInteraction()
        val expectedEpoch = sessionEpoch.get()
        safeLaunch {
            val routed = QrUriRouter.route(rawText, nowUnixSecs())
            if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != LockState.UNLOCKED) {
                return@safeLaunch
            }
            when (routed) {
                is QrRouteResult.OtpEntry -> {
                    _uiState.update { it.copy(prefillEntryInput = routed.input) }
                    onOpenOtpEditor(routed.input)
                }
                is QrRouteResult.PairingUri -> {
                    _uiState.update {
                        it.copy(pendingPairing = PendingPairingConfirmation(routed.rawUri, routed.info))
                    }
                    onPairingReady()
                }
                is QrRouteResult.Unsupported -> onRejected(routed.message)
                is QrRouteResult.Error -> onRejected(routed.message)
            }
        }
    }

    fun decodeQrFromGalleryUri(
        uri: Uri?,
        onOpenOtpEditor: (FfiEntryInput) -> Unit,
        onPairingReady: () -> Unit,
        onError: (String) -> Unit,
    ) {
        pickerExemptUntilElapsed = 0L
        onUserInteraction()
        if (uri == null) return
        val expectedEpoch = sessionEpoch.get()
        safeLaunch {
            val decoded = withContext(Dispatchers.IO) {
                runCatching {
                    QrImageDecoder.decodeFromUri(appContext.contentResolver, uri)
                }
            }
            if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != LockState.UNLOCKED) {
                return@safeLaunch
            }
            val raw = decoded.getOrNull()
            if (raw.isNullOrBlank()) {
                onError("图片中未识别到有效的二维码")
                return@safeLaunch
            }
            routeScannedOrPastedUri(
                rawText = raw,
                onOpenOtpEditor = onOpenOtpEditor,
                onPairingReady = onPairingReady,
                onRejected = onError,
            )
        }
    }

    fun clearPrefillEntryInput() {
        if (_uiState.value.prefillEntryInput != null) {
            _uiState.update { it.copy(prefillEntryInput = null) }
        }
    }

    fun dismissPendingPairing() {
        if (_uiState.value.pendingPairing != null) {
            _uiState.update { it.copy(pendingPairing = null) }
        }
    }

    fun confirmPendingPairing(onPaired: () -> Unit) {
        onUserInteraction()
        val pending = _uiState.value.pendingPairing ?: return
        if (_uiState.value.isPairing) return
        val expectedEpoch = sessionEpoch.get()
        safeLaunch {
            _uiState.update { it.copy(isPairing = true) }
            val (resolvedDeviceId, resolvedDeviceName) = try {
                val id = withContext(Dispatchers.IO) {
                    if (deviceId.isBlank() || !deviceId.startsWith(SettingsRepository.ANDROID_DEVICE_ID_PREFIX)) {
                        ensureResolvedDeviceId()
                    } else {
                        deviceId
                    }
                }
                val name = withContext(Dispatchers.IO) {
                    _uiState.value.settings.localDeviceName.ifBlank {
                        settingsRepository.ensureLocalDeviceName()
                    }
                }
                id to name
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                _uiState.update { it.copy(isPairing = false) }
                handleSessionError(t)
                return@safeLaunch
            }
            if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != LockState.UNLOCKED) {
                _uiState.update { it.copy(isPairing = false, pendingPairing = null) }
                return@safeLaunch
            }
            val pairResult = withContext(Dispatchers.IO) {
                try {
                    val res = pairWithDesktop(
                        pending.rawUri,
                        resolvedDeviceId,
                        resolvedDeviceName,
                        nowUnixSecs(),
                    )
                    val updatedPeers = try {
                        syncPeerRepository.upsertPeer(
                            peerDeviceId = res.peerDeviceId,
                            peerDeviceName = res.peerDeviceName,
                            linkKey = res.linkKey,
                            hosts = pending.info.hosts,
                            port = pending.info.port.toInt(),
                            pairedAtUnix = res.pairedAtUnix.toLong(),
                        )
                    } finally {
                        Arrays.fill(res.linkKey, 0.toByte())
                    }
                    Result.success(res.peerDeviceId to updatedPeers)
                } catch (t: Throwable) {
                    Result.failure(t)
                }
            }

            if (sessionEpoch.get() != expectedEpoch || _uiState.value.lockState != LockState.UNLOCKED) {
                _uiState.update { it.copy(isPairing = false, pendingPairing = null) }
                return@safeLaunch
            }
            pairResult.onSuccess { (peerId, peers) ->
                _uiState.update {
                    it.copy(
                        isPairing = false,
                        pendingPairing = null,
                        trustedPeers = peers,
                    )
                }
                updatePresenceState()
                showToast("配对成功，正在执行首次双向同步", ToastKind.INFO)
                onPaired()
                syncWithPeer(peerId)
            }.onFailure { err ->
                _uiState.update { it.copy(isPairing = false, pendingPairing = null) }
                handleSessionError(err)
            }
        }
    }

    fun syncWithPeer(
        peerDeviceId: String,
        manualHost: String? = null,
        manualPort: Int? = null,
    ) {
        onUserInteraction()
        enqueuePeerSync(
            peerDeviceId = peerDeviceId,
            manualHost = manualHost,
            manualPort = manualPort,
            silent = false,
            coalesceIfBusy = false,
        )
    }

    fun removeTrustedPeer(peerDeviceId: String) {
        onUserInteraction()
        peerSyncSlots.remove(peerDeviceId)?.let { slot ->
            val throttleToCancel: Job?
            val syncToCancel: Job?
            synchronized(slot.stateLock) {
                slot.revoked = true
                throttleToCancel = slot.throttledJob
                slot.throttledJob = null
                syncToCancel = slot.activeSyncJob
                slot.activeSyncJob = null
                slot.pendingTrigger = false
                slot.inFlight = false
            }
            throttleToCancel?.cancel()
            syncToCancel?.cancel()
        }
        _uiState.update { state ->
            state.copy(
                syncingPeerIds = state.syncingPeerIds - peerDeviceId,
                trustedPeers = state.trustedPeers.filterNot { it.peerDeviceId == peerDeviceId },
            )
        }
        updatePresenceState()
        safeLaunch {
            try {
                val updated = withContext(Dispatchers.IO) {
                    syncPeerRepository.removePeer(peerDeviceId)
                }
                _uiState.update { state ->
                    state.copy(
                        syncingPeerIds = state.syncingPeerIds - peerDeviceId,
                        trustedPeers = updated,
                    )
                }
                updatePresenceState()
                showToast("已解除电脑端配对", ToastKind.INFO)
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Remove peer error: ${t.javaClass.simpleName}")
                val restored = runCatching {
                    withContext(Dispatchers.IO) { syncPeerRepository.listPeers() }
                }.getOrNull()
                if (restored != null) {
                    _uiState.update { state -> state.copy(trustedPeers = restored) }
                    updatePresenceState()
                }
                showToast(mapErrorMessage(t), ToastKind.ERROR)
            }
        }
    }

    private fun String?.containsCjk(): Boolean =
        this != null && any { it in '\u4E00'..'\u9FFF' }

    private fun mapErrorMessage(t: Throwable): String = when (t) {
        is FfiException.InvalidPassword -> "主密码或备份密码不正确"
        is FfiException.VaultLocked -> "保险库已锁定，请重新解锁"
        is FfiException.VaultNotFound -> "未找到本地保险库文件"
        is FfiException.RemoteVaultLocked -> "电脑端保险库已锁定，请先在桌面端解锁后再同步"
        is FfiException.PairingExpired -> "配对二维码已过期，请在电脑端重新生成"
        is FfiException.SyncAuthFailed -> "设备身份认证失败，请解除配对后重新扫码绑定"
        is FfiException.InvalidInput -> {
            val lower = t.detail.lowercase()
            when {
                "sync_meta" in lower || "sync metadata" in lower || "sync meta" in lower || "fksm" in lower ->
                    "同步元数据已损坏或格式异常，无法打开保险库"
                t.detail.containsCjk() -> t.detail
                "secret" in lower || "base32" in lower -> "密钥格式无效，请检查后重试"
                "group" in lower || "folder" in lower -> "目录名称无效或不存在"
                "already exists" in lower -> "目标数据已存在"
                else -> "输入信息有误，请检查后重试"
            }
        }
        is FfiException.InvalidUri -> "无法识别该导入链接，请检查格式是否正确"
        is FfiException.IoException -> "本地保险库读写失败，请检查存储空间后重试"
        is FfiException.CryptoException -> {
            val lower = t.detail.lowercase()
            if ("sync_meta" in lower || "sync metadata" in lower || "sync meta" in lower || "fksm" in lower) {
                "同步元数据校验失败（可能已损坏或被篡改），请检查备份文件"
            } else {
                "数据加解密失败，请检查密码或重试"
            }
        }
        is FfiException.SyncMetaCorrupted -> "同步元数据已损坏或校验失败，可选择重建同步元数据以恢复解锁"
        is KeystoreTransientException -> "系统安全模块暂时不可用，请稍后重试"
        is FfiException.NetworkException -> "无法连接到电脑端，请确认处于同一 Wi-Fi 且桌面端已开启同步"
        is FfiException.ProtocolException -> {
            val upper = t.detail.uppercase()
            when {
                "UNKNOWN_PEER" in upper -> "电脑端已移除此手机的配对记录，请重新扫码配对"
                "PAIRING_INACTIVE" in upper -> "电脑端当前未开启配对窗口，请先在桌面端点击添加设备"
                "CLOCK_SKEW_EXCEEDED" in upper -> "手机与电脑系统时间偏差过大，请校准时间后重试"
                "INVALID_PROTOCOL" in upper -> "双端同步协议版本不兼容，请升级至同一版本"
                else -> "同步连接异常，请稍后重试"
            }
        }
        is FfiException.InternalException -> "发生意外错误，请稍后重试"
        is UnsatisfiedLinkError,
        is ExceptionInInitializerError,
        is NoClassDefFoundError -> FFI_INIT_ERROR_MESSAGE
        else -> when {
            t is RuntimeException && t.message?.contains("UniFFI", ignoreCase = true) == true -> FFI_INIT_ERROR_MESSAGE
            else -> t.message?.takeIf { it.isNotBlank() && it.containsCjk() } ?: "操作未完成，请稍后重试"
        }
    }

    private fun resolveDisplayName(resolver: ContentResolver, uri: Uri): String? {
        runCatching {
            resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) {
                        val name = cursor.getString(idx)
                        if (!name.isNullOrBlank()) return name
                    }
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')
    }

    private fun readStreamWithLimit(
        resolver: ContentResolver,
        uri: Uri,
        maxBytes: Int,
    ): ByteArray {
        val stream = resolver.openInputStream(uri)
            ?: throw SafeImportReadException("无法打开所选文件，请确认文件权限")
        stream.use { input ->
            val buffer = ByteArray(READ_CHUNK_BYTES)
            val out = ByteArrayOutputStream()
            var total = 0
            try {
                while (true) {
                    val read = input.read(buffer)
                    if (read < 0) break
                    total += read
                    if (total > maxBytes) {
                        throw SafeImportReadException("文件超过 16 MiB 安全上限，已中止读取")
                    }
                    out.write(buffer, 0, read)
                }
                val result = out.toByteArray()
                if (result.isEmpty()) {
                    throw SafeImportReadException("所选文件为空")
                }
                return result
            } finally {
                Arrays.fill(buffer, 0.toByte())
            }
        }
    }

    private fun nowUnixSecs(): ULong = (System.currentTimeMillis() / 1_000L).coerceAtLeast(0L).toULong()

    override fun onCleared() {
        super.onCleared()
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        syncPresenceManager.stopAll()
        lanDiscoveryManager.stopAll()
        cancelAllPeerSyncThrottleJobs()
        peerSyncSlots.clear()
        otpTickerJob?.cancel()
        inactivityTickerJob?.cancel()
        autoUpdateCheckJob?.cancel()
        copiedBadgeJob?.cancel()
        toastJob?.cancel()
        focusJob?.cancel()
        revealJobs.values.forEach { it.cancel() }
        revealJobs.clear()
        secureClipboard.clearNow()
        wipePendingSyncMetaRebuildPassword()
        wipeActiveQrMatrix()
        onboardingAegisBytes?.let { Arrays.fill(it, 0.toByte()) }
        onboardingAegisBytes = null
        workspaceAegisBytes?.let { Arrays.fill(it, 0.toByte()) }
        workspaceAegisBytes = null
        pendingExportPassword = null
        runCatching { session?.lock() }
        runCatching { session?.close() }
        session = null
    }

    companion object {
        private const val TAG = "VaultViewModel"
        private const val MAX_IMPORT_BYTES = 16 * 1024 * 1024
        private const val READ_CHUNK_BYTES = 8 * 1024
        private const val PICKER_EXEMPTION_MS = 120_000L
        private const val VAULT_CHANGED_COOLDOWN_MS = 5_000L
        private const val MAX_HOSTS_PER_CONNECT = 5
        private const val MAX_FOLDER_TRAVERSAL_DEPTH = 16
        private const val TOAST_DEFAULT_DURATION_MS = 2_200L
        private const val TOAST_ERROR_DURATION_MS = 4_200L
        private const val TOAST_DEDUPE_MS = 600L
        private const val AUTO_UPDATE_CHECK_DELAY_MS = 3_000L
        private const val AUTO_UPDATE_CHECK_INTERVAL_MS = 24L * 60L * 60L * 1_000L
        private const val FFI_INIT_ERROR_MESSAGE = "核心加密组件初始化失败，请重新安装或更新应用"
    }
}
