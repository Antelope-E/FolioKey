package com.antelopee.foliokey.sync

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.mapNotNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadFactory
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.resume

data class LanEndpointCandidate(
    val host: String,
    val port: Int,
)

data class DiscoveredLanDesktop(
    val deviceId: String,
    val deviceName: String,
    val host: String,
    val port: Int,
    val protocolVersion: String,
    val serviceName: String,
    val candidateEndpoints: List<LanEndpointCandidate> = listOf(LanEndpointCandidate(host, port)),
)

/**
 * Lifecycle-safe mDNS (`_foliokey-sync._tcp.`) discovery manager supporting both
 * Android 14+ (`registerServiceInfoCallback`) and Android 8-13 serialized `resolveService`,
 * with guaranteed `MulticastLock` release on `stop()`.
 */
class LanDiscoveryManager(context: Context) {

    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    private data class ResolvedServiceRecord(
        val deviceId: String,
        val deviceName: String,
        val protocolVersion: String,
        val serviceName: String,
        val candidates: List<LanEndpointCandidate>,
    )

    private val stateLock = Any()
    private val discoveredByServiceName = LinkedHashMap<String, ResolvedServiceRecord>()
    private val activeHolders = HashSet<String>()
    private val probeSeq = AtomicLong(0L)

    private val _discovered = MutableStateFlow<List<DiscoveredLanDesktop>>(emptyList())
    val discovered: StateFlow<List<DiscoveredLanDesktop>> = _discovered.asStateFlow()

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null
    private var discoveryGeneration: Long = 0L
    private val nsdThreadPool = ThreadPoolExecutor(
        0,
        1,
        30L,
        TimeUnit.SECONDS,
        LinkedBlockingQueue(),
        ThreadFactory { runnable ->
            Thread(runnable, "FolioKey-Nsd").apply { isDaemon = true }
        },
        ThreadPoolExecutor.DiscardPolicy(),
    )
    private val safeNsdExecutor = Executor { command ->
        runCatching {
            if (!nsdThreadPool.isShutdown) {
                nsdThreadPool.execute(command)
            }
        }
    }
    private val legacyExceptionHandler = CoroutineExceptionHandler { _, _ -> }
    private var legacyScope: CoroutineScope? = null
    private var legacyResolveChannel: Channel<NsdServiceInfo>? = null
    private var legacyWorkerJob: Job? = null
    private val api34Callbacks = ConcurrentHashMap<String, Any>()

    fun start(holderId: String = DEFAULT_UI_HOLDER) {
        val manager = nsdManager ?: return
        synchronized(stateLock) {
            activeHolders.add(holderId)
            if (discoveryListener != null) return
            startLocked(manager)
        }
    }

    fun stop(holderId: String = DEFAULT_UI_HOLDER) {
        synchronized(stateLock) {
            activeHolders.remove(holderId)
            if (activeHolders.isEmpty()) {
                stopLocked()
            }
        }
    }

    fun stopAll() {
        synchronized(stateLock) {
            activeHolders.clear()
            stopLocked()
        }
    }

    fun refresh() {
        val manager = nsdManager ?: return
        synchronized(stateLock) {
            if (activeHolders.isEmpty()) {
                activeHolders.add(DEFAULT_UI_HOLDER)
            }
            stopLocked()
            startLocked(manager)
        }
    }

    /**
     * Runs at most one short-lived bounded mDNS probe for [targetPeerDeviceId].
     * Reuses the live discovery stream cleanly when another holder (such as `LanSyncScreen`)
     * is already scanning, and releases `MulticastLock` immediately when no holders remain.
     */
    suspend fun discoverPeerOnce(
        targetPeerDeviceId: String,
        timeoutMs: Long = MDNS_SINGLE_SHOT_TIMEOUT_MS,
    ): DiscoveredLanDesktop? {
        discovered.value.firstOrNull { it.deviceId == targetPeerDeviceId }?.let { return it }
        val holderId = "probe:${probeSeq.incrementAndGet()}"
        start(holderId)
        return try {
            withTimeoutOrNull(timeoutMs) {
                discovered
                    .mapNotNull { list -> list.firstOrNull { it.deviceId == targetPeerDeviceId } }
                    .first()
            }
        } finally {
            stop(holderId)
        }
    }

    private fun startLocked(manager: NsdManager) {
        val mLock = (wifiManager?.createMulticastLock(MULTICAST_LOCK_TAG))?.apply {
            setReferenceCounted(false)
            runCatching { acquire() }
        }
        multicastLock = mLock
        discoveredByServiceName.clear()
        publishDiscoveredLocked()

        discoveryGeneration += 1L
        val generation = discoveryGeneration

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val job = SupervisorJob()
            val scope = CoroutineScope(job + Dispatchers.IO + legacyExceptionHandler)
            val channel = Channel<NsdServiceInfo>(
                capacity = LEGACY_RESOLVE_CHANNEL_CAPACITY,
                onBufferOverflow = BufferOverflow.DROP_OLDEST,
            )
            legacyScope = scope
            legacyResolveChannel = channel
            legacyWorkerJob = scope.launch {
                for (pending in channel) {
                    val resolved = try {
                        withTimeoutOrNull(RESOLVE_TIMEOUT_MS) {
                            resolveOneLegacy(manager, pending)
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        null
                    }
                    if (resolved != null) {
                        runCatching { handleResolvedService(resolved, generation) }
                    }
                }
            }
        }

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) {
                synchronized(stateLock) {
                    if (discoveryListener === this) {
                        _isScanning.value = true
                    }
                }
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!matchesServiceType(serviceInfo.serviceType)) return
                val isCurrent = synchronized(stateLock) {
                    discoveryListener === this && discoveryGeneration == generation
                }
                if (!isCurrent) return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    registerApi34InfoCallback(manager, safeNsdExecutor, serviceInfo, generation)
                } else {
                    legacyResolveChannel?.trySend(serviceInfo)
                }
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                val key = serviceInfo.serviceName ?: return
                val isCurrent = synchronized(stateLock) {
                    val current = discoveryListener === this
                    if (current && discoveredByServiceName.remove(key) != null) {
                        publishDiscoveredLocked()
                    }
                    current
                }
                if (isCurrent && Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    unregisterApi34InfoCallback(manager, key)
                }
            }

            override fun onDiscoveryStopped(serviceType: String) {
                synchronized(stateLock) {
                    if (discoveryListener === this) {
                        _isScanning.value = false
                    }
                }
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                synchronized(stateLock) {
                    if (discoveryListener === this) {
                        activeHolders.clear()
                        stopLocked()
                    }
                }
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                synchronized(stateLock) {
                    if (discoveryListener === this) {
                        activeHolders.clear()
                        stopLocked()
                    }
                }
            }
        }

        discoveryListener = listener
        _isScanning.value = true
        try {
            manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: Throwable) {
            activeHolders.clear()
            stopLocked()
        }
    }

    private fun stopLocked() {
        val manager = nsdManager
        val listener = discoveryListener
        discoveryListener = null
        discoveryGeneration += 1L
        _isScanning.value = false

        if (manager != null && listener != null) {
            runCatching { manager.stopServiceDiscovery(listener) }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && manager != null) {
            val keys = api34Callbacks.keys.toList()
            keys.forEach { key ->
                unregisterApi34InfoCallback(manager, key)
            }
        } else {
            api34Callbacks.clear()
        }

        legacyResolveChannel?.close()
        legacyResolveChannel = null
        legacyWorkerJob?.cancel()
        legacyWorkerJob = null
        legacyScope = null

        // Keep reusable 0-core-thread safe executor alive so late API 34+ unregister callbacks
        // dispatched on Binder threads never trigger RejectedExecutionException.
        discoveredByServiceName.clear()
        publishDiscoveredLocked()

        val mLock = multicastLock
        multicastLock = null
        if (mLock != null) {
            runCatching {
                if (mLock.isHeld) {
                    mLock.release()
                }
            }
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun registerApi34InfoCallback(
        manager: NsdManager,
        executor: Executor,
        serviceInfo: NsdServiceInfo,
        generation: Long,
    ) {
        val key = serviceInfo.serviceName ?: return
        unregisterApi34InfoCallback(manager, key)
        val callback = object : NsdManager.ServiceInfoCallback {
            override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) {
                api34Callbacks.remove(key, this)
            }

            override fun onServiceUpdated(updatedInfo: NsdServiceInfo) {
                val active = synchronized(stateLock) { discoveryGeneration == generation }
                if (!active) return
                runCatching { handleResolvedService(updatedInfo, generation) }
            }

            override fun onServiceLost() {
                synchronized(stateLock) {
                    if (discoveryGeneration == generation && discoveredByServiceName.remove(key) != null) {
                        publishDiscoveredLocked()
                    }
                }
            }

            override fun onServiceInfoCallbackUnregistered() {
                api34Callbacks.remove(key, this)
            }
        }
        val accepted = synchronized(stateLock) {
            if (discoveryGeneration != generation) {
                false
            } else if (!api34Callbacks.containsKey(key) && api34Callbacks.size >= MAX_API34_CALLBACKS) {
                false
            } else {
                api34Callbacks[key] = callback
                true
            }
        }
        if (!accepted) return
        try {
            manager.registerServiceInfoCallback(serviceInfo, executor, callback)
        } catch (_: Throwable) {
            api34Callbacks.remove(key, callback)
        }
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private fun unregisterApi34InfoCallback(manager: NsdManager, key: String) {
        val removed = api34Callbacks.remove(key) as? NsdManager.ServiceInfoCallback ?: return
        runCatching { manager.unregisterServiceInfoCallback(removed) }
    }

    private suspend fun resolveOneLegacy(
        manager: NsdManager,
        target: NsdServiceInfo,
    ): NsdServiceInfo? = suspendCancellableCoroutine { cont ->
        val listener = object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                if (cont.isActive) cont.resume(null)
            }

            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                if (cont.isActive) cont.resume(serviceInfo)
            }
        }
        try {
            @Suppress("DEPRECATION")
            manager.resolveService(target, listener)
        } catch (_: Throwable) {
            if (cont.isActive) cont.resume(null)
        }
    }

    private fun handleResolvedService(info: NsdServiceInfo, generation: Long) {
        val ver = readTxtAttr(info, "ver")
        val deviceId = readTxtAttr(info, "id")
        val deviceName = readTxtAttr(info, "name").ifBlank { info.serviceName.orEmpty() }
        val port = info.port
        val hosts = extractIpv4Hosts(info)
        if (hosts.isEmpty()) return

        if (ver != SUPPORTED_TXT_VERSION || deviceId.isBlank() || port !in 1..65535) {
            return
        }

        val key = info.serviceName?.ifBlank { deviceId } ?: deviceId
        val candidates = hosts.map { LanEndpointCandidate(host = it, port = port) }
        val record = ResolvedServiceRecord(
            deviceId = deviceId,
            deviceName = deviceName.ifBlank { deviceId },
            protocolVersion = ver,
            serviceName = key,
            candidates = candidates,
        )
        synchronized(stateLock) {
            if (discoveryGeneration != generation) return
            if (!discoveredByServiceName.containsKey(key) &&
                discoveredByServiceName.size >= MAX_DISCOVERED_SERVICES
            ) {
                return
            }
            discoveredByServiceName[key] = record
            publishDiscoveredLocked()
        }
    }

    private fun publishDiscoveredLocked() {
        val merged = LinkedHashMap<String, DiscoveredLanDesktop>()
        for (record in discoveredByServiceName.values) {
            val existing = merged[record.deviceId]
            if (existing == null) {
                val boundedCandidates = record.candidates
                    .distinct()
                    .take(MAX_CANDIDATE_ENDPOINTS_PER_DEVICE)
                val primary = boundedCandidates.firstOrNull() ?: continue
                merged[record.deviceId] = DiscoveredLanDesktop(
                    deviceId = record.deviceId,
                    deviceName = record.deviceName,
                    host = primary.host,
                    port = primary.port,
                    protocolVersion = record.protocolVersion,
                    serviceName = record.serviceName,
                    candidateEndpoints = boundedCandidates,
                )
            } else if (existing.candidateEndpoints.size < MAX_CANDIDATE_ENDPOINTS_PER_DEVICE) {
                val combined = (existing.candidateEndpoints + record.candidates)
                    .distinct()
                    .take(MAX_CANDIDATE_ENDPOINTS_PER_DEVICE)
                if (combined.size != existing.candidateEndpoints.size) {
                    merged[record.deviceId] = existing.copy(candidateEndpoints = combined)
                }
            }
        }
        _discovered.value = merged.values.sortedBy { it.deviceName.lowercase() }
    }

    private fun readTxtAttr(info: NsdServiceInfo, key: String): String {
        val raw = info.attributes?.get(key) ?: return ""
        return runCatching { raw.toString(Charsets.UTF_8).trim() }.getOrDefault("")
    }

    private fun extractIpv4Hosts(info: NsdServiceInfo): List<String> {
        val candidates: List<InetAddress> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            info.hostAddresses
        } else {
            @Suppress("DEPRECATION")
            listOfNotNull(info.host)
        }
        val out = LinkedHashSet<String>()
        for (addr in candidates) {
            if (!isRfc1918PrivateIpv4(addr)) continue
            val hostStr = addr.hostAddress?.substringBefore('%')?.trim()
            if (!hostStr.isNullOrEmpty()) {
                out.add(hostStr)
                if (out.size >= MAX_CANDIDATE_ENDPOINTS_PER_DEVICE) break
            }
        }
        return out.toList()
    }

    private fun isRfc1918PrivateIpv4(addr: InetAddress): Boolean {
        if (addr !is Inet4Address ||
            addr.isLoopbackAddress ||
            addr.isAnyLocalAddress ||
            addr.isMulticastAddress ||
            addr.isLinkLocalAddress
        ) {
            return false
        }
        val bytes = addr.address
        if (bytes.size != 4) return false
        val o0 = bytes[0].toInt() and 0xFF
        val o1 = bytes[1].toInt() and 0xFF
        return o0 == 10 ||
            (o0 == 172 && o1 in 16..31) ||
            (o0 == 192 && o1 == 168)
    }

    private fun matchesServiceType(serviceType: String?): Boolean {
        val normalized = serviceType?.trim()?.trimEnd('.')?.lowercase() ?: return false
        return normalized == SERVICE_TYPE_NO_TRAILING_DOT
    }

    companion object {
        const val SERVICE_TYPE = "_foliokey-sync._tcp."
        const val DEFAULT_UI_HOLDER = "ui_lan_sync"
        const val MDNS_SINGLE_SHOT_TIMEOUT_MS = 4_000L
        private const val SERVICE_TYPE_NO_TRAILING_DOT = "_foliokey-sync._tcp"
        private const val SUPPORTED_TXT_VERSION = "1"
        private const val MULTICAST_LOCK_TAG = "foliokey:lan_sync_mdns"
        private const val RESOLVE_TIMEOUT_MS = 4_000L
        private const val MAX_DISCOVERED_SERVICES = 64
        private const val MAX_API34_CALLBACKS = 64
        private const val LEGACY_RESOLVE_CHANNEL_CAPACITY = 64
        private const val MAX_CANDIDATE_ENDPOINTS_PER_DEVICE = 8
    }
}
