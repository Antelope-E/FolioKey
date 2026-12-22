package com.antelopee.foliokey.sync

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import com.antelopee.foliokey.ffi.FfiException
import com.antelopee.foliokey.ffi.FfiSignalClient
import com.antelopee.foliokey.ffi.FfiSignalEvent
import com.antelopee.foliokey.security.SyncPeerRepository
import com.antelopee.foliokey.security.TrustedPeerUiModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineExceptionHandler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.coroutineContext

/**
 * Mobile-initiated reverse LAN signaling manager for power-saving foreground presence.
 *
 * - Runs ONLY while vault is unlocked, app is in foreground, and at least one peer is paired.
 * - Connects directly via cached `(lastHosts, lastPort)` first with zero `MulticastLock`.
 * - Falls back at most once per failed attempt to a bounded 4s mDNS probe (sharing live discovery
 *   if `LanSyncScreen` is open, otherwise releasing `MulticastLock` immediately after discovery).
 * - Uses exponential backoff (`5s -> 15s -> 30s -> 60s`), interrupted immediately when Wi-Fi
 *   recovers/switches or when a peer endpoint is updated manually.
 * - Synchronously calls `FfiSignalClient.disconnect()` on every active connection in [stopAll].
 */
class SyncPresenceManager(
    context: Context,
    private val scope: CoroutineScope,
    private val syncPeerRepository: SyncPeerRepository,
    private val lanDiscoveryManager: LanDiscoveryManager,
    private val resolveLocalDeviceId: suspend () -> String,
    private val onSyncTrigger: (
        peerDeviceId: String,
        triggerId: String,
        reason: String,
        triggeredAtUnix: ULong,
    ) -> Unit,
) {

    private sealed interface ConnectAttemptResult {
        data class Connected(val client: FfiSignalClient) : ConnectAttemptResult
        data class NetworkFailed(val savedHosts: List<String>) : ConnectAttemptResult
        data object EndpointMissing : ConnectAttemptResult
        data object TemporaryRejected : ConnectAttemptResult
        data object AuthOrFatalFailure : ConnectAttemptResult
        data object PeerRemoved : ConnectAttemptResult
    }

    private val appContext = context.applicationContext
    private val connectivityManager =
        appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val stateLock = Any()

    private val cleanupExceptionHandler = CoroutineExceptionHandler { _, _ -> }
    private val loopExceptionHandler = CoroutineExceptionHandler { _, throwable ->
        if (throwable !is CancellationException) {
            Log.w(TAG, "Presence loop uncaught: ${throwable.javaClass.simpleName}")
        }
    }
    private val cleanupScope = CoroutineScope(SupervisorJob() + Dispatchers.IO + cleanupExceptionHandler)

    @Volatile
    private var running: Boolean = false
    private var targetPeerIds: Set<String> = emptySet()
    private val peerJobs = HashMap<String, Job>()
    private val resetChannels = ConcurrentHashMap<String, Channel<Unit>>()
    private val activeClients = ConcurrentHashMap<String, FfiSignalClient>()

    private val _connectedPeerIds = MutableStateFlow<Set<String>>(emptySet())
    val connectedPeerIds: StateFlow<Set<String>> = _connectedPeerIds.asStateFlow()

    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var activeWifiNetwork: Network? = null

    fun updateDesiredState(
        isUnlocked: Boolean,
        isForeground: Boolean,
        peers: List<TrustedPeerUiModel>,
    ) {
        val shouldRun = isUnlocked && isForeground && peers.isNotEmpty()
        if (!shouldRun) {
            stopAll()
            return
        }

        val clientsToDisconnect = mutableListOf<FfiSignalClient>()
        val jobsToCancel = mutableListOf<Job>()
        val channelsToClose = mutableListOf<Channel<Unit>>()

        synchronized(stateLock) {
            running = true
            registerWifiCallbackLocked()

            val newIds = peers.mapTo(HashSet(peers.size * 2)) { it.peerDeviceId }
            targetPeerIds = newIds

            val removedIds = peerJobs.keys.filter { it !in newIds }
            for (removedId in removedIds) {
                activeClients.remove(removedId)?.let { clientsToDisconnect.add(it) }
                peerJobs.remove(removedId)?.let { jobsToCancel.add(it) }
                resetChannels.remove(removedId)?.let { channelsToClose.add(it) }
            }

            for (peerId in newIds) {
                if (peerId !in peerJobs) {
                    val ch = Channel<Unit>(Channel.CONFLATED)
                    resetChannels[peerId] = ch
                    peerJobs[peerId] = scope.launch(Dispatchers.IO + loopExceptionHandler) {
                        runPeerLoop(peerId, ch)
                    }
                }
            }
            publishConnectedPeersLocked()
        }

        closeClientsAsync(clientsToDisconnect)
        for (job in jobsToCancel) {
            job.cancel()
        }
        for (ch in channelsToClose) {
            ch.close()
        }
    }

    fun notifyPeerEndpointUpdated(peerDeviceId: String) {
        if (!running) return
        if (!activeClients.containsKey(peerDeviceId)) {
            resetChannels[peerDeviceId]?.trySend(Unit)
        }
    }

    fun stopAll() {
        val clientsToDisconnect: List<FfiSignalClient>
        val jobsToCancel: List<Job>
        val channelsToClose: List<Channel<Unit>>
        val callbackToUnregister: ConnectivityManager.NetworkCallback?

        synchronized(stateLock) {
            running = false
            targetPeerIds = emptySet()

            clientsToDisconnect = activeClients.values.toList()
            activeClients.clear()

            jobsToCancel = peerJobs.values.toList()
            peerJobs.clear()

            channelsToClose = resetChannels.values.toList()
            resetChannels.clear()

            callbackToUnregister = wifiCallback
            wifiCallback = null
            activeWifiNetwork = null

            _connectedPeerIds.value = emptySet()
        }

        if (callbackToUnregister != null) {
            runCatching { connectivityManager?.unregisterNetworkCallback(callbackToUnregister) }
        }
        closeClientsAsync(clientsToDisconnect)
        for (job in jobsToCancel) {
            job.cancel()
        }
        for (ch in channelsToClose) {
            ch.close()
        }
    }

    private fun closeClientsAsync(clients: List<FfiSignalClient>) {
        if (clients.isEmpty()) return
        cleanupScope.launch {
            for (client in clients) {
                runCatching { client.disconnect() }
                runCatching { client.close() }
            }
        }
    }

    private fun registerWifiCallbackLocked() {
        val cm = connectivityManager ?: return
        if (wifiCallback != null) return

        activeWifiNetwork = currentActiveWifiNetwork(cm)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val channelsToWake: List<Channel<Unit>>? = synchronized(stateLock) {
                    if (!running) return@synchronized null
                    val changedOrRecovered = activeWifiNetwork == null || activeWifiNetwork != network
                    activeWifiNetwork = network
                    if (changedOrRecovered) resetChannels.values.toList() else null
                }
                channelsToWake?.forEach { it.trySend(Unit) }
            }

            override fun onLost(network: Network) {
                synchronized(stateLock) {
                    if (activeWifiNetwork == network) {
                        activeWifiNetwork = null
                    }
                }
            }
        }

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .build()
        val registered = runCatching {
            cm.registerNetworkCallback(request, callback)
            true
        }.getOrDefault(false)
        if (registered) {
            wifiCallback = callback
        }
    }

    private fun currentActiveWifiNetwork(cm: ConnectivityManager): Network? {
        val active = runCatching { cm.activeNetwork }.getOrNull() ?: return null
        val caps = runCatching { cm.getNetworkCapabilities(active) }.getOrNull() ?: return null
        return if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) active else null
    }

    private fun publishConnectedPeersLocked() {
        _connectedPeerIds.value = activeClients.keys.toSet()
    }

    private suspend fun runPeerLoop(peerDeviceId: String, resetChannel: Channel<Unit>) {
        var backoffIndex = 0

        while (coroutineContext.isActive && running) {
            try {
                val stillTargeted = synchronized(stateLock) {
                    running && peerDeviceId in targetPeerIds
                }
                if (!stillTargeted) return

                while (resetChannel.tryReceive().isSuccess) {
                    // Drain coalesced wakeups before initiating a fresh connection attempt.
                }

                val localId = runCatching { resolveLocalDeviceId() }.getOrNull()?.trim().orEmpty()
                if (localId.isEmpty()) return

                // Phase 1: Zero-mDNS direct connection using cached endpoint.
                var attempt = connectWithCachedEndpoint(peerDeviceId, localId)

                // Phase 2: Bounded 4s single-shot mDNS fallback ONLY when direct connect cannot reach host.
                if ((attempt is ConnectAttemptResult.NetworkFailed || attempt is ConnectAttemptResult.EndpointMissing) &&
                    running &&
                    coroutineContext.isActive
                ) {
                    val savedHosts = (attempt as? ConnectAttemptResult.NetworkFailed)?.savedHosts.orEmpty()
                    val discovered = lanDiscoveryManager.discoverPeerOnce(
                        targetPeerDeviceId = peerDeviceId,
                        timeoutMs = MDNS_FALLBACK_TIMEOUT_MS,
                    )
                    if (discovered != null && running && coroutineContext.isActive) {
                        val mergedHosts = (listOf(discovered.host) + savedHosts)
                            .map { it.trim() }
                            .filter { it.isNotEmpty() }
                            .distinct()
                            .take(MAX_HOSTS_PER_CONNECT)
                        syncPeerRepository.updatePeerEndpoint(
                            peerDeviceId = peerDeviceId,
                            hosts = mergedHosts,
                            port = discovered.port,
                        )
                        attempt = connectWithExplicitEndpoint(
                            peerDeviceId = peerDeviceId,
                            localId = localId,
                            hosts = mergedHosts,
                            port = discovered.port,
                        )
                    }
                }

                if (attempt is ConnectAttemptResult.Connected) {
                    backoffIndex = 0
                    while (resetChannel.tryReceive().isSuccess) {
                        // Discard triggers accumulated while connecting.
                    }

                    val client = attempt.client
                    val registered = synchronized(stateLock) {
                        if (running && peerDeviceId in targetPeerIds) {
                            activeClients[peerDeviceId] = client
                            publishConnectedPeersLocked()
                            true
                        } else {
                            false
                        }
                    }
                    if (!registered) {
                        closeClientsAsync(listOf(client))
                        return
                    }

                    try {
                        while (coroutineContext.isActive && running) {
                            val event = client.nextEvent(HEARTBEAT_INTERVAL_MS)
                            when (event) {
                                is FfiSignalEvent.SyncTrigger -> {
                                    onSyncTrigger(
                                        peerDeviceId,
                                        event.triggerId,
                                        event.reason,
                                        event.triggeredAtUnix,
                                    )
                                }

                                FfiSignalEvent.HeartbeatAck -> continue
                                FfiSignalEvent.Closed -> break
                            }
                        }
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (_: Throwable) {
                        // Closed, timed out, or network dropped; fall through to clean disconnect + backoff.
                    } finally {
                        synchronized(stateLock) {
                            activeClients.remove(peerDeviceId, client)
                            publishConnectedPeersLocked()
                        }
                        runCatching { client.disconnect() }
                        runCatching { client.close() }
                    }

                    if (!running || !coroutineContext.isActive) return
                } else {
                    when (attempt) {
                        ConnectAttemptResult.PeerRemoved -> return
                        ConnectAttemptResult.AuthOrFatalFailure -> {
                            backoffIndex = BACKOFF_MS.lastIndex
                        }

                        is ConnectAttemptResult.NetworkFailed,
                        ConnectAttemptResult.EndpointMissing,
                        ConnectAttemptResult.TemporaryRejected,
                        is ConnectAttemptResult.Connected -> Unit
                    }
                }
            } catch (ce: CancellationException) {
                throw ce
            } catch (t: Throwable) {
                Log.w(TAG, "Presence iteration error: ${t.javaClass.simpleName}")
            }

            if (!running || !coroutineContext.isActive) return

            val waitMs = BACKOFF_MS[backoffIndex.coerceIn(0, BACKOFF_MS.lastIndex)]
            if (backoffIndex < BACKOFF_MS.lastIndex) {
                backoffIndex += 1
            }

            val wokeEarly = withTimeoutOrNull(waitMs) {
                resetChannel.receive()
                true
            } ?: false
            if (wokeEarly) {
                backoffIndex = 0
            }
        }
    }

    private fun connectWithCachedEndpoint(
        peerDeviceId: String,
        localId: String,
    ): ConnectAttemptResult = try {
        val result = syncPeerRepository.withPeerLinkKey(peerDeviceId) { peer, linkKey ->
            try {
                val hosts = peer.lastHosts.map { it.trim() }.filter { it.isNotEmpty() }.distinct().take(MAX_HOSTS_PER_CONNECT)
                if (hosts.isEmpty() || peer.lastPort !in 1..65535) {
                    ConnectAttemptResult.EndpointMissing
                } else {
                    connectClientInternal(
                        hosts = hosts,
                        port = peer.lastPort,
                        localId = localId,
                        expectedServerDeviceId = peer.peerDeviceId,
                        linkKey = linkKey,
                        savedHosts = hosts,
                    )
                }
            } finally {
                Arrays.fill(linkKey, 0.toByte())
            }
        }
        result ?: ConnectAttemptResult.PeerRemoved
    } catch (ce: CancellationException) {
        throw ce
    } catch (_: Throwable) {
        ConnectAttemptResult.NetworkFailed(emptyList())
    }

    private fun connectWithExplicitEndpoint(
        peerDeviceId: String,
        localId: String,
        hosts: List<String>,
        port: Int,
    ): ConnectAttemptResult = try {
        val result = syncPeerRepository.withPeerLinkKey(peerDeviceId) { peer, linkKey ->
            try {
                if (hosts.isEmpty() || port !in 1..65535) {
                    ConnectAttemptResult.EndpointMissing
                } else {
                    connectClientInternal(
                        hosts = hosts,
                        port = port,
                        localId = localId,
                        expectedServerDeviceId = peer.peerDeviceId,
                        linkKey = linkKey,
                        savedHosts = peer.lastHosts,
                    )
                }
            } finally {
                Arrays.fill(linkKey, 0.toByte())
            }
        }
        result ?: ConnectAttemptResult.PeerRemoved
    } catch (ce: CancellationException) {
        throw ce
    } catch (_: Throwable) {
        ConnectAttemptResult.NetworkFailed(hosts)
    }

    private fun connectClientInternal(
        hosts: List<String>,
        port: Int,
        localId: String,
        expectedServerDeviceId: String,
        linkKey: ByteArray,
        savedHosts: List<String>,
    ): ConnectAttemptResult = try {
        val client = FfiSignalClient.connect(
            hosts = hosts,
            port = port.toUShort(),
            localDeviceId = localId,
            expectedServerDeviceId = expectedServerDeviceId,
            linkKey = linkKey,
            nowUnix = nowUnixSecs(),
        )
        ConnectAttemptResult.Connected(client)
    } catch (_: FfiException.RemoteVaultLocked) {
        ConnectAttemptResult.TemporaryRejected
    } catch (_: FfiException.SyncAuthFailed) {
        ConnectAttemptResult.AuthOrFatalFailure
    } catch (proto: FfiException.ProtocolException) {
        val upper = proto.detail.uppercase()
        if ("UNKNOWN_PEER" in upper || "INVALID_PROTOCOL" in upper) {
            ConnectAttemptResult.AuthOrFatalFailure
        } else {
            ConnectAttemptResult.TemporaryRejected
        }
    } catch (_: FfiException.NetworkException) {
        ConnectAttemptResult.NetworkFailed(savedHosts)
    } catch (_: FfiException.IoException) {
        ConnectAttemptResult.NetworkFailed(savedHosts)
    } catch (_: Throwable) {
        ConnectAttemptResult.NetworkFailed(savedHosts)
    }

    private fun nowUnixSecs(): ULong =
        (System.currentTimeMillis() / 1_000L).coerceAtLeast(0L).toULong()

    companion object {
        private const val TAG = "SyncPresenceManager"
        private val HEARTBEAT_INTERVAL_MS: UInt = 25_000u
        private const val MDNS_FALLBACK_TIMEOUT_MS = 4_000L
        private const val MAX_HOSTS_PER_CONNECT = 5
        private val BACKOFF_MS = longArrayOf(5_000L, 15_000L, 30_000L, 60_000L)
    }
}
