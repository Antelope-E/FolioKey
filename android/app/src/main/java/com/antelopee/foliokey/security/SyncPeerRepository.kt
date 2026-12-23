package com.antelopee.foliokey.security

import android.util.Base64
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.util.Arrays

class KeystoreTransientException(causeName: String) : IOException("Keystore transient failure: $causeName")

data class TrustedPeerUiModel(
    val peerDeviceId: String,
    val peerDeviceName: String,
    val lastHosts: List<String>,
    val lastPort: Int,
    val pairedAtUnix: Long,
    val lastSyncedAtUnix: Long?,
)

private data class StoredPeerRecord(
    val peerDeviceId: String,
    val peerDeviceName: String,
    val linkKeyB64: String,
    val lastHosts: List<String>,
    val lastPort: Int,
    val pairedAtUnix: Long,
    val lastSyncedAtUnix: Long?,
) {
    fun toUiModel(): TrustedPeerUiModel = TrustedPeerUiModel(
        peerDeviceId = peerDeviceId,
        peerDeviceName = peerDeviceName,
        lastHosts = lastHosts,
        lastPort = lastPort,
        pairedAtUnix = pairedAtUnix,
        lastSyncedAtUnix = lastSyncedAtUnix,
    )
}

/**
 * Stores paired desktop peer metadata and 32-byte link keys inside `KeystoreVault`
 * (`foliokey_sync_peers_v1`), exposing only redacted [TrustedPeerUiModel] to UI layers.
 */
class SyncPeerRepository(private val keystoreVault: KeystoreVault) {

    private val lock = Any()

    fun listPeers(): List<TrustedPeerUiModel> = synchronized(lock) {
        readRecordsOrHeal().map { it.toUiModel() }
    }

    fun upsertPeer(
        peerDeviceId: String,
        peerDeviceName: String,
        linkKey: ByteArray,
        hosts: List<String>,
        port: Int,
        pairedAtUnix: Long,
    ): List<TrustedPeerUiModel> = synchronized(lock) {
        val records = readRecordsOrHeal()
        val existingIdx = records.indexOfFirst { it.peerDeviceId == peerDeviceId }
        val normalizedHosts = sanitizeHosts(hosts)
        val encodedKey = Base64.encodeToString(linkKey, Base64.NO_WRAP)
        val newRecord = StoredPeerRecord(
            peerDeviceId = peerDeviceId,
            peerDeviceName = peerDeviceName.ifBlank { peerDeviceId },
            linkKeyB64 = encodedKey,
            lastHosts = if (normalizedHosts.isNotEmpty()) normalizedHosts else {
                if (existingIdx >= 0) records[existingIdx].lastHosts else emptyList()
            },
            lastPort = port.coerceIn(1, 65535),
            pairedAtUnix = pairedAtUnix,
            lastSyncedAtUnix = if (existingIdx >= 0) records[existingIdx].lastSyncedAtUnix else null,
        )
        if (existingIdx >= 0) {
            records[existingIdx] = newRecord
        } else {
            records.add(0, newRecord)
        }
        writeRecordsLocked(records)
        records.map { it.toUiModel() }
    }

    fun removePeer(peerDeviceId: String): List<TrustedPeerUiModel> = synchronized(lock) {
        val records = readRecordsOrHeal()
        val filtered = records.filterNot { it.peerDeviceId == peerDeviceId }
        if (filtered.size != records.size) {
            if (filtered.isEmpty()) {
                keystoreVault.clearSyncPeersBlob()
            } else {
                writeRecordsLocked(filtered)
            }
        }
        filtered.map { it.toUiModel() }
    }

    fun updatePeerEndpoint(
        peerDeviceId: String,
        hosts: List<String>,
        port: Int,
    ): List<TrustedPeerUiModel> = synchronized(lock) {
        val records = readRecordsOrHeal()
        val idx = records.indexOfFirst { it.peerDeviceId == peerDeviceId }
        if (idx >= 0) {
            val current = records[idx]
            val mergedHosts = sanitizeHosts(hosts).ifEmpty { current.lastHosts }
            records[idx] = current.copy(
                lastHosts = mergedHosts,
                lastPort = port.coerceIn(1, 65535),
            )
            writeRecordsLocked(records)
        }
        records.map { it.toUiModel() }
    }

    fun updatePeerLastSynced(
        peerDeviceId: String,
        hosts: List<String>,
        port: Int,
        syncedAtUnix: Long,
    ): List<TrustedPeerUiModel> = synchronized(lock) {
        val records = readRecordsOrHeal()
        val idx = records.indexOfFirst { it.peerDeviceId == peerDeviceId }
        if (idx >= 0) {
            val current = records[idx]
            val mergedHosts = (sanitizeHosts(hosts) + current.lastHosts).distinct().take(MAX_STORED_HOSTS)
            records[idx] = current.copy(
                lastHosts = mergedHosts.ifEmpty { current.lastHosts },
                lastPort = port.coerceIn(1, 65535),
                lastSyncedAtUnix = syncedAtUnix,
            )
            writeRecordsLocked(records)
        }
        records.map { it.toUiModel() }
    }

    /**
     * Reads and decodes the 32-byte link key ONLY for the duration of [block] (outside lock during I/O),
     * wiping the temporary key buffer unconditionally in `finally`.
     */
    fun <T> withPeerLinkKey(
        peerDeviceId: String,
        block: (peer: TrustedPeerUiModel, linkKey: ByteArray) -> T,
    ): T? {
        val decoded: Pair<TrustedPeerUiModel, ByteArray> = synchronized(lock) {
            val records = readRecordsOrHeal()
            val match = records.firstOrNull { it.peerDeviceId == peerDeviceId } ?: return@synchronized null
            val keyBytes = try {
                Base64.decode(match.linkKeyB64, Base64.DEFAULT)
            } catch (_: IllegalArgumentException) {
                null
            }
            if (keyBytes == null || keyBytes.isEmpty()) {
                keyBytes?.let { Arrays.fill(it, 0.toByte()) }
                val remaining = records.filterNot { it.peerDeviceId == peerDeviceId }
                if (remaining.isEmpty()) keystoreVault.clearSyncPeersBlob() else writeRecordsLocked(remaining)
                return@synchronized null
            }
            match.toUiModel() to keyBytes
        } ?: return null

        val (uiModel, keyBytes) = decoded
        return try {
            block(uiModel, keyBytes)
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
        }
    }

    private fun readRecordsOrHeal(): MutableList<StoredPeerRecord> {
        val raw = when (val result = keystoreVault.readSyncPeersBlob()) {
            KeystoreReadResult.Missing,
            KeystoreReadResult.PermanentlyCorrupted -> return mutableListOf()
            is KeystoreReadResult.TransientError -> throw KeystoreTransientException(result.causeName)
            is KeystoreReadResult.Ok -> result.bytes
        }
        return try {
            val jsonStr = String(raw, Charsets.UTF_8)
            val root = JSONObject(jsonStr)
            if (root.optInt("version", -1) != STORE_VERSION) {
                keystoreVault.clearSyncPeersBlob()
                return mutableListOf()
            }
            val arr = root.optJSONArray("peers") ?: return mutableListOf()
            val out = ArrayList<StoredPeerRecord>(arr.length())
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = obj.optString("peerDeviceId").trim()
                val name = obj.optString("peerDeviceName").trim()
                val keyB64 = obj.optString("linkKeyB64").trim()
                val port = obj.optInt("lastPort", 0)
                val pairedAt = obj.optLong("pairedAtUnix", 0L)
                val lastSynced = if (obj.isNull("lastSyncedAtUnix")) null else obj.optLong("lastSyncedAtUnix")
                val hostsArr = obj.optJSONArray("lastHosts")
                val hosts = buildList {
                    if (hostsArr != null) {
                        for (h in 0 until hostsArr.length()) {
                            val hostStr = hostsArr.optString(h).trim()
                            if (hostStr.isNotEmpty()) add(hostStr)
                        }
                    }
                }.distinct().take(MAX_STORED_HOSTS)
                if (id.isNotEmpty() && keyB64.isNotEmpty() && port in 1..65535) {
                    out.add(
                        StoredPeerRecord(
                            peerDeviceId = id,
                            peerDeviceName = name.ifEmpty { id },
                            linkKeyB64 = keyB64,
                            lastHosts = hosts,
                            lastPort = port,
                            pairedAtUnix = pairedAt,
                            lastSyncedAtUnix = lastSynced,
                        ),
                    )
                }
            }
            out
        } catch (transient: KeystoreTransientException) {
            throw transient
        } catch (_: JSONException) {
            keystoreVault.clearSyncPeersBlob()
            mutableListOf()
        } catch (_: IllegalArgumentException) {
            keystoreVault.clearSyncPeersBlob()
            mutableListOf()
        } finally {
            Arrays.fill(raw, 0.toByte())
        }
    }

    private fun writeRecordsLocked(records: List<StoredPeerRecord>) {
        val arr = JSONArray()
        for (rec in records) {
            val hostsArr = JSONArray()
            rec.lastHosts.forEach { hostsArr.put(it) }
            val obj = JSONObject().apply {
                put("peerDeviceId", rec.peerDeviceId)
                put("peerDeviceName", rec.peerDeviceName)
                put("linkKeyB64", rec.linkKeyB64)
                put("lastHosts", hostsArr)
                put("lastPort", rec.lastPort)
                put("pairedAtUnix", rec.pairedAtUnix)
                if (rec.lastSyncedAtUnix != null) {
                    put("lastSyncedAtUnix", rec.lastSyncedAtUnix)
                } else {
                    put("lastSyncedAtUnix", JSONObject.NULL)
                }
            }
            arr.put(obj)
        }
        val root = JSONObject().apply {
            put("version", STORE_VERSION)
            put("peers", arr)
        }
        val encoded = root.toString().toByteArray(Charsets.UTF_8)
        try {
            keystoreVault.saveSyncPeersBlob(encoded)
        } finally {
            Arrays.fill(encoded, 0.toByte())
        }
    }

    private fun sanitizeHosts(hosts: List<String>): List<String> =
        hosts.map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .take(MAX_STORED_HOSTS)

    companion object {
        private const val STORE_VERSION = 1
        private const val MAX_STORED_HOSTS = 5
    }
}
