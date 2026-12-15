package com.antelopee.foliokey.data

import com.antelopee.foliokey.ffi.FfiFolderNode
import com.antelopee.foliokey.ffi.FfiVaultEntry
import org.json.JSONArray
import org.json.JSONObject

object OrderingUtils {

    fun encodeEntryOrder(order: List<String>): String {
        val arr = JSONArray()
        for (uuid in order) {
            if (uuid.isNotBlank()) arr.put(uuid)
        }
        return arr.toString()
    }

    fun decodeEntryOrder(raw: String?): List<String> {
        if (raw.isNullOrBlank()) return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val value = arr.optString(i)
                    if (value.isNotBlank()) add(value)
                }
            }
        }.getOrElse { emptyList() }
    }

    fun encodeFolderOrder(orderMap: Map<String, List<String>>): String {
        val obj = JSONObject()
        for ((parent, children) in orderMap) {
            val arr = JSONArray()
            for (path in children) {
                if (path.isNotBlank()) arr.put(path)
            }
            obj.put(parent, arr)
        }
        return obj.toString()
    }

    fun decodeFolderOrder(raw: String?): Map<String, List<String>> {
        if (raw.isNullOrBlank()) return emptyMap()
        return runCatching {
            val obj = JSONObject(raw)
            val result = LinkedHashMap<String, List<String>>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val parent = keys.next()
                val arr = obj.optJSONArray(parent) ?: continue
                val list = buildList(arr.length()) {
                    for (i in 0 until arr.length()) {
                        val path = arr.optString(i)
                        if (path.isNotBlank()) add(path)
                    }
                }
                result[parent] = list
            }
            result
        }.getOrElse { emptyMap() }
    }

    fun applyEntryOrder(
        entries: List<FfiVaultEntry>,
        entryOrder: List<String>,
    ): List<FfiVaultEntry> {
        if (entryOrder.isEmpty() || entries.size <= 1) return entries
        val rank = HashMap<String, Int>(entryOrder.size * 2)
        entryOrder.forEachIndexed { idx, uuid ->
            if (uuid !in rank) rank[uuid] = idx
        }
        return entries.withIndex()
            .sortedWith(
                compareBy<IndexedValue<FfiVaultEntry>>(
                    { rank[it.value.uuid] ?: Int.MAX_VALUE },
                    { it.index },
                ),
            )
            .map { it.value }
    }

    /**
     * Reorders [visibleUuidsBefore] by moving [fromIndex] -> [toIndex], then writes the reordered
     * visible UUIDs back into the exact slot positions they occupied inside [globalOrder]
     * (augmented with any [allEntryUuids] not yet in [globalOrder]), so hidden entries never move.
     */
    fun reorderVisibleWithSlotBackfill(
        globalOrder: List<String>,
        allEntryUuids: List<String>,
        visibleUuidsBefore: List<String>,
        fromIndex: Int,
        toIndex: Int,
    ): List<String> {
        if (fromIndex == toIndex ||
            fromIndex !in visibleUuidsBefore.indices ||
            toIndex !in visibleUuidsBefore.indices
        ) {
            return normalizeGlobalOrder(globalOrder, allEntryUuids)
        }

        val normalizedGlobal = normalizeGlobalOrder(globalOrder, allEntryUuids).toMutableList()
        val visibleSet = visibleUuidsBefore.toHashSet()

        val slotIndices = mutableListOf<Int>()
        for (i in normalizedGlobal.indices) {
            if (normalizedGlobal[i] in visibleSet) {
                slotIndices.add(i)
            }
        }

        val reorderedVisible = visibleUuidsBefore.toMutableList()
        val moved = reorderedVisible.removeAt(fromIndex)
        reorderedVisible.add(toIndex, moved)

        if (slotIndices.size == reorderedVisible.size) {
            for (i in slotIndices.indices) {
                normalizedGlobal[slotIndices[i]] = reorderedVisible[i]
            }
        }
        return normalizedGlobal
    }

    private fun normalizeGlobalOrder(
        globalOrder: List<String>,
        allEntryUuids: List<String>,
    ): List<String> {
        val allSet = allEntryUuids.toHashSet()
        val seen = HashSet<String>(allEntryUuids.size * 2)
        val out = ArrayList<String>(allEntryUuids.size)
        for (uuid in globalOrder) {
            if (uuid in allSet && seen.add(uuid)) {
                out.add(uuid)
            }
        }
        for (uuid in allEntryUuids) {
            if (seen.add(uuid)) {
                out.add(uuid)
            }
        }
        return out
    }

    fun applyFolderOrder(
        nodes: List<FfiFolderNode>,
        parentPath: String,
        folderOrder: Map<String, List<String>>,
    ): List<FfiFolderNode> {
        if (nodes.isEmpty()) return nodes
        val orderedList = folderOrder[parentPath].orEmpty()
        val orderedNodes = if (orderedList.isEmpty() || nodes.size <= 1) {
            nodes
        } else {
            val rank = HashMap<String, Int>(orderedList.size * 2)
            orderedList.forEachIndexed { idx, path ->
                if (path !in rank) rank[path] = idx
            }
            nodes.withIndex()
                .sortedWith(
                    compareBy<IndexedValue<FfiFolderNode>>(
                        { rank[it.value.fullPath] ?: Int.MAX_VALUE },
                        { it.index },
                    ),
                )
                .map { it.value }
        }
        return orderedNodes.map { node ->
            if (node.children.isEmpty()) {
                node
            } else {
                node.copy(
                    children = applyFolderOrder(node.children, node.fullPath, folderOrder),
                )
            }
        }
    }

    fun onDeleteEntryOrder(entryOrder: List<String>, uuid: String): List<String> =
        if (uuid in entryOrder) entryOrder.filterNot { it == uuid } else entryOrder

    fun onRenameFolderOrder(
        folderOrder: Map<String, List<String>>,
        oldPrefix: String,
        newPrefix: String,
    ): Map<String, List<String>> {
        val normOld = oldPrefix.trim().trim('/')
        val normNew = newPrefix.trim().trim('/')
        if (normOld.isEmpty() || normNew.isEmpty() || normOld == normNew) return folderOrder

        fun remapPath(path: String): String = when {
            path == normOld -> normNew
            path.startsWith("$normOld/") -> "$normNew${path.removePrefix(normOld)}"
            else -> path
        }

        val updated = LinkedHashMap<String, List<String>>(folderOrder.size)
        for ((parent, list) in folderOrder) {
            val mappedParent = if (parent.isEmpty()) "" else remapPath(parent)
            val mappedList = list.map(::remapPath).distinct()
            updated[mappedParent] = (updated[mappedParent].orEmpty() + mappedList).distinct()
        }
        return updated
    }

    fun onDeleteFolderOrder(
        folderOrder: Map<String, List<String>>,
        prefix: String,
    ): Map<String, List<String>> {
        val normPrefix = prefix.trim().trim('/')
        if (normPrefix.isEmpty()) return folderOrder

        fun matchesDeleted(path: String): Boolean =
            path == normPrefix || path.startsWith("$normPrefix/")

        val updated = LinkedHashMap<String, List<String>>(folderOrder.size)
        for ((parent, list) in folderOrder) {
            if (parent.isNotEmpty() && matchesDeleted(parent)) continue
            val filtered = list.filterNot(::matchesDeleted)
            if (filtered.isNotEmpty()) {
                updated[parent] = filtered
            }
        }
        return updated
    }
}
