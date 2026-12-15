import type { EntrySummary, FolderNode, FolderTree, SortMode } from "../types";

const displayCollator = new Intl.Collator(["zh-Hans-CN", "en"], {
  sensitivity: "base",
  numeric: true,
});

function buildRankMap(entryOrder: string[]): Map<string, number> {
  const rank = new Map<string, number>();
  for (let i = 0; i < entryOrder.length; i++) {
    const id = entryOrder[i];
    if (!rank.has(id)) {
      rank.set(id, i);
    }
  }
  return rank;
}

function compareByOrder(
  a: EntrySummary,
  b: EntrySummary,
  rank: Map<string, number>,
  originalIndex: Map<string, number>
): number {
  const ra = rank.get(a.uuid);
  const rb = rank.get(b.uuid);
  if (ra !== undefined && rb !== undefined) {
    return ra - rb;
  }
  if (ra !== undefined) {
    return -1;
  }
  if (rb !== undefined) {
    return 1;
  }
  return (originalIndex.get(a.uuid) ?? 0) - (originalIndex.get(b.uuid) ?? 0);
}

export function sortEntriesForDisplay(
  entries: EntrySummary[],
  sortMode: SortMode,
  entryOrder: string[]
): EntrySummary[] {
  if (entries.length <= 1) {
    return entries;
  }

  const rank = buildRankMap(entryOrder);
  const originalIndex = new Map<string, number>();
  for (let i = 0; i < entries.length; i++) {
    originalIndex.set(entries[i].uuid, i);
  }

  const copy = [...entries];
  if (sortMode === "name_asc") {
    copy.sort((a, b) => {
      const aLabel = `${a.issuer} ${a.name}`.trim();
      const bLabel = `${b.issuer} ${b.name}`.trim();
      const cmp = displayCollator.compare(aLabel, bLabel);
      if (cmp !== 0) {
        return cmp;
      }
      return compareByOrder(a, b, rank, originalIndex);
    });
    return copy;
  }

  if (sortMode === "favorite_first") {
    copy.sort((a, b) => {
      if (a.favorite !== b.favorite) {
        return a.favorite ? -1 : 1;
      }
      return compareByOrder(a, b, rank, originalIndex);
    });
    return copy;
  }

  // `custom` mode: ordered by `entryOrder`, unlisted entries remain stably at tail.
  copy.sort((a, b) => compareByOrder(a, b, rank, originalIndex));
  return copy;
}

/**
 * Slot-Preserving Subsequence Reorder:
 * Given the complete list of entries, current `entryOrder`, and the reordered UUIDs of the
 * currently visible subset, fills the reordered UUIDs back into the exact global slots
 * originally occupied by those visible items so hidden entries never move.
 */
export function reorderVisibleWithSlotPreservation(
  allEntries: EntrySummary[],
  currentOrder: string[],
  reorderedVisibleUuids: string[]
): string[] {
  const uniqueVisible = Array.from(new Set(reorderedVisibleUuids));
  const sortedGlobal = sortEntriesForDisplay(allEntries, "custom", currentOrder).map(
    (e) => e.uuid
  );
  const visibleSet = new Set(uniqueVisible);
  let cursor = 0;

  return sortedGlobal.map((uuid) => {
    if (visibleSet.has(uuid) && cursor < uniqueVisible.length) {
      const replacement = uniqueVisible[cursor];
      cursor += 1;
      return replacement;
    }
    return uuid;
  });
}

function sortFolderNodesRecursive(
  nodes: FolderNode[],
  parentKey: string,
  folderOrder: Record<string, string[]>
): FolderNode[] {
  if (nodes.length === 0) {
    return nodes;
  }

  const orderList = folderOrder[parentKey] ?? [];
  const rank = new Map<string, number>();
  for (let i = 0; i < orderList.length; i++) {
    const key = orderList[i];
    if (!rank.has(key)) {
      rank.set(key, i);
    }
  }

  const originalIndex = new Map<string, number>();
  for (let i = 0; i < nodes.length; i++) {
    originalIndex.set(nodes[i].full_path, i);
  }

  const sorted = nodes.map((node) => ({
    ...node,
    children: sortFolderNodesRecursive(
      node.children,
      node.full_path,
      folderOrder
    ),
  }));

  sorted.sort((a, b) => {
    const ra = rank.get(a.full_path);
    const rb = rank.get(b.full_path);
    if (ra !== undefined && rb !== undefined) {
      return ra - rb;
    }
    if (ra !== undefined) {
      return -1;
    }
    if (rb !== undefined) {
      return 1;
    }
    return (
      (originalIndex.get(a.full_path) ?? 0) -
      (originalIndex.get(b.full_path) ?? 0)
    );
  });

  return sorted;
}

/**
 * Recursively sorts root folders (`""`) and each folder node's direct `children`
 * according to `folderOrder`, appending any unlisted folders stably at the end.
 */
export function sortFolderTree(
  tree: FolderTree,
  folderOrder: Record<string, string[]>
): FolderTree {
  return {
    roots: sortFolderNodesRecursive(tree.roots, "", folderOrder),
    ungrouped_entry_uuids: tree.ungrouped_entry_uuids,
  };
}
