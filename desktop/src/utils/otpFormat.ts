import type { FolderNode, FolderTree } from "../types";

export function formatOtpCode(code: string): string {
  const len = code.length;
  if (len === 6) {
    return `${code.slice(0, 3)} ${code.slice(3)}`;
  }
  if (len === 8) {
    return `${code.slice(0, 4)} ${code.slice(4)}`;
  }
  if (len === 10) {
    return `${code.slice(0, 5)} ${code.slice(5)}`;
  }
  return code;
}

export function countUniqueEntriesInNode(node: FolderNode): number {
  const seen = new Set<string>();
  const walk = (current: FolderNode) => {
    for (const id of current.entry_uuids) {
      seen.add(id);
    }
    for (const child of current.children) {
      walk(child);
    }
  };
  walk(node);
  return seen.size;
}

export function collectUniqueEntriesInNode(node: FolderNode): Set<string> {
  const seen = new Set<string>();
  const walk = (current: FolderNode) => {
    for (const id of current.entry_uuids) {
      seen.add(id);
    }
    for (const child of current.children) {
      walk(child);
    }
  };
  walk(node);
  return seen;
}

export function findFolderNodeByPath(
  tree: FolderTree,
  fullPath: string
): FolderNode | null {
  const walk = (nodes: FolderNode[]): FolderNode | null => {
    for (const node of nodes) {
      if (node.full_path === fullPath) {
        return node;
      }
      const nested = walk(node.children);
      if (nested) {
        return nested;
      }
    }
    return null;
  };
  return walk(tree.roots);
}

export interface FlatFolderOption {
  fullPath: string;
  groupUuids: string[];
  depth: number;
  name: string;
}

export function flattenFolderTree(tree: FolderTree): FlatFolderOption[] {
  const result: FlatFolderOption[] = [];
  const walk = (nodes: FolderNode[], depth: number) => {
    for (const node of nodes) {
      result.push({
        fullPath: node.full_path,
        groupUuids: node.group_uuids,
        depth,
        name: node.name,
      });
      walk(node.children, depth + 1);
    }
  };
  walk(tree.roots, 0);
  return result;
}
