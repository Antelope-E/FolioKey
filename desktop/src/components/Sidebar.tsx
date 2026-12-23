import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DndContext,
  DragOverlay,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type CollisionDetection,
  type DragEndEvent,
  type DragStartEvent,
} from "@dnd-kit/core";
import {
  SortableContext,
  arrayMove,
  useSortable,
  verticalListSortingStrategy,
} from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import {
  ChevronRight,
  Download,
  Folder,
  FolderOpen,
  FolderPlus,
  Inbox,
  Layers,
  Lock,
  PanelLeftClose,
  PanelLeftOpen,
  Pencil,
  Settings,
  Star,
  Trash2,
  Upload,
  Wifi,
} from "lucide-react";
import {
  APP_VERSION,
  type ActiveFilter,
  type FolderNode,
  type FolderTree,
  type SyncStatusDto,
} from "../types";
import { getMonogramAvatar } from "../utils/avatar";
import { BrandLogo } from "./ui/BrandLogo";

interface SidebarProps {
  collapsed: boolean;
  onToggleCollapse: () => void;
  folderTree: FolderTree;
  totalCount: number;
  favoriteCount: number;
  activeFilter: ActiveFilter;
  shortcutWarning: string | null;
  hasUpdate?: boolean;
  syncStatus: SyncStatusDto | null;
  onSelectFilter: (filter: ActiveFilter) => void;
  onReorderFolders: (parentPath: string, nextOrder: string[]) => void;
  onCreateFolder: (parentPath: string | null) => void;
  onRenameFolder: (oldPrefix: string) => void;
  onDeleteFolder: (prefix: string) => void;
  onOpenImport: () => void;
  onOpenExport: () => void;
  onOpenSettings: () => void;
  onOpenSyncSettings: () => void;
  onOpenAboutSettings: () => void;
  onLockNow: () => void;
}

interface ContextMenuState {
  x: number;
  y: number;
  fullPath: string;
}

interface CollapsedFlyoutState {
  rootPath: string;
  top: number;
  left: number;
}

function buildFolderCountMap(roots: FolderNode[]): Map<string, number> {
  const counts = new Map<string, number>();
  const walk = (node: FolderNode): Set<string> => {
    const seen = new Set<string>(node.entry_uuids);
    for (const child of node.children) {
      for (const id of walk(child)) {
        seen.add(id);
      }
    }
    counts.set(node.full_path, seen.size);
    return seen;
  };
  for (const root of roots) {
    walk(root);
  }
  return counts;
}

const sameParentCollisionDetection: CollisionDetection = (args) => {
  const activeParent = args.active.data.current?.parentPath;
  if (activeParent === undefined) {
    return closestCenter(args);
  }
  const sameLevelContainers = args.droppableContainers.filter(
    (container) => container.data.current?.parentPath === activeParent
  );
  if (sameLevelContainers.length === 0) {
    return [];
  }
  return closestCenter({
    ...args,
    droppableContainers: sameLevelContainers,
  });
};

function findSiblingsByParent(
  tree: FolderTree,
  parentPath: string
): FolderNode[] {
  if (parentPath === "") {
    return tree.roots;
  }
  const stack: FolderNode[] = [...tree.roots];
  while (stack.length > 0) {
    const curr = stack.shift();
    if (!curr) {
      continue;
    }
    if (curr.full_path === parentPath) {
      return curr.children;
    }
    if (curr.children.length > 0) {
      stack.push(...curr.children);
    }
  }
  return [];
}

function findFolderNodeRecursive(
  nodes: FolderNode[],
  fullPath: string
): FolderNode | null {
  for (const node of nodes) {
    if (node.full_path === fullPath) {
      return node;
    }
    if (node.children.length > 0) {
      const found = findFolderNodeRecursive(node.children, fullPath);
      if (found) {
        return found;
      }
    }
  }
  return null;
}

interface SortableFolderBranchProps {
  nodes: FolderNode[];
  parentPath: string;
  depth: number;
  branchVisible?: boolean;
  expanded: Record<string, boolean>;
  activeFilter: ActiveFilter;
  folderCountMap: Map<string, number>;
  onToggleExpand: (path: string, e: React.MouseEvent) => void;
  onSelectFolder: (fullPath: string) => void;
  onOpenContextMenu: (e: React.MouseEvent, fullPath: string) => void;
  onCreateFolder: (parentPath: string | null) => void;
  onRenameFolder: (oldPrefix: string) => void;
  onDeleteFolder: (prefix: string) => void;
}

interface SortableFolderItemProps {
  node: FolderNode;
  parentPath: string;
  depth: number;
  branchVisible: boolean;
  expanded: Record<string, boolean>;
  activeFilter: ActiveFilter;
  folderCountMap: Map<string, number>;
  onToggleExpand: (path: string, e: React.MouseEvent) => void;
  onSelectFolder: (fullPath: string) => void;
  onOpenContextMenu: (e: React.MouseEvent, fullPath: string) => void;
  onCreateFolder: (parentPath: string | null) => void;
  onRenameFolder: (oldPrefix: string) => void;
  onDeleteFolder: (prefix: string) => void;
}

function SortableFolderItem({
  node,
  parentPath,
  depth,
  branchVisible,
  expanded,
  activeFilter,
  folderCountMap,
  onToggleExpand,
  onSelectFolder,
  onOpenContextMenu,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
}: SortableFolderItemProps) {
  const {
    attributes,
    listeners,
    setNodeRef,
    transform,
    transition,
    isDragging,
  } = useSortable({
    id: node.full_path,
    disabled: !branchVisible,
    data: { parentPath, node },
  });

  const hasChildren = node.children.length > 0;
  const isExpanded = expanded[node.full_path] ?? true;
  const isActive =
    activeFilter.kind === "folder" && activeFilter.path === node.full_path;
  const uniqueCount = folderCountMap.get(node.full_path) ?? 0;

  const rowStyle: React.CSSProperties = {
    transform: CSS.Translate.toString(transform),
    transition,
  };

  return (
    <div ref={setNodeRef} style={rowStyle}>
      <div
        {...attributes}
        {...listeners}
        onClick={() => onSelectFolder(node.full_path)}
        onContextMenu={(e) => onOpenContextMenu(e, node.full_path)}
        style={{ paddingLeft: `${10 + Math.min(depth, 4) * 12}px` }}
        className={`group relative h-8 py-0 flex items-center gap-1.5 pr-2 rounded-lg text-xs cursor-pointer touch-pan-y select-none transition-colors ${
          isDragging
            ? "opacity-35 bg-cardHover border border-dashed border-line/25"
            : isActive
            ? "bg-accent/15 text-accent border border-accent/35"
            : "text-inkSub hover:text-ink hover:bg-line/[0.06] border border-transparent"
        }`}
      >
        <button
          type="button"
          onPointerDown={(e) => e.stopPropagation()}
          onClick={(e) =>
            hasChildren ? onToggleExpand(node.full_path, e) : undefined
          }
          className={`h-4 w-4 flex items-center justify-center shrink-0 text-inkMuted hover:text-ink ${
            hasChildren ? "visible" : "invisible"
          }`}
          tabIndex={-1}
        >
          <ChevronRight
            className={`h-3.5 w-3.5 transition-transform duration-200 ease-[cubic-bezier(0.16,1,0.3,1)] ${
              isExpanded ? "rotate-90" : "rotate-0"
            }`}
          />
        </button>

        {isActive || (hasChildren && isExpanded) ? (
          <FolderOpen
            className={`h-3.5 w-3.5 shrink-0 ${
              isActive ? "text-accent" : "text-inkSub"
            }`}
          />
        ) : (
          <Folder className="h-3.5 w-3.5 shrink-0 text-inkMuted" />
        )}

        <span className="flex-1 min-w-0 truncate" title={node.name}>
          {node.name}
        </span>

        <span className="h-4 leading-none inline-flex items-center text-[10px] tabular-nums rounded bg-line/[0.06] px-1.5 text-inkMuted shrink-0 group-hover:opacity-0 transition-opacity duration-100">
          {uniqueCount}
        </span>

        {/* Zero-height-shift overlay action toolbar */}
        <div
          className="absolute right-1.5 top-1/2 -translate-y-1/2 z-10 flex items-center gap-0.5 rounded-md border border-line/15 bg-sidebar/95 backdrop-blur-sm px-1 py-0.5 shadow-sm opacity-0 translate-x-1 pointer-events-none group-hover:opacity-100 group-hover:translate-x-0 group-hover:pointer-events-auto focus-within:opacity-100 focus-within:translate-x-0 focus-within:pointer-events-auto transition-[opacity,transform] duration-150"
          onPointerDown={(e) => e.stopPropagation()}
          onClick={(e) => e.stopPropagation()}
        >
          <button
            type="button"
            title="新建子目录"
            onClick={() => onCreateFolder(node.full_path)}
            className="p-0.5 rounded hover:bg-line/10 text-inkSub hover:text-accent"
          >
            <FolderPlus className="h-3 w-3" />
          </button>
          <button
            type="button"
            title="重命名目录"
            onClick={() => onRenameFolder(node.full_path)}
            className="p-0.5 rounded hover:bg-line/10 text-inkSub hover:text-ink"
          >
            <Pencil className="h-3 w-3" />
          </button>
          <button
            type="button"
            title="删除分组（仅删标签不删密钥）"
            onClick={() => onDeleteFolder(node.full_path)}
            className="p-0.5 rounded hover:bg-danger/15 text-inkSub hover:text-danger"
          >
            <Trash2 className="h-3 w-3" />
          </button>
        </div>
      </div>

      {hasChildren && (
        <div className="fk-collapse" data-open={isExpanded}>
          <div className="fk-collapse-inner pt-0.5">
            <SortableFolderBranch
              nodes={node.children}
              parentPath={node.full_path}
              depth={depth + 1}
              branchVisible={branchVisible && isExpanded}
              expanded={expanded}
              activeFilter={activeFilter}
              folderCountMap={folderCountMap}
              onToggleExpand={onToggleExpand}
              onSelectFolder={onSelectFolder}
              onOpenContextMenu={onOpenContextMenu}
              onCreateFolder={onCreateFolder}
              onRenameFolder={onRenameFolder}
              onDeleteFolder={onDeleteFolder}
            />
          </div>
        </div>
      )}
    </div>
  );
}

function SortableFolderBranch({
  nodes,
  parentPath,
  depth,
  branchVisible = true,
  expanded,
  activeFilter,
  folderCountMap,
  onToggleExpand,
  onSelectFolder,
  onOpenContextMenu,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
}: SortableFolderBranchProps) {
  const itemIds = useMemo(() => nodes.map((n) => n.full_path), [nodes]);

  return (
    <SortableContext
      items={itemIds}
      strategy={verticalListSortingStrategy}
      disabled={!branchVisible}
    >
      <div className="space-y-0.5">
        {nodes.map((node) => (
          <SortableFolderItem
            key={node.full_path}
            node={node}
            parentPath={parentPath}
            depth={depth}
            branchVisible={branchVisible}
            expanded={expanded}
            activeFilter={activeFilter}
            folderCountMap={folderCountMap}
            onToggleExpand={onToggleExpand}
            onSelectFolder={onSelectFolder}
            onOpenContextMenu={onOpenContextMenu}
            onCreateFolder={onCreateFolder}
            onRenameFolder={onRenameFolder}
            onDeleteFolder={onDeleteFolder}
          />
        ))}
      </div>
    </SortableContext>
  );
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  folderTree,
  totalCount,
  favoriteCount,
  activeFilter,
  shortcutWarning,
  hasUpdate,
  syncStatus,
  onSelectFilter,
  onReorderFolders,
  onCreateFolder,
  onRenameFolder,
  onDeleteFolder,
  onOpenImport,
  onOpenExport,
  onOpenSettings,
  onOpenSyncSettings,
  onOpenAboutSettings,
  onLockNow,
}: SidebarProps) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [activeFolderId, setActiveFolderId] = useState<string | null>(null);
  const [flyout, setFlyout] = useState<CollapsedFlyoutState | null>(null);

  const lastFolderDragEndAtRef = useRef(0);
  const flyoutCloseTimerRef = useRef<number | null>(null);

  const sensors = useSensors(
    useSensor(PointerSensor, {
      activationConstraint: {
        delay: 220,
        tolerance: 5,
      },
    })
  );

  const clearFlyoutTimer = useCallback(() => {
    if (flyoutCloseTimerRef.current !== null) {
      window.clearTimeout(flyoutCloseTimerRef.current);
      flyoutCloseTimerRef.current = null;
    }
  }, []);

  const scheduleFlyoutClose = useCallback(() => {
    clearFlyoutTimer();
    flyoutCloseTimerRef.current = window.setTimeout(() => {
      flyoutCloseTimerRef.current = null;
      setFlyout(null);
    }, 160);
  }, [clearFlyoutTimer]);

  useEffect(() => {
    return () => {
      clearFlyoutTimer();
    };
  }, [clearFlyoutTimer]);

  useEffect(() => {
    if (!collapsed) {
      clearFlyoutTimer();
      setFlyout(null);
    }
  }, [collapsed, clearFlyoutTimer]);

  useEffect(() => {
    if (!contextMenu) {
      return;
    }
    const close = () => setContextMenu(null);
    window.addEventListener("click", close);
    window.addEventListener("blur", close);
    return () => {
      window.removeEventListener("click", close);
      window.removeEventListener("blur", close);
    };
  }, [contextMenu]);

  const toggleExpand = useCallback((path: string, e: React.MouseEvent) => {
    e.stopPropagation();
    setExpanded((prev) => ({ ...prev, [path]: !(prev[path] ?? true) }));
  }, []);

  const openFolderContextMenu = useCallback(
    (e: React.MouseEvent, fullPath: string) => {
      e.preventDefault();
      e.stopPropagation();
      setFlyout(null);
      setContextMenu({
        x: Math.max(8, Math.min(e.clientX, window.innerWidth - 190)),
        y: Math.max(8, Math.min(e.clientY, window.innerHeight - 130)),
        fullPath,
      });
    },
    []
  );

  const handleSelectFolder = useCallback(
    (fullPath: string) => {
      if (Date.now() - lastFolderDragEndAtRef.current < 260) {
        return;
      }
      onSelectFilter({ kind: "folder", path: fullPath });
    },
    [onSelectFilter]
  );

  function handleDragStart(event: DragStartEvent) {
    setActiveFolderId(String(event.active.id));
  }

  function handleDragEnd(event: DragEndEvent) {
    lastFolderDragEndAtRef.current = Date.now();
    const { active, over } = event;
    setActiveFolderId(null);

    if (!over || active.id === over.id) {
      return;
    }
    const activeParent = active.data.current?.parentPath;
    const overParent = over.data.current?.parentPath;
    if (
      typeof activeParent !== "string" ||
      typeof overParent !== "string" ||
      activeParent !== overParent
    ) {
      return;
    }

    const siblings = findSiblingsByParent(folderTree, activeParent);
    const oldIdx = siblings.findIndex((n) => n.full_path === active.id);
    const newIdx = siblings.findIndex((n) => n.full_path === over.id);
    if (oldIdx < 0 || newIdx < 0 || oldIdx === newIdx) {
      return;
    }

    const reorderedPaths = arrayMove(siblings, oldIdx, newIdx).map(
      (n) => n.full_path
    );
    onReorderFolders(activeParent, reorderedPaths);
  }

  function handleDragCancel() {
    lastFolderDragEndAtRef.current = Date.now();
    setActiveFolderId(null);
  }

  function openFlyoutForRoot(
    e: React.MouseEvent<HTMLButtonElement>,
    root: FolderNode
  ) {
    clearFlyoutTimer();
    const rect = e.currentTarget.getBoundingClientRect();
    setFlyout({
      rootPath: root.full_path,
      top: Math.max(8, Math.min(rect.top, window.innerHeight - 280)),
      left: Math.min(rect.right + 6, window.innerWidth - 232),
    });
  }

  const folderCountMap = useMemo(
    () => buildFolderCountMap(folderTree.roots),
    [folderTree.roots]
  );

  const flyoutNode = useMemo(
    () =>
      flyout
        ? folderTree.roots.find((r) => r.full_path === flyout.rootPath) ?? null
        : null,
    [flyout, folderTree.roots]
  );

  function renderFlyoutNodes(nodes: FolderNode[], depth: number) {
    return nodes.map((child) => {
      const childActive =
        activeFilter.kind === "folder" && activeFilter.path === child.full_path;
      const count = folderCountMap.get(child.full_path) ?? 0;
      return (
        <div key={child.full_path}>
          <button
            type="button"
            onClick={() => {
              setFlyout(null);
              onSelectFilter({ kind: "folder", path: child.full_path });
            }}
            style={{ paddingLeft: `${10 + Math.min(depth, 3) * 12}px` }}
            className={`w-full flex items-center gap-2 pr-2.5 py-1.5 rounded-md text-xs text-left transition-colors ${
              childActive
                ? "bg-accent/15 text-accent font-medium"
                : "text-inkSub hover:text-ink hover:bg-line/[0.06]"
            }`}
          >
            <Folder className="h-3.5 w-3.5 shrink-0 opacity-75" />
            <span className="flex-1 min-w-0 truncate" title={child.name}>
              {child.name}
            </span>
            <span className="text-[10px] tabular-nums text-inkMuted shrink-0">
              {count}
            </span>
          </button>
          {child.children.length > 0 && renderFlyoutNodes(child.children, depth + 1)}
        </div>
      );
    });
  }

  const draggingNode = useMemo(
    () =>
      activeFolderId
        ? findFolderNodeRecursive(folderTree.roots, activeFolderId)
        : null,
    [activeFolderId, folderTree.roots]
  );

  const syncPairing = Boolean(syncStatus?.pairing_active);
  const syncRunning = Boolean(syncStatus?.running);
  const syncDotClass = syncPairing
    ? "bg-accent animate-pulse"
    : syncRunning
    ? "bg-success"
    : "bg-inkMuted/60";
  const syncBadgeLabel = syncPairing
    ? "待配对"
    : syncRunning
    ? "局域网"
    : "未开启";
  const syncBadgeTitle = syncPairing
    ? "正在等待移动设备扫码配对 · 点击查看"
    : syncRunning
    ? `局域网同步运行中 (${
        syncStatus?.hosts[0] ?? "127.0.0.1"
      }:${syncStatus?.port ?? 0} · ${
        syncStatus?.trusted_peer_count ?? 0
      } 台已配对设备)`
    : "局域网同步未开启 · 点击前往开启或配对";

  return (
    <aside
      className={`${
        collapsed ? "w-14" : "w-60"
      } shrink-0 h-full bg-sidebar border-r border-hairline flex flex-col select-none transition-[width] duration-200 ease-[cubic-bezier(0.16,1,0.3,1)]`}
    >
      {/* Brand header */}
      <div
        className={`h-12 border-b border-hairline flex items-center shrink-0 ${
          collapsed ? "justify-center px-1.5" : "justify-between px-3"
        }`}
      >
        {!collapsed && (
          <div className="flex items-center gap-1.5 min-w-0">
            <BrandLogo className="h-6 w-6 shrink-0" />
            <span className="text-sm font-semibold tracking-tight text-ink truncate">
              FolioKey
            </span>
            <button
              type="button"
              onClick={onOpenAboutSettings}
              title="关于 FolioKey"
              className="text-[10px] font-mono text-inkMuted hover:text-ink transition-colors shrink-0 pt-0.5"
            >
              v{APP_VERSION}
            </button>
          </div>
        )}

        <div className="flex items-center gap-1.5 shrink-0">
          {!collapsed && (
            <button
              type="button"
              onClick={onOpenSyncSettings}
              title={syncBadgeTitle}
              className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[10px] font-medium active:scale-[0.96] transition-all duration-150 ${
                syncPairing
                  ? "border-accent/40 bg-accent/15 text-accent"
                  : syncRunning
                  ? "border-success/35 bg-success/10 text-success"
                  : "border-line/15 bg-card hover:bg-cardHover text-inkMuted hover:text-inkSub"
              }`}
            >
              <span className={`h-1.5 w-1.5 rounded-full shrink-0 ${syncDotClass}`} />
              <span>{syncBadgeLabel}</span>
            </button>
          )}
          <button
            type="button"
            onClick={onToggleCollapse}
            title={collapsed ? "展开侧边栏" : "收起为极窄图标栏"}
            aria-label={collapsed ? "展开侧边栏" : "收起侧边栏"}
            className="p-1.5 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.08] transition-colors"
          >
            {collapsed ? (
              <PanelLeftOpen className="h-4 w-4" />
            ) : (
              <PanelLeftClose className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      </div>

      {/* Pinned top views */}
      <div
        className={`border-b border-hairline shrink-0 space-y-1 ${
          collapsed ? "p-1.5" : "p-2.5"
        }`}
      >
        <button
          type="button"
          title={collapsed ? `全部账号 (${totalCount})` : undefined}
          onClick={() => onSelectFilter({ kind: "all" })}
          className={`w-full h-8 py-0 flex items-center rounded-lg text-xs transition-colors ${
            collapsed ? "justify-center px-1" : "gap-2 px-2.5"
          } ${
            activeFilter.kind === "all"
              ? "bg-accent/15 text-accent border border-accent/35"
              : "text-inkSub hover:text-ink hover:bg-line/[0.06] border border-transparent"
          }`}
        >
          <Layers className="h-3.5 w-3.5 text-accent shrink-0" />
          {!collapsed && (
            <>
              <span className="flex-1 text-left">全部账号</span>
              <span className="h-4 leading-none inline-flex items-center text-[10px] tabular-nums rounded bg-line/[0.06] px-1.5 text-inkSub">
                {totalCount}
              </span>
            </>
          )}
        </button>

        <button
          type="button"
          title={collapsed ? `收藏 (${favoriteCount})` : undefined}
          onClick={() => onSelectFilter({ kind: "favorites" })}
          className={`w-full h-8 py-0 flex items-center rounded-lg text-xs transition-colors ${
            collapsed ? "justify-center px-1" : "gap-2 px-2.5"
          } ${
            activeFilter.kind === "favorites"
              ? "bg-accent/15 text-accent border border-accent/35"
              : "text-inkSub hover:text-ink hover:bg-line/[0.06] border border-transparent"
          }`}
        >
          <Star className="h-3.5 w-3.5 text-warn shrink-0" />
          {!collapsed && (
            <>
              <span className="flex-1 text-left">收藏</span>
              <span className="h-4 leading-none inline-flex items-center text-[10px] tabular-nums rounded bg-line/[0.06] px-1.5 text-inkSub">
                {favoriteCount}
              </span>
            </>
          )}
        </button>

        <button
          type="button"
          title={
            collapsed
              ? `未分组 (${folderTree.ungrouped_entry_uuids.length})`
              : undefined
          }
          onClick={() => onSelectFilter({ kind: "ungrouped" })}
          className={`w-full h-8 py-0 flex items-center rounded-lg text-xs transition-colors ${
            collapsed ? "justify-center px-1" : "gap-2 px-2.5"
          } ${
            activeFilter.kind === "ungrouped"
              ? "bg-accent/15 text-accent border border-accent/35"
              : "text-inkSub hover:text-ink hover:bg-line/[0.06] border border-transparent"
          }`}
        >
          <Inbox className="h-3.5 w-3.5 text-inkSub shrink-0" />
          {!collapsed && (
            <>
              <span className="flex-1 text-left">未分组</span>
              <span className="h-4 leading-none inline-flex items-center text-[10px] tabular-nums rounded bg-line/[0.06] px-1.5 text-inkSub">
                {folderTree.ungrouped_entry_uuids.length}
              </span>
            </>
          )}
        </button>
      </div>

      {/* Recursive folder tree with isolated sibling DnD OR collapsed icon rail with fixed flyouts */}
      <div
        className={`flex-1 overflow-y-auto ${
          collapsed ? "p-1.5 space-y-1" : "px-2.5 py-2"
        }`}
      >
        {collapsed ? (
          <>
            <button
              type="button"
              onClick={() => onCreateFolder(null)}
              title="新建根目录"
              className="w-full h-8 flex items-center justify-center rounded-lg text-inkSub hover:text-ink hover:bg-line/[0.06] transition-colors"
            >
              <FolderPlus className="h-3.5 w-3.5" />
            </button>
            {folderTree.roots.map((root) => {
              const isActive =
                activeFilter.kind === "folder" &&
                (activeFilter.path === root.full_path ||
                  activeFilter.path.startsWith(`${root.full_path}/`));
              const count = folderCountMap.get(root.full_path) ?? 0;
              const badge = getMonogramAvatar(root.name, root.name);
              const hasChildren = root.children.length > 0;

              return (
                <button
                  key={root.full_path}
                  type="button"
                  title={`${root.name} (${count})`}
                  onMouseEnter={(e) => {
                    if (hasChildren) {
                      openFlyoutForRoot(e, root);
                    } else {
                      clearFlyoutTimer();
                      setFlyout(null);
                    }
                  }}
                  onMouseLeave={scheduleFlyoutClose}
                  onClick={(e) => {
                    onSelectFilter({ kind: "folder", path: root.full_path });
                    if (hasChildren) {
                      openFlyoutForRoot(e, root);
                    }
                  }}
                  onContextMenu={(e) => openFolderContextMenu(e, root.full_path)}
                  className={`relative w-full h-9 flex items-center justify-center rounded-lg border transition-colors ${
                    isActive
                      ? "bg-accent/15 border-accent/45"
                      : "border-transparent hover:bg-line/[0.06]"
                  }`}
                >
                  <span
                    className={`h-6 w-6 rounded-md border text-[11px] font-semibold flex items-center justify-center ${badge.swatchClass}`}
                  >
                    {badge.letter}
                  </span>
                  {hasChildren && (
                    <span className="absolute right-1 bottom-1 h-2.5 w-2.5 rounded-sm bg-modal border border-line/20 flex items-center justify-center">
                      <Folder className="h-1.5 w-1.5 text-inkSub" />
                    </span>
                  )}
                </button>
              );
            })}
          </>
        ) : (
          <>
            <div className="flex items-center justify-between px-1.5 mb-1.5">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-inkMuted">
                目录分组
              </span>
              <button
                type="button"
                onClick={() => onCreateFolder(null)}
                title="新建根目录"
                className="flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] text-inkSub hover:text-ink hover:bg-line/[0.06]"
              >
                <FolderPlus className="h-3 w-3" />
                <span>新建</span>
              </button>
            </div>

            {folderTree.roots.length === 0 ? (
              <div className="px-2 py-4 text-[11px] text-inkMuted leading-relaxed">
                暂无分组，可点击右上角「新建」支持多级路径（如：工作/云服务）。
              </div>
            ) : (
              <DndContext
                sensors={sensors}
                collisionDetection={sameParentCollisionDetection}
                onDragStart={handleDragStart}
                onDragEnd={handleDragEnd}
                onDragCancel={handleDragCancel}
              >
                <SortableFolderBranch
                  nodes={folderTree.roots}
                  parentPath=""
                  depth={0}
                  expanded={expanded}
                  activeFilter={activeFilter}
                  folderCountMap={folderCountMap}
                  onToggleExpand={toggleExpand}
                  onSelectFolder={handleSelectFolder}
                  onOpenContextMenu={openFolderContextMenu}
                  onCreateFolder={onCreateFolder}
                  onRenameFolder={onRenameFolder}
                  onDeleteFolder={onDeleteFolder}
                />

                <DragOverlay>
                  {draggingNode ? (
                    <div className="h-8 px-2.5 rounded-lg border border-accent/45 bg-modal/95 shadow-lg flex items-center gap-2 text-xs text-ink">
                      <FolderOpen className="h-3.5 w-3.5 text-accent shrink-0" />
                      <span className="truncate font-medium">
                        {draggingNode.name}
                      </span>
                      <span className="ml-auto h-4 leading-none inline-flex items-center text-[10px] tabular-nums rounded bg-line/[0.08] px-1.5 text-inkSub shrink-0">
                        {folderCountMap.get(draggingNode.full_path) ?? 0}
                      </span>
                    </div>
                  ) : null}
                </DragOverlay>
              </DndContext>
            )}
          </>
        )}
      </div>

      {/* Bottom utilities */}
      <div
        className={`border-t border-hairline shrink-0 ${
          collapsed
            ? "p-1.5 flex flex-col gap-1"
            : "p-2.5 grid grid-cols-2 gap-1"
        }`}
      >
        {collapsed && (
          <button
            type="button"
            onClick={onOpenSyncSettings}
            title={syncBadgeTitle}
            className="relative flex items-center justify-center rounded-lg border border-transparent bg-transparent hover:bg-line/[0.06] py-2 text-inkSub hover:text-ink transition-colors"
          >
            <Wifi
              className={`h-3.5 w-3.5 shrink-0 ${
                syncPairing
                  ? "text-accent"
                  : syncRunning
                  ? "text-success"
                  : "text-inkSub"
              }`}
            />
            <span
              className={`absolute top-1.5 right-1.5 h-2 w-2 rounded-full ring-2 ring-sidebar ${syncDotClass}`}
            />
          </button>
        )}
        <button
          type="button"
          onClick={onOpenImport}
          title="导入备份"
          className={`flex items-center justify-center rounded-lg border border-transparent bg-transparent hover:bg-line/[0.06] text-[11px] text-inkSub hover:text-ink transition-colors ${
            collapsed ? "py-2" : "gap-1.5 py-1.5"
          }`}
        >
          <Download className="h-3.5 w-3.5 text-accent shrink-0" />
          {!collapsed && <span>导入备份</span>}
        </button>
        <button
          type="button"
          onClick={onOpenExport}
          title="导出备份"
          className={`flex items-center justify-center rounded-lg border border-transparent bg-transparent hover:bg-line/[0.06] text-[11px] text-inkSub hover:text-ink transition-colors ${
            collapsed ? "py-2" : "gap-1.5 py-1.5"
          }`}
        >
          <Upload className="h-3.5 w-3.5 shrink-0" />
          {!collapsed && <span>导出备份</span>}
        </button>
        <button
          type="button"
          onClick={onOpenSettings}
          title={
            shortcutWarning
              ? `设置（${shortcutWarning}）`
              : hasUpdate
              ? "设置（发现新版本）"
              : "设置"
          }
          className={`relative flex items-center justify-center rounded-lg border border-transparent bg-transparent hover:bg-line/[0.06] text-[11px] text-inkSub hover:text-ink transition-colors ${
            collapsed ? "py-2" : "gap-1.5 py-1.5"
          }`}
        >
          <Settings className="h-3.5 w-3.5 shrink-0" />
          {!collapsed && <span>设置</span>}
          {shortcutWarning ? (
            <span
              className="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-warn ring-2 ring-sidebar"
              title={shortcutWarning}
            />
          ) : hasUpdate ? (
            <span
              className="absolute top-1.5 right-1.5 h-2 w-2 rounded-full bg-accent ring-2 ring-sidebar"
              title="发现新版本"
            />
          ) : null}
        </button>
        <button
          type="button"
          onClick={onLockNow}
          title="立即锁定"
          className={`flex items-center justify-center rounded-lg border border-transparent bg-transparent hover:bg-danger/10 text-[11px] text-inkSub hover:text-danger transition-colors ${
            collapsed ? "py-2" : "gap-1.5 py-1.5"
          }`}
        >
          <Lock className="h-3.5 w-3.5 shrink-0" />
          {!collapsed && <span>立即锁定</span>}
        </button>
      </div>

      {/* Fixed-position collapsed child folder flyout (immune to overflow clipping) */}
      {collapsed && flyout && flyoutNode && flyoutNode.children.length > 0 && (
        <div
          style={{ left: flyout.left, top: flyout.top }}
          onMouseEnter={clearFlyoutTimer}
          onMouseLeave={scheduleFlyoutClose}
          className="fixed z-50 w-52 max-h-[260px] overflow-y-auto rounded-lg border border-line/15 bg-modal p-1.5 shadow-2xl space-y-0.5"
        >
          <button
            type="button"
            onClick={() => {
              const target = flyoutNode.full_path;
              setFlyout(null);
              onSelectFilter({ kind: "folder", path: target });
            }}
            className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md text-xs font-semibold text-ink hover:bg-line/[0.06] border-b border-line/10 mb-1"
          >
            <span className="truncate" title={flyoutNode.name}>
              {flyoutNode.name}
            </span>
            <span className="text-[10px] tabular-nums text-inkMuted shrink-0">
              {folderCountMap.get(flyoutNode.full_path) ?? 0}
            </span>
          </button>
          {renderFlyoutNodes(flyoutNode.children, 0)}
        </div>
      )}

      {/* Context menu for folders */}
      {contextMenu && (
        <div
          style={{ left: contextMenu.x, top: contextMenu.y }}
          className="fixed z-50 w-44 rounded-lg border border-line/15 bg-modal py-1 shadow-2xl text-xs"
        >
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.fullPath;
              setContextMenu(null);
              onCreateFolder(target);
            }}
            className="w-full flex items-center gap-2 px-3 py-1.5 text-left text-ink hover:bg-line/[0.06]"
          >
            <FolderPlus className="h-3.5 w-3.5 text-accent" />
            <span>新建子目录</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.fullPath;
              setContextMenu(null);
              onRenameFolder(target);
            }}
            className="w-full flex items-center gap-2 px-3 py-1.5 text-left text-ink hover:bg-line/[0.06]"
          >
            <Pencil className="h-3.5 w-3.5 text-inkSub" />
            <span>重命名分组</span>
          </button>
          <button
            type="button"
            onClick={() => {
              const target = contextMenu.fullPath;
              setContextMenu(null);
              onDeleteFolder(target);
            }}
            className="w-full flex items-center gap-2 px-3 py-1.5 text-left text-danger hover:bg-danger/10"
          >
            <Trash2 className="h-3.5 w-3.5 text-danger" />
            <span>删除分组</span>
          </button>
        </div>
      )}
    </aside>
  );
}
