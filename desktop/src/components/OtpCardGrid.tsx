import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  DndContext,
  DragOverlay,
  PointerSensor,
  closestCenter,
  useSensor,
  useSensors,
  type DragEndEvent,
  type DragStartEvent,
} from "@dnd-kit/core";
import {
  SortableContext,
  arrayMove,
  rectSortingStrategy,
} from "@dnd-kit/sortable";
import { Plus } from "lucide-react";
import type {
  CardDensity,
  DesktopOtpSnapshot,
  EntrySummary,
  GridColumns,
  NextOtpMode,
  SortMode,
} from "../types";
import { OtpCard } from "./OtpCard";

interface OtpCardGridProps {
  entries: EntrySummary[];
  otpMap: Record<string, DesktopOtpSnapshot>;
  groupNameByUuid: Map<string, string>;
  gridColumns: GridColumns;
  cardDensity: CardDensity;
  sortMode: SortMode;
  nextOtpMode: NextOtpMode;
  nextOtpThresholdSecs: number;
  globalHidden: boolean;
  revealedUuids: Set<string>;
  selectedUuid: string | null;
  copiedUuid: string | null;
  searchQuery: string;
  syncEpoch: number;
  onReorderVisible: (newVisibleOrder: string[]) => void;
  onCopy: (uuid: string, useNext?: boolean) => void;
  onToggleFavorite: (uuid: string) => void;
  onToggleReveal: (uuid: string) => void;
  onExportQr: (entry: EntrySummary) => void;
  onEdit: (uuid: string) => void;
  onDelete: (entry: EntrySummary) => void;
  onAdvanceHotp: (uuid: string) => void;
  onAddEntry: () => void;
}

function resolveGridColsClass(
  gridColumns: GridColumns,
  density: CardDensity,
  gridWidth: number
): string {
  if (gridColumns === "1") {
    return "grid-cols-1";
  }
  if (gridColumns === "2") {
    return "grid-cols-2";
  }
  if (gridColumns === "3") {
    return "grid-cols-3";
  }
  if (gridColumns === "4") {
    // Clamp 4 columns down to 3 when physical grid width drops below 680px (e.g. 880px window + expanded sidebar).
    return gridWidth > 0 && gridWidth < 680 ? "grid-cols-3" : "grid-cols-4";
  }
  return density === "compact"
    ? "grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4"
    : "grid-cols-1 md:grid-cols-2 xl:grid-cols-3";
}

export function OtpCardGrid({
  entries,
  otpMap,
  groupNameByUuid,
  gridColumns,
  cardDensity,
  sortMode,
  nextOtpMode,
  nextOtpThresholdSecs,
  globalHidden,
  revealedUuids,
  selectedUuid,
  copiedUuid,
  searchQuery,
  syncEpoch,
  onReorderVisible,
  onCopy,
  onToggleFavorite,
  onToggleReveal,
  onExportQr,
  onEdit,
  onDelete,
  onAdvanceHotp,
  onAddEntry,
}: OtpCardGridProps) {
  const [activeId, setActiveId] = useState<string | null>(null);
  const [gridWidth, setGridWidth] = useState(0);
  const [visibleUuids, setVisibleUuids] = useState<Set<string>>(() => new Set());
  const gridContainerRef = useRef<HTMLDivElement>(null);
  const lastDragEndAtRef = useRef(0);

  const canDrag = sortMode === "custom" && searchQuery.trim() === "";
  const useVisibilityPause = entries.length > 100;

  // 220ms hold differentiates dragging from quick click-to-copy cleanly.
  const sensors = useSensors(
    useSensor(PointerSensor, {
      activationConstraint: {
        delay: 220,
        tolerance: 5,
      },
    })
  );

  // Bind ResizeObserver once on the permanently mounted outer container.
  useEffect(() => {
    const el = gridContainerRef.current;
    if (!el || typeof ResizeObserver === "undefined") {
      return;
    }
    setGridWidth(el.clientWidth);
    const observer = new ResizeObserver((entriesObs) => {
      const nextWidth = entriesObs[0]?.contentRect.width ?? el.clientWidth;
      setGridWidth((prev) =>
        Math.abs(prev - nextWidth) >= 2 ? nextWidth : prev
      );
    });
    observer.observe(el);
    return () => {
      observer.disconnect();
    };
  }, []);

  // Pause 1Hz subscriptions & CSS animations for off-screen cards in large vaults (>100 entries).
  useEffect(() => {
    if (!useVisibilityPause || typeof IntersectionObserver === "undefined") {
      setVisibleUuids((prev) => (prev.size === 0 ? prev : new Set()));
      return;
    }
    const container = gridContainerRef.current;
    if (!container) {
      return;
    }
    const visibleSet = new Set<string>();
    const io = new IntersectionObserver(
      (obsEntries) => {
        let changed = false;
        for (const item of obsEntries) {
          const uuid = (item.target as HTMLElement).dataset.entryUuid;
          if (!uuid) {
            continue;
          }
          if (item.isIntersecting) {
            if (!visibleSet.has(uuid)) {
              visibleSet.add(uuid);
              changed = true;
            }
          } else if (visibleSet.delete(uuid)) {
            changed = true;
          }
        }
        if (changed) {
          setVisibleUuids(new Set(visibleSet));
        }
      },
      { root: container.parentElement, rootMargin: "200px 0px" }
    );

    const nodes = container.querySelectorAll<HTMLElement>("[data-entry-uuid]");
    for (const node of nodes) {
      io.observe(node);
    }
    return () => {
      io.disconnect();
    };
  }, [useVisibilityPause, entries, gridColumns, cardDensity]);

  // Memoize per-entry group labels so `OtpCard` React.memo receives stable array references.
  const groupNamesByEntry = useMemo(() => {
    const map = new Map<string, string[]>();
    for (const entry of entries) {
      map.set(
        entry.uuid,
        entry.groups
          .map((gid) => groupNameByUuid.get(gid))
          .filter((name): name is string => Boolean(name))
      );
    }
    return map;
  }, [entries, groupNameByUuid]);

  const entryIds = useMemo(() => entries.map((e) => e.uuid), [entries]);

  // Swallow trailing native click within 260ms of drag release/cancel ONLY on card body clicks.
  const guardedCardCopy = useCallback(
    (uuid: string) => {
      if (Date.now() - lastDragEndAtRef.current < 260) {
        return;
      }
      onCopy(uuid, false);
    },
    [onCopy]
  );

  const directCopy = useCallback(
    (uuid: string, useNext: boolean = false) => {
      onCopy(uuid, useNext);
    },
    [onCopy]
  );

  function handleDragStart(event: DragStartEvent) {
    setActiveId(String(event.active.id));
  }

  function handleDragEnd(event: DragEndEvent) {
    lastDragEndAtRef.current = Date.now();
    const { active, over } = event;
    setActiveId(null);
    if (!over || active.id === over.id) {
      return;
    }
    const oldIdx = entries.findIndex((e) => e.uuid === active.id);
    const newIdx = entries.findIndex((e) => e.uuid === over.id);
    if (oldIdx < 0 || newIdx < 0) {
      return;
    }
    const reordered = arrayMove(entries, oldIdx, newIdx).map((e) => e.uuid);
    onReorderVisible(reordered);
  }

  function handleDragCancel() {
    lastDragEndAtRef.current = Date.now();
    setActiveId(null);
  }

  if (entries.length === 0) {
    return (
      <div
        ref={gridContainerRef}
        className="w-full h-full flex flex-col items-center justify-center text-center px-6"
      >
        <p className="text-sm font-medium text-ink">
          {searchQuery ? "没有匹配当前搜索条件的账号" : "当前分组暂无动态码条目"}
        </p>
        <p className="text-xs text-inkMuted mt-1.5">
          {searchQuery
            ? "尝试清除筛选词或切换左侧分组目录"
            : "点击下方按钮新增 TOTP / HOTP / Steam 账号，或从左侧导入 Aegis 备份"}
        </p>
        {!searchQuery && (
          <button
            type="button"
            onClick={onAddEntry}
            className="mt-4 flex items-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 px-3.5 py-2 text-xs font-medium text-white transition-colors"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>新增第一条账号</span>
          </button>
        )}
      </div>
    );
  }

  const activeEntry = activeId
    ? entries.find((e) => e.uuid === activeId) ?? null
    : null;

  const gridClass = resolveGridColsClass(gridColumns, cardDensity, gridWidth);

  return (
    <div ref={gridContainerRef} className="w-full">
      <DndContext
        sensors={sensors}
        collisionDetection={closestCenter}
        onDragStart={handleDragStart}
        onDragEnd={handleDragEnd}
        onDragCancel={handleDragCancel}
      >
        <SortableContext items={entryIds} strategy={rectSortingStrategy}>
          <div
            id="fk-otp-grid"
            className={`grid ${gridClass} ${
              cardDensity === "compact" ? "gap-2.5 p-3.5" : "gap-3 p-4"
            }`}
          >
            {entries.map((entry) => {
              const snap = otpMap[entry.uuid];
              const isRevealedIndividually =
                globalHidden && revealedUuids.has(entry.uuid);
              const isHidden = globalHidden && !isRevealedIndividually;

              return (
                <OtpCard
                  key={entry.uuid}
                  entry={entry}
                  otpSnapshot={snap}
                  groupNames={groupNamesByEntry.get(entry.uuid) ?? []}
                  density={cardDensity}
                  globalHidden={globalHidden}
                  isHidden={isHidden}
                  isRevealedIndividually={isRevealedIndividually}
                  isSelected={selectedUuid === entry.uuid}
                  justCopied={copiedUuid === entry.uuid}
                  draggable={canDrag}
                  syncEpoch={syncEpoch}
                  nextOtpMode={nextOtpMode}
                  nextOtpThresholdSecs={nextOtpThresholdSecs}
                  paused={useVisibilityPause && !visibleUuids.has(entry.uuid)}
                  onCardCopy={guardedCardCopy}
                  onDirectCopy={directCopy}
                  onToggleFavorite={onToggleFavorite}
                  onToggleReveal={onToggleReveal}
                  onExportQr={onExportQr}
                  onEdit={onEdit}
                  onDelete={onDelete}
                  onAdvanceHotp={onAdvanceHotp}
                />
              );
            })}
          </div>
        </SortableContext>

        <DragOverlay>
          {activeEntry ? (
            (() => {
              const activeRevealedIndividually =
                globalHidden && revealedUuids.has(activeEntry.uuid);
              return (
                <OtpCard
                  entry={activeEntry}
                  otpSnapshot={otpMap[activeEntry.uuid]}
                  groupNames={groupNamesByEntry.get(activeEntry.uuid) ?? []}
                  density={cardDensity}
                  globalHidden={globalHidden}
                  isHidden={globalHidden && !activeRevealedIndividually}
                  isRevealedIndividually={activeRevealedIndividually}
              isSelected={false}
              justCopied={false}
              draggable={false}
              syncEpoch={syncEpoch}
              nextOtpMode={nextOtpMode}
              nextOtpThresholdSecs={nextOtpThresholdSecs}
              isOverlay={true}
              staticMode={true}
              onCardCopy={() => {}}
              onDirectCopy={() => {}}
              onToggleFavorite={() => {}}
              onToggleReveal={() => {}}
              onExportQr={() => {}}
              onEdit={() => {}}
              onDelete={() => {}}
                  onAdvanceHotp={() => {}}
                />
              );
            })()
          ) : null}
        </DragOverlay>
      </DndContext>
    </div>
  );
}
