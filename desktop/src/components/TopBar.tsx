import { Eye, EyeOff, Plus, Search, X } from "lucide-react";
import type { ActiveFilter } from "../types";

interface TopBarProps {
  activeFilter: ActiveFilter;
  visibleCount: number;
  searchQuery: string;
  globalHidden: boolean;
  searchInputRef: React.RefObject<HTMLInputElement>;
  onSearchChange: (value: string) => void;
  onToggleGlobalHidden: () => void;
  onAddEntry: () => void;
}

export function TopBar({
  activeFilter,
  visibleCount,
  searchQuery,
  globalHidden,
  searchInputRef,
  onSearchChange,
  onToggleGlobalHidden,
  onAddEntry,
}: TopBarProps) {
  const title =
    activeFilter.kind === "all"
      ? "全部账号"
      : activeFilter.kind === "favorites"
      ? "收藏账号"
      : activeFilter.kind === "ungrouped"
      ? "未分组账号"
      : activeFilter.path;

  return (
    <header className="h-12 px-4 border-b border-line/10 bg-canvas flex items-center gap-3 shrink-0">
      <div className="flex items-center gap-2 min-w-0">
        <h2
          className="text-xs font-semibold text-ink truncate max-w-[220px]"
          title={title}
        >
          {title}
        </h2>
        <span className="text-[11px] tabular-nums rounded-md bg-line/[0.05] border border-line/10 px-1.5 py-0.5 text-inkSub shrink-0">
          {visibleCount} 项
        </span>
      </div>

      <div className="flex-1 max-w-md ml-auto relative">
        <Search className="h-3.5 w-3.5 text-inkMuted absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
        <input
          ref={searchInputRef}
          type="text"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.nativeEvent.isComposing || e.keyCode === 229) {
              return;
            }
            if (e.key === "Escape") {
              e.preventDefault();
              e.stopPropagation();
              if (searchQuery) {
                onSearchChange("");
              } else {
                e.currentTarget.blur();
              }
            }
          }}
          placeholder="搜索发行商 / 账号名 / 拼音首字母 (Ctrl+F)"
          className="w-full rounded-lg border border-line/10 bg-input pl-8 pr-7 py-1.5 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none transition-colors"
        />
        {searchQuery && (
          <button
            type="button"
            onClick={() => onSearchChange("")}
            className="absolute right-2 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
            aria-label="清空搜索"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        )}
      </div>

      <button
        type="button"
        onClick={onToggleGlobalHidden}
        title={
          globalHidden
            ? "当前已开启全局防窥，点击显示全部动态码"
            : "当前明文显示，点击开启全局防窥"
        }
        className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium active:scale-[0.97] transition-all duration-150 shrink-0 ${
          globalHidden
            ? "border-accent/45 bg-accent/15 text-accent"
            : "border-line/10 bg-card hover:bg-cardHover text-inkSub hover:text-ink"
        }`}
      >
        {globalHidden ? (
          <EyeOff className="h-3.5 w-3.5" />
        ) : (
          <Eye className="h-3.5 w-3.5" />
        )}
        <span>{globalHidden ? "防窥中" : "已显示"}</span>
      </button>

      <button
        type="button"
        onClick={onAddEntry}
        className="flex items-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 px-3 py-1.5 text-xs font-medium text-white active:scale-[0.97] transition-all duration-150 shrink-0"
      >
        <Plus className="h-3.5 w-3.5" />
        <span>新增条目</span>
      </button>
    </header>
  );
}
