import { memo, useCallback, useEffect, useState } from "react";
import { useSortable } from "@dnd-kit/sortable";
import { CSS } from "@dnd-kit/utilities";
import {
  AlertTriangle,
  Check,
  Copy,
  Eye,
  EyeOff,
  Pencil,
  QrCode,
  RotateCw,
  Star,
  Trash2,
} from "lucide-react";
import type {
  CardDensity,
  DesktopOtpSnapshot,
  EntrySummary,
  NextOtpMode,
} from "../types";
import { buildSafeIconDataUrl, getMonogramAvatar } from "../utils/avatar";
import { formatOtpCode } from "../utils/otpFormat";
import { CountdownBottomBar, CountdownIndicator } from "./CountdownIndicator";

interface OtpCardProps {
  entry: EntrySummary;
  otpSnapshot: DesktopOtpSnapshot | undefined;
  groupNames: string[];
  density: CardDensity;
  globalHidden: boolean;
  isHidden: boolean;
  isRevealedIndividually: boolean;
  isSelected: boolean;
  justCopied: boolean;
  draggable: boolean;
  syncEpoch: number;
  nextOtpMode: NextOtpMode;
  nextOtpThresholdSecs: number;
  isOverlay?: boolean;
  staticMode?: boolean;
  paused?: boolean;
  onCardCopy: (uuid: string) => void;
  onDirectCopy: (uuid: string, useNext?: boolean) => void;
  onToggleFavorite: (uuid: string) => void;
  onToggleReveal: (uuid: string) => void;
  onExportQr: (entry: EntrySummary) => void;
  onEdit: (uuid: string) => void;
  onDelete: (entry: EntrySummary) => void;
  onAdvanceHotp: (uuid: string) => void;
}

function maskOtpCode(code: string): string {
  if (code.length === 5) {
    return "•••••";
  }
  if (code.length === 8) {
    return "•••• ••••";
  }
  if (code.length === 10) {
    return "••••• •••••";
  }
  return "••• •••";
}

export const OtpCard = memo(function OtpCard({
  entry,
  otpSnapshot,
  groupNames,
  density,
  globalHidden,
  isHidden,
  isRevealedIndividually,
  isSelected,
  justCopied,
  draggable,
  syncEpoch,
  nextOtpMode,
  nextOtpThresholdSecs,
  isOverlay = false,
  staticMode = false,
  paused = false,
  onCardCopy,
  onDirectCopy,
  onToggleFavorite,
  onToggleReveal,
  onExportQr,
  onEdit,
  onDelete,
  onAdvanceHotp,
}: OtpCardProps) {
  const {
    attributes,
    listeners,
    setNodeRef,
    transform,
    transition,
    isDragging,
  } = useSortable({
    id: entry.uuid,
    disabled: !draggable || isOverlay,
  });

  const sortableStyle: React.CSSProperties = isOverlay
    ? {}
    : {
        transform: CSS.Translate.toString(transform),
        transition,
      };

  const otpResult = otpSnapshot?.result;
  const hasOtpResultObj = typeof otpResult === "object" && otpResult !== null;
  const isOk = hasOtpResultObj && "Ok" in otpResult;
  const okVal =
    isOk && typeof otpResult.Ok === "object" && otpResult.Ok !== null
      ? otpResult.Ok
      : null;
  const errText = hasOtpResultObj && "Err" in otpResult ? otpResult.Err : null;

  const totp = okVal && "Totp" in okVal ? okVal.Totp : null;
  const hotp = okVal && "Hotp" in okVal ? okVal.Hotp : null;

  const rawCode = totp ? totp.code : hotp ? hotp.code : "";
  const formattedCode = rawCode
    ? isHidden
      ? maskOtpCode(rawCode)
      : formatOtpCode(rawCode)
    : "------";

  const iconUrl = buildSafeIconDataUrl(entry.icon, entry.icon_mime);
  const [iconFailed, setIconFailed] = useState(false);
  useEffect(() => {
    setIconFailed(false);
  }, [iconUrl]);

  const handleCopyNext = useCallback(() => {
    onDirectCopy(entry.uuid, true);
  }, [onDirectCopy, entry.uuid]);

  const effectiveStatic = staticMode || isOverlay || paused;

  const safeIssuer = entry.issuer ?? "";
  const safeName = entry.name ?? "";
  const issuerDisplay = entry.issuer || entry.name || "未命名账号";
  const safeEntryType = entry.entry_type ?? "";
  const monogram = getMonogramAvatar(safeIssuer, safeName);
  const compact = density === "compact";
  const normalizedType = safeEntryType.trim().toLowerCase();
  const isStandardOtpType = ["totp", "hotp", "steam"].includes(normalizedType);
  const typeBadge =
    normalizedType === "hotp"
      ? "HOTP"
      : normalizedType === "steam"
      ? "Steam"
      : normalizedType === "totp"
      ? (entry.period !== null && entry.period !== 30) ||
        (entry.digits !== null && entry.digits !== 6)
        ? `${entry.digits ?? 6}位·${entry.period ?? 30}s`
        : null
      : safeEntryType.toUpperCase();

  const cardSurfaceClass = isOverlay
    ? "bg-cardHover border-accent/60 shadow-[0_14px_30px_-8px_rgb(15_23_42/0.35)] scale-[1.02]"
    : isDragging
    ? "opacity-35 bg-card border-dashed border-line/25"
    : justCopied
    ? "bg-card border-success/55 fk-card-shadow fk-copy-ring"
    : isSelected
    ? "bg-cardHover border-accent/60 ring-1 ring-accent/35 fk-card-shadow"
    : "bg-card hover:bg-cardHover border-hairline hover:border-line/[0.18] fk-card-shadow";

  const renderAvatar = (sizeClass: string) =>
    iconUrl && !iconFailed ? (
      <img
        src={iconUrl}
        alt=""
        draggable={false}
        onError={() => setIconFailed(true)}
        className={`${sizeClass} rounded-lg object-cover border border-line/10 bg-input shrink-0`}
      />
    ) : (
      <div
        className={`${sizeClass} rounded-lg border ${monogram.swatchClass} flex items-center justify-center font-semibold text-xs shrink-0`}
      >
        {monogram.letter}
      </div>
    );

  const renderActionButtons = () => (
    <>
      <button
        type="button"
        title={entry.favorite ? "取消收藏" : "设为收藏"}
        onClick={() => onToggleFavorite(entry.uuid)}
        className={`p-1 rounded hover:bg-line/10 transition-colors ${
          entry.favorite ? "text-warn" : "text-inkMuted hover:text-ink"
        }`}
      >
        <Star className={`h-3.5 w-3.5 ${entry.favorite ? "fill-warn" : ""}`} />
      </button>

      {isOk && globalHidden && (
        <button
          type="button"
          title={
            isHidden
              ? "已遮罩 · 点击临时显示（10 秒后自动恢复）"
              : "临时显示中 · 点击立即恢复遮罩"
          }
          onClick={() => onToggleReveal(entry.uuid)}
          className={`p-1 rounded hover:bg-line/10 transition-colors ${
            isRevealedIndividually
              ? "text-accent"
              : "text-inkMuted hover:text-ink"
          }`}
        >
          {isHidden ? (
            <EyeOff className="h-3.5 w-3.5" />
          ) : (
            <Eye className="h-3.5 w-3.5" />
          )}
        </button>
      )}

      {isStandardOtpType && (
        <button
          type="button"
          title="离线导出二维码"
          onClick={() => onExportQr(entry)}
          className="p-1 rounded text-inkMuted hover:text-ink hover:bg-line/10 transition-colors"
        >
          <QrCode className="h-3.5 w-3.5" />
        </button>
      )}

      <button
        type="button"
        title="编辑条目"
        onClick={() => onEdit(entry.uuid)}
        className="p-1 rounded text-inkMuted hover:text-ink hover:bg-line/10 transition-colors"
      >
        <Pencil className="h-3.5 w-3.5" />
      </button>

      <button
        type="button"
        title="删除条目"
        onClick={() => onDelete(entry)}
        className="p-1 rounded text-inkMuted hover:text-danger hover:bg-danger/10 transition-colors"
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </>
  );

  if (compact) {
    return (
      <div
        ref={setNodeRef}
        data-entry-uuid={entry.uuid}
        style={sortableStyle}
        {...attributes}
        {...listeners}
        onClick={(e) => {
          e.stopPropagation();
          if (isOk && !isDragging) {
            onCardCopy(entry.uuid);
          }
        }}
        className={`fk-card-container group relative w-full min-w-0 overflow-hidden touch-pan-y rounded-lg border transition-[background-color,border-color,box-shadow] duration-150 select-none ${
          isOk ? "cursor-pointer" : "cursor-default"
        } ${cardSurfaceClass}`}
      >
        <div
          className={`fk-compact-layout relative w-full h-full flex flex-col px-3 py-2.5 pb-3 min-w-0 transition-transform duration-150 ${
            isOk && !isDragging && !isOverlay ? "group-active:scale-[0.988]" : ""
          }`}
        >
          {/* Left/Top row: Avatar + Issuer/Name + Title-scoped hover toolbar */}
          <div className="relative flex items-center gap-2 min-w-0 flex-1">
            {renderAvatar("fk-compact-avatar h-7 w-7")}
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1 min-w-0">
                {entry.favorite && (
                  <Star className="h-3 w-3 text-warn fill-warn shrink-0" />
                )}
                <span
                  className="text-xs font-semibold text-ink truncate"
                  title={issuerDisplay}
                >
                  {issuerDisplay}
                </span>
                {typeBadge && (
                  <span className="fk-compact-type-badge text-[10px] font-mono rounded bg-line/[0.05] border border-hairline px-1 py-0 text-inkSub shrink-0">
                    {typeBadge}
                  </span>
                )}
              </div>
              <div
                className="text-[11px] text-inkSub truncate"
                title={entry.name || undefined}
              >
                {entry.name || "—"}
              </div>
            </div>

            {/* Anchored to title block so it NEVER covers the right-side OTP or clickable Next-OTP pill */}
            <div
              className="absolute right-0 top-1/2 -translate-y-1/2 z-10 flex items-center gap-0.5 rounded-md border border-line/15 bg-modal/95 backdrop-blur-md px-1 py-0.5 shadow-md opacity-0 pointer-events-none group-hover:opacity-100 group-hover:pointer-events-auto focus-within:opacity-100 focus-within:pointer-events-auto transition-opacity duration-150"
              onPointerDown={(e) => e.stopPropagation()}
              onClick={(e) => e.stopPropagation()}
            >
              {renderActionButtons()}
            </div>
          </div>

          {/* Right/Bottom row: Single-line OTP + Countdown + Copy */}
          <div className="fk-compact-code-row flex items-center gap-2 shrink-0">
            {isOk ? (
              <>
                <span
                  className={`fk-compact-code font-mono text-base font-semibold tracking-wider tabular-nums whitespace-nowrap ${
                    isHidden ? "text-inkSub" : "text-code-hero"
                  }`}
                >
                  {formattedCode}
                </span>

                {totp && (
                  <CountdownIndicator
                    period={totp.period}
                    syncEpoch={syncEpoch}
                    nextCode={otpSnapshot?.next_code ?? null}
                    nextOtpMode={nextOtpMode}
                    nextOtpThresholdSecs={nextOtpThresholdSecs}
                    isHidden={isHidden}
                    compact={true}
                    staticMode={effectiveStatic}
                    onCopyNext={handleCopyNext}
                  />
                )}

                {hotp && (
                  <button
                    type="button"
                    title={`当前计数器 ${hotp.counter}，点击生成下一码`}
                    onPointerDown={(e) => e.stopPropagation()}
                    onClick={(e) => {
                      e.stopPropagation();
                      onAdvanceHotp(entry.uuid);
                    }}
                    className="flex items-center gap-1 rounded border border-line/10 bg-input hover:border-accent/50 px-1.5 py-0.5 text-[10px] text-inkSub hover:text-ink transition-colors whitespace-nowrap shrink-0"
                  >
                    <RotateCw className="h-3 w-3" />
                    <span className="tabular-nums">#{hotp.counter}</span>
                  </button>
                )}

                <button
                  type="button"
                  title="安全复制动态码"
                  onPointerDown={(e) => e.stopPropagation()}
                  onClick={(e) => {
                    e.stopPropagation();
                    onDirectCopy(entry.uuid, false);
                  }}
                  className={`${
                    justCopied ? "" : "fk-compact-copy-btn"
                  } p-1 rounded border transition-colors shrink-0 ${
                    justCopied
                      ? "border-success/50 bg-success/15 text-success"
                      : "border-line/10 bg-input text-inkSub hover:border-accent/50 hover:text-ink"
                  }`}
                >
                  {justCopied ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                </button>
              </>
            ) : (
              <span
                className="text-[11px] text-warn whitespace-nowrap"
                title={errText ?? ""}
              >
                暂不支持
              </span>
            )}
          </div>
        </div>
        {isOk && totp && (
          <CountdownBottomBar
            period={totp.period}
            syncEpoch={syncEpoch}
            compact={true}
            staticMode={effectiveStatic}
          />
        )}
      </div>
    );
  }

  return (
    <div
      ref={setNodeRef}
      data-entry-uuid={entry.uuid}
      style={sortableStyle}
      {...attributes}
      {...listeners}
      onClick={(e) => {
        e.stopPropagation();
        if (isOk && !isDragging) {
          onCardCopy(entry.uuid);
        }
      }}
      className={`fk-card-container group relative w-full min-w-0 overflow-hidden touch-pan-y rounded-lg border transition-[background-color,border-color,box-shadow] duration-150 select-none ${
        isOk ? "cursor-pointer" : "cursor-default"
      } ${cardSurfaceClass}`}
    >
      <div
        className={`relative w-full h-full flex flex-col p-3.5 pb-4 transition-transform duration-150 ${
          isOk && !isDragging && !isOverlay ? "group-active:scale-[0.988]" : ""
        }`}
      >
        {/* Top row: Full-width Avatar + Issuer/Name */}
      <div className="flex items-center gap-2.5 min-w-0 mb-3">
        {renderAvatar("h-8 w-8")}
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 min-w-0">
            {entry.favorite && (
              <Star className="h-3 w-3 text-warn fill-warn shrink-0" />
            )}
            <span
              className="text-xs font-semibold text-ink truncate"
              title={issuerDisplay}
            >
              {issuerDisplay}
            </span>
            {typeBadge && (
              <span className="fk-std-hide-narrow text-[10px] font-mono rounded bg-line/[0.05] border border-hairline px-1.5 py-0 text-inkSub shrink-0">
                {typeBadge}
              </span>
            )}
          </div>
          <div
            className="text-[11px] text-inkSub truncate mt-0.5"
            title={entry.name || undefined}
          >
            {entry.name || "—"}
          </div>
        </div>
      </div>

      {/* Zero-layout-footprint frosted hover toolbar */}
      <div
        className="absolute top-2 right-2 z-10 flex items-center gap-0.5 rounded-md border border-line/15 bg-modal/95 backdrop-blur-md px-1 py-0.5 shadow-md opacity-0 pointer-events-none group-hover:opacity-100 group-hover:pointer-events-auto focus-within:opacity-100 focus-within:pointer-events-auto transition-opacity duration-150"
        onPointerDown={(e) => e.stopPropagation()}
        onClick={(e) => e.stopPropagation()}
      >
        {renderActionButtons()}
      </div>

      {/* Middle row: Single-line OTP + Countdown (wraps next-pill cleanly when <=235px) + HOTP / Copy */}
      {isOk ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 min-w-0">
          <div
            className={`fk-std-code order-1 mr-auto font-mono text-2xl font-bold tracking-wider tabular-nums whitespace-nowrap ${
              isHidden ? "text-inkSub" : "text-code-hero"
            }`}
          >
            {formattedCode}
          </div>

          {totp && (
            <CountdownIndicator
              period={totp.period}
              syncEpoch={syncEpoch}
              nextCode={otpSnapshot?.next_code ?? null}
              nextOtpMode={nextOtpMode}
              nextOtpThresholdSecs={nextOtpThresholdSecs}
              isHidden={isHidden}
              compact={false}
              staticMode={effectiveStatic}
              onCopyNext={handleCopyNext}
            />
          )}

          {hotp && (
            <button
              type="button"
              title={`当前计数器 ${hotp.counter}，点击生成下一码`}
              onPointerDown={(e) => e.stopPropagation()}
              onClick={(e) => {
                e.stopPropagation();
                onAdvanceHotp(entry.uuid);
              }}
              className="order-2 flex items-center gap-1 rounded-md border border-line/15 bg-input hover:border-accent/50 px-2 py-1 text-[10px] text-inkSub hover:text-ink transition-colors whitespace-nowrap shrink-0"
            >
              <RotateCw className="h-3 w-3" />
              <span className="tabular-nums">#{hotp.counter}</span>
            </button>
          )}

          <button
            type="button"
            title="安全复制动态码"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={(e) => {
              e.stopPropagation();
              onDirectCopy(entry.uuid, false);
            }}
            className={`${
              justCopied ? "" : "fk-std-hide-narrow"
            } order-2 p-1.5 rounded-md border transition-colors shrink-0 ${
              justCopied
                ? "border-success/50 bg-success/15 text-success"
                : "border-line/15 bg-input text-inkSub hover:border-accent/50 hover:text-ink"
            }`}
          >
            {justCopied ? (
              <Check className="h-3.5 w-3.5" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      ) : (
        <div className="flex items-center justify-between gap-2 rounded-md bg-input border border-warn/30 px-2.5 py-2">
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="h-3.5 w-3.5 text-warn shrink-0" />
            <span
              className="text-[11px] text-warn truncate"
              title={errText ?? ""}
            >
              暂不支持生成此类型验证码
            </span>
          </div>
          <button
            type="button"
            onPointerDown={(e) => e.stopPropagation()}
            onClick={(e) => {
              e.stopPropagation();
              onEdit(entry.uuid);
            }}
            className="text-[11px] text-accent hover:underline shrink-0"
          >
            查看详情
          </button>
        </div>
      )}

      {/* Footer tags */}
      <div className="mt-auto pt-2.5 min-h-[20px] flex items-center justify-between gap-2 min-w-0">
        <div className="flex items-center gap-1 min-w-0 overflow-hidden">
          {groupNames.slice(0, 3).map((g) => (
            <span
              key={g}
              className="text-[10px] rounded bg-input border border-line/10 px-1.5 py-0.5 text-inkSub truncate max-w-[110px]"
              title={g}
            >
              {g}
            </span>
          ))}
          {groupNames.length > 3 && (
            <span className="text-[10px] text-inkMuted shrink-0">
              +{groupNames.length - 3}
            </span>
          )}
        </div>
        {entry.has_note && (
          <span className="text-[10px] text-inkMuted shrink-0">含备注</span>
        )}
      </div>
      </div>
      {isOk && totp && (
        <CountdownBottomBar
          period={totp.period}
          syncEpoch={syncEpoch}
          compact={false}
          staticMode={effectiveStatic}
        />
      )}
    </div>
  );
});
