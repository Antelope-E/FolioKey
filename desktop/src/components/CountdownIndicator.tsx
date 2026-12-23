import { memo, useCallback, useMemo, useSyncExternalStore } from "react";
import type { NextOtpMode } from "../types";
import { formatOtpCode } from "../utils/otpFormat";
import {
  getSecondClockSnapshot,
  subscribeSecondClock,
} from "../utils/secondClock";

interface CountdownIndicatorProps {
  period: number;
  syncEpoch: number;
  nextCode: string | null;
  nextOtpMode: NextOtpMode;
  nextOtpThresholdSecs: number;
  isHidden: boolean;
  compact: boolean;
  staticMode?: boolean;
  onCopyNext: () => void;
}

const RING_RADIUS = 8;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

const noopSubscribe = () => () => {};

function zoneForRemaining(remaining: number): 0 | 1 | 2 {
  if (remaining <= 5) {
    return 2;
  }
  if (remaining <= 10) {
    return 1;
  }
  return 0;
}

function useCountdownCycle(
  period: number,
  syncEpoch: number,
  staticMode: boolean
) {
  const safePeriod = Math.max(1, period);
  const nowSec = useSyncExternalStore(
    staticMode ? noopSubscribe : subscribeSecondClock,
    getSecondClockSnapshot
  );

  const cycleIdx = Math.floor(nowSec / safePeriod);
  const remaining = Math.max(1, safePeriod - (nowSec % safePeriod));

  const anchorElapsedMs = useMemo(() => {
    if (staticMode) {
      return 0;
    }
    const periodMs = safePeriod * 1000;
    return Date.now() % periodMs;
  }, [safePeriod, cycleIdx, syncEpoch, staticMode]);

  const isDanger = remaining <= 5;
  const isWarn = !isDanger && remaining <= 10;
  const animKey = `${safePeriod}-${cycleIdx}-${syncEpoch}`;
  const staticFractionRemaining = Math.max(
    0,
    Math.min(1, remaining / safePeriod)
  );

  return {
    safePeriod,
    remaining,
    anchorElapsedMs,
    isDanger,
    isWarn,
    animKey,
    staticFractionRemaining,
  };
}

/**
 * Isolated GPU-composited countdown ring + optional next-cycle pill.
 * Consumes the shared singleton 1Hz clock via `useSyncExternalStore`, freezes
 * `anchorElapsedMs` per `(period, cycleIdx, syncEpoch)`, and pauses when `staticMode`
 * is active (drag overlay or off-screen card in large vaults).
 */
export const CountdownIndicator = memo(function CountdownIndicator({
  period,
  syncEpoch,
  nextCode,
  nextOtpMode,
  nextOtpThresholdSecs,
  isHidden,
  compact,
  staticMode = false,
  onCopyNext,
}: CountdownIndicatorProps) {
  const {
    safePeriod,
    remaining,
    anchorElapsedMs,
    isDanger,
    isWarn,
    animKey,
    staticFractionRemaining,
  } = useCountdownCycle(period, syncEpoch, staticMode);

  const strokeColor = isDanger
    ? "rgb(var(--danger))"
    : isWarn
    ? "rgb(var(--warning))"
    : "rgb(var(--accent))";
  const textColor = isDanger
    ? "text-danger"
    : isWarn
    ? "text-warn"
    : "text-inkSub";

  const showNextPill =
    Boolean(nextCode) &&
    (nextOtpMode === "always" ||
      (nextOtpMode === "threshold" && remaining <= nextOtpThresholdSecs));

  const maskedNext =
    nextCode && nextCode.length === 5 ? "•••••" : "••• •••";

  const staticDashOffset =
    RING_CIRCUMFERENCE * (1 - staticFractionRemaining);

  const ringEl = (
    <div className="flex items-center gap-1.5 order-2 shrink-0">
      <div
        className={`relative flex items-center justify-center ${
          compact ? "fk-compact-ring h-5 w-5" : "h-5 w-5"
        }`}
      >
        <svg className="h-full w-full -rotate-90" viewBox="0 0 20 20">
          <circle
            cx="10"
            cy="10"
            r={RING_RADIUS}
            fill="none"
            stroke="rgb(var(--border-base) / 0.14)"
            strokeWidth="2"
          />
          {staticMode ? (
            <circle
              cx="10"
              cy="10"
              r={RING_RADIUS}
              fill="none"
              stroke={strokeColor}
              strokeWidth="2"
              strokeDasharray={RING_CIRCUMFERENCE}
              strokeDashoffset={staticDashOffset}
              strokeLinecap="butt"
            />
          ) : (
            <circle
              key={`ring-${animKey}`}
              cx="10"
              cy="10"
              r={RING_RADIUS}
              fill="none"
              stroke={strokeColor}
              strokeWidth="2"
              strokeDasharray={RING_CIRCUMFERENCE}
              strokeLinecap="butt"
              className="fk-ring-drain"
              style={
                {
                  "--fk-ring-c": `${RING_CIRCUMFERENCE}`,
                  animationDuration: `${safePeriod}s`,
                  animationDelay: `-${anchorElapsedMs}ms`,
                } as React.CSSProperties
              }
            />
          )}
        </svg>
      </div>
      <span
        className={`text-[11px] font-mono tabular-nums w-4 text-right font-medium ${textColor}`}
      >
        {remaining}
      </span>
    </div>
  );

  const nextPillEl =
    showNextPill && nextCode ? (
      <button
        type="button"
        title="点击直接安全复制下组验证码"
        onPointerDown={(e) => e.stopPropagation()}
        onClick={(e) => {
          e.stopPropagation();
          onCopyNext();
        }}
        className="inline-flex items-center gap-1 rounded-md border border-line/10 bg-input hover:border-accent/50 hover:bg-cardHover px-2 py-0.5 text-[10px] text-inkSub hover:text-ink transition-colors whitespace-nowrap shrink-0"
      >
        <span className="fk-next-pill-prefix text-inkMuted">下组</span>
        <span className="font-mono tabular-nums tracking-wide text-ink whitespace-nowrap">
          {isHidden ? maskedNext : formatOtpCode(nextCode)}
        </span>
      </button>
    ) : null;

  return compact ? (
    <div className="flex items-center gap-1.5 shrink-0">
      {nextPillEl}
      {ringEl}
    </div>
  ) : (
    <>
      {nextPillEl && (
        <div className="fk-std-next-wrap order-2 shrink-0">{nextPillEl}</div>
      )}
      {ringEl}
    </>
  );
});

interface CountdownBottomBarProps {
  period: number;
  syncEpoch: number;
  compact: boolean;
  staticMode?: boolean;
}

/**
 * Full-width GPU-composited bottom progress bar mounted directly on the outer
 * card shell. Subscribes only to `${cycleIdx}:${zone}` snapshots so seconds 30->11
 * trigger zero wasted React re-renders.
 */
export const CountdownBottomBar = memo(function CountdownBottomBar({
  period,
  syncEpoch,
  compact,
  staticMode = false,
}: CountdownBottomBarProps) {
  const safePeriod = Math.max(1, period);

  const getZoneSnapshot = useCallback(() => {
    const nowSec = getSecondClockSnapshot();
    const cycleIdx = Math.floor(nowSec / safePeriod);
    const remaining = Math.max(1, safePeriod - (nowSec % safePeriod));
    return `${cycleIdx}:${zoneForRemaining(remaining)}`;
  }, [safePeriod]);

  const cycleZone = useSyncExternalStore(
    staticMode ? noopSubscribe : subscribeSecondClock,
    getZoneSnapshot
  );

  const [cycleStr, zoneStr] = cycleZone.split(":");
  const cycleIdx = Number(cycleStr) || 0;
  const zone = Number(zoneStr) || 0;
  const isDanger = zone === 2;
  const isWarn = zone === 1;

  const anchorElapsedMs = useMemo(() => {
    if (staticMode) {
      return 0;
    }
    const periodMs = safePeriod * 1000;
    return Date.now() % periodMs;
  }, [safePeriod, cycleIdx, syncEpoch, staticMode]);

  const staticFractionRemaining = useMemo(() => {
    if (!staticMode) {
      return 1;
    }
    const nowSec = getSecondClockSnapshot();
    const remaining = Math.max(1, safePeriod - (nowSec % safePeriod));
    return Math.max(0, Math.min(1, remaining / safePeriod));
  }, [staticMode, safePeriod, cycleIdx, syncEpoch]);

  const barColor = isDanger
    ? "bg-danger"
    : isWarn
    ? "bg-warn"
    : "bg-accent/85";

  const animKey = `${safePeriod}-${cycleIdx}-${syncEpoch}`;

  return (
    <div
      className={`pointer-events-none absolute left-0 right-0 bottom-0 overflow-hidden rounded-b-lg bg-line/[0.06] ${
        compact ? "h-[1.5px]" : "h-[2px]"
      }`}
    >
      {staticMode ? (
        <div
          className={`h-full w-full ${barColor}`}
          style={{
            transformOrigin: "left center",
            transform: `scaleX(${staticFractionRemaining})`,
          }}
        />
      ) : (
        <div
          key={`bar-${animKey}`}
          className={`h-full w-full fk-bar-drain ${barColor}`}
          style={{
            animationDuration: `${safePeriod}s`,
            animationDelay: `-${anchorElapsedMs}ms`,
          }}
        />
      )}
    </div>
  );
});
