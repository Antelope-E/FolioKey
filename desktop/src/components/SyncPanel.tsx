import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Laptop,
  Loader2,
  Play,
  QrCode,
  RefreshCw,
  Smartphone,
  Square,
  Trash2,
  Wifi,
  WifiOff,
  X,
} from "lucide-react";
import {
  cancelPairingSession,
  copyActivePairingUri,
  revokeTrustedPeer,
  startPairingSession,
  startSyncServer,
  stopSyncServer,
  triggerPeerSync,
} from "../api";
import type {
  AppSettings,
  SyncPeerPairedEvent,
  SyncStatusDto,
  TrustedPeerDto,
  UpdateSettingsPayload,
  VaultSyncedEvent,
} from "../types";
import { ToggleSwitch } from "./ui/ToggleSwitch";

interface SyncPanelProps {
  settings: AppSettings;
  syncStatus: SyncStatusDto | null;
  trustedPeers: TrustedPeerDto[];
  lastPairedEvent: SyncPeerPairedEvent | null;
  lastSyncedEvent: VaultSyncedEvent | null;
  closing: boolean;
  onPatchSettings: (partial: UpdateSettingsPayload) => void;
  onRefreshSyncState: () => Promise<SyncStatusDto | null>;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

interface PairingMeta {
  sessionId: string;
  hosts: string[];
  port: number;
  expiresAtUnix: number;
}

const DESKTOP_PEER_NAME_RE = /(?:desktop|windows|mac|\bpc\b)/i;
const MOBILE_PEER_NAME_RE =
  /(?:android|pixel|iphone|ipad|ios|galaxy|samsung|xiaomi|redmi|poco|mi\s?\d|huawei|honor|oppo|vivo|iqoo|oneplus|realme|meizu|moto|motorola|nothing|xperia|phone|mobile|手机|平板)/i;

function isMobilePeer(peer: TrustedPeerDto): boolean {
  if (peer.peer_device_id.toLowerCase().startsWith("android-")) {
    return true;
  }
  if (DESKTOP_PEER_NAME_RE.test(peer.peer_device_name)) {
    return false;
  }
  return MOBILE_PEER_NAME_RE.test(peer.peer_device_name);
}

const PAIRING_QR_CSS_SIZE = 188;
const QUIET_ZONE_MODULES = 4;

function wipeCanvas(canvas: HTMLCanvasElement | null) {
  if (!canvas) {
    return;
  }
  const ctx = canvas.getContext("2d");
  if (ctx && canvas.width > 0 && canvas.height > 0) {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
  }
  canvas.width = 0;
  canvas.height = 0;
}

function formatUnixTime(unix: number | null): string {
  if (!unix || unix <= 0) {
    return "尚未同步";
  }
  const d = new Date(unix * 1000);
  const yyyy = d.getFullYear();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const hh = String(d.getHours()).padStart(2, "0");
  const mi = String(d.getMinutes()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${hh}:${mi}`;
}

export function SyncPanel({
  settings,
  syncStatus,
  trustedPeers,
  lastPairedEvent,
  lastSyncedEvent,
  closing,
  onPatchSettings,
  onRefreshSyncState,
  onToast,
}: SyncPanelProps) {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const unmountedRef = useRef(false);
  const closingRef = useRef(closing);
  closingRef.current = closing;
  const sawBackendPairingActiveRef = useRef(false);
  const handledPairedSessionIdRef = useRef<string | null>(null);

  const [serverBusy, setServerBusy] = useState(false);
  const [pairingBusy, setPairingBusy] = useState(false);
  const [pairingMeta, setPairingMeta] = useState<PairingMeta | null>(null);
  const [pairingExpired, setPairingExpired] = useState(false);
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));
  const [showAllHosts, setShowAllHosts] = useState(false);
  const [copiedKey, setCopiedKey] = useState<"addr" | "uri" | null>(null);

  const [deviceNameDraft, setDeviceNameDraft] = useState(
    settings.sync_device_name
  );
  const [portDraft, setPortDraft] = useState(
    settings.sync_port === 0 ? "" : String(settings.sync_port)
  );
  const [portError, setPortError] = useState<string | null>(null);

  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [triggeringPeerIds, setTriggeringPeerIds] = useState<Set<string>>(
    () => new Set()
  );
  const revokeResetTimerRef = useRef<number | null>(null);
  const triggerTimersRef = useRef<Map<string, number>>(new Map());
  const pairingActiveRef = useRef(false);
  pairingActiveRef.current = pairingMeta !== null;

  useEffect(() => {
    setDeviceNameDraft(settings.sync_device_name);
  }, [settings.sync_device_name]);

  useEffect(() => {
    setPortDraft(settings.sync_port === 0 ? "" : String(settings.sync_port));
  }, [settings.sync_port]);

  const clearPairingUiOnly = useCallback(() => {
    wipeCanvas(canvasRef.current);
    sawBackendPairingActiveRef.current = false;
    setPairingMeta(null);
  }, []);

  const cancelAndClearPairing = useCallback(
    (silent: boolean = true) => {
      const hadPairing = pairingActiveRef.current;
      pairingActiveRef.current = false;
      clearPairingUiOnly();
      if (hadPairing) {
        cancelPairingSession()
          .then(() => onRefreshSyncState())
          .catch((err) => {
            if (!silent) {
              onToast("error", String(err));
            }
          });
      }
    },
    [clearPairingUiOnly, onRefreshSyncState, onToast]
  );

  // Immediately clear any unconsumed pairing session when drawer starts closing.
  useEffect(() => {
    if (closing && pairingActiveRef.current) {
      cancelAndClearPairing(true);
    }
  }, [closing, cancelAndClearPairing]);

  // Wipe canvas & cancel active pairing session on real unmount (tab switch / Esc / lock).
  useLayoutEffect(() => {
    const canvas = canvasRef.current;
    unmountedRef.current = false;
    return () => {
      unmountedRef.current = true;
      wipeCanvas(canvas);
      if (pairingActiveRef.current) {
        pairingActiveRef.current = false;
        void cancelPairingSession().catch(() => {});
      }
      if (revokeResetTimerRef.current !== null) {
        window.clearTimeout(revokeResetTimerRef.current);
      }
      for (const timerId of triggerTimersRef.current.values()) {
        window.clearTimeout(timerId);
      }
      triggerTimersRef.current.clear();
    };
  }, []);

  // Clear triggering spinner immediately when matching peer completes sync.
  useEffect(() => {
    if (!lastSyncedEvent) {
      return;
    }
    const peerId = lastSyncedEvent.peer_device_id;
    const timerId = triggerTimersRef.current.get(peerId);
    if (timerId !== undefined) {
      window.clearTimeout(timerId);
      triggerTimersRef.current.delete(peerId);
    }
    setTriggeringPeerIds((prev) => {
      if (!prev.has(peerId)) {
        return prev;
      }
      const next = new Set(prev);
      next.delete(peerId);
      return next;
    });
  }, [lastSyncedEvent]);

  // 1s live countdown while pairing QR is active; auto-expire & wipe at zero.
  useEffect(() => {
    if (!pairingMeta) {
      return;
    }
    setNowSec(Math.floor(Date.now() / 1000));
    const id = window.setInterval(() => {
      const curr = Math.floor(Date.now() / 1000);
      setNowSec(curr);
      if (curr >= pairingMeta.expiresAtUnix) {
        window.clearInterval(id);
        setPairingExpired(true);
        cancelAndClearPairing(true);
      }
    }, 1000);
    return () => {
      window.clearInterval(id);
    };
  }, [pairingMeta, cancelAndClearPairing]);

  // Exact match on `sync-peer-paired` event keyed by `session_id`.
  useEffect(() => {
    if (!pairingMeta || !lastPairedEvent) {
      return;
    }
    if (lastPairedEvent.session_id !== pairingMeta.sessionId) {
      return;
    }
    handledPairedSessionIdRef.current = lastPairedEvent.session_id;
    pairingActiveRef.current = false;
    clearPairingUiOnly();
    setPairingExpired(false);
    onToast(
      "success",
      lastPairedEvent.repaired
        ? `已重新配对：${lastPairedEvent.peer_device_name}`
        : "设备配对成功"
    );
  }, [pairingMeta, lastPairedEvent, clearPairingUiOnly, onToast]);

  // Observe backend `pairing_active` lifecycle cleanly after initial `true` snapshot arrives.
  useEffect(() => {
    if (!pairingMeta || !syncStatus) {
      return;
    }
    if (syncStatus.pairing_active) {
      sawBackendPairingActiveRef.current = true;
      return;
    }
    if (
      sawBackendPairingActiveRef.current &&
      handledPairedSessionIdRef.current !== pairingMeta.sessionId &&
      lastPairedEvent?.session_id !== pairingMeta.sessionId
    ) {
      pairingActiveRef.current = false;
      clearPairingUiOnly();
      if (Math.floor(Date.now() / 1000) >= pairingMeta.expiresAtUnix) {
        setPairingExpired(true);
      }
    }
  }, [pairingMeta, syncStatus, lastPairedEvent, clearPairingUiOnly]);

  async function handleToggleServer() {
    if (serverBusy) {
      return;
    }
    setServerBusy(true);
    try {
      if (syncStatus?.running) {
        clearPairingUiOnly();
        await stopSyncServer();
      } else {
        await startSyncServer();
      }
      await onRefreshSyncState();
    } catch (err) {
      onToast("error", String(err));
    } finally {
      setServerBusy(false);
    }
  }

  async function handleRestartServer() {
    if (serverBusy || pairingMeta) {
      return;
    }
    setServerBusy(true);
    try {
      await stopSyncServer();
      await startSyncServer();
      await onRefreshSyncState();
      onToast("success", "同步服务已重启并应用新配置");
    } catch (err) {
      onToast("error", String(err));
    } finally {
      setServerBusy(false);
    }
  }

  async function handleStartPairing() {
    if (pairingBusy) {
      return;
    }
    setPairingBusy(true);
    setPairingExpired(false);
    sawBackendPairingActiveRef.current = false;

    try {
      const dto = await startPairingSession();
      try {
        const canvas = canvasRef.current;
        if (
          unmountedRef.current ||
          closingRef.current ||
          !canvas ||
          dto.qr.size <= 0
        ) {
          void cancelPairingSession().catch(() => {});
          return;
        }

        const totalModules = dto.qr.size + QUIET_ZONE_MODULES * 2;
        const dpr = Math.max(1, Math.ceil(window.devicePixelRatio || 1));
        const pixelScale = Math.max(
          1,
          Math.floor((PAIRING_QR_CSS_SIZE * dpr) / totalModules)
        );
        const backingSize = totalModules * pixelScale;

        canvas.width = backingSize;
        canvas.height = backingSize;

        const ctx = canvas.getContext("2d");
        if (!ctx) {
          onToast("error", "无法初始化配对二维码画布");
          void cancelPairingSession().catch(() => {});
          return;
        }

        ctx.fillStyle = "#ffffff";
        ctx.fillRect(0, 0, backingSize, backingSize);

        ctx.fillStyle = "#000000";
        for (let y = 0; y < dto.qr.size; y++) {
          for (let x = 0; x < dto.qr.size; x++) {
            if (dto.qr.modules[y * dto.qr.size + x] === 1) {
              ctx.fillRect(
                (x + QUIET_ZONE_MODULES) * pixelScale,
                (y + QUIET_ZONE_MODULES) * pixelScale,
                pixelScale,
                pixelScale
              );
            }
          }
        }

        setPairingMeta({
          sessionId: dto.session_id,
          hosts: dto.hosts,
          port: dto.port,
          expiresAtUnix: dto.expires_at_unix,
        });
      } finally {
        dto.qr.modules.fill(0);
      }

      await onRefreshSyncState();
    } catch (err) {
      clearPairingUiOnly();
      onToast("error", String(err));
    } finally {
      setPairingBusy(false);
    }
  }

  async function handleCopyAddr(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedKey("addr");
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === "addr" ? null : curr));
      }, 1400);
    } catch {
      onToast("error", "复制到剪贴板失败");
    }
  }

  async function handleCopyPairingUri() {
    try {
      const secs = await copyActivePairingUri();
      setCopiedKey("uri");
      onToast("success", `已安全复制配对串（${secs} 秒后自动清空）`);
      window.setTimeout(() => {
        setCopiedKey((curr) => (curr === "uri" ? null : curr));
      }, 1400);
    } catch (err) {
      onToast("error", String(err));
    }
  }

  function commitDeviceName() {
    const cleaned = deviceNameDraft.trim().slice(0, 48);
    const nextName = cleaned || settings.sync_device_name || "FolioKey Desktop";
    setDeviceNameDraft(nextName);
    if (nextName !== settings.sync_device_name) {
      onPatchSettings({ sync_device_name: nextName });
    }
  }

  function commitSyncPort() {
    const trimmed = portDraft.trim();
    if (trimmed === "" || trimmed === "0") {
      setPortError(null);
      setPortDraft("");
      if (settings.sync_port !== 0) {
        onPatchSettings({ sync_port: 0 });
      }
      return;
    }
    const parsed = Number.parseInt(trimmed, 10);
    if (!Number.isFinite(parsed) || parsed < 1024 || parsed > 65535) {
      setPortError("端口需留空（自动）或填入 1024–65535");
      setPortDraft(settings.sync_port === 0 ? "" : String(settings.sync_port));
      return;
    }
    setPortError(null);
    setPortDraft(String(parsed));
    if (parsed !== settings.sync_port) {
      onPatchSettings({ sync_port: parsed });
    }
  }

  function armInlineRevoke(peerId: string) {
    if (revokeResetTimerRef.current !== null) {
      window.clearTimeout(revokeResetTimerRef.current);
    }
    setConfirmRevokeId(peerId);
    revokeResetTimerRef.current = window.setTimeout(() => {
      revokeResetTimerRef.current = null;
      setConfirmRevokeId((curr) => (curr === peerId ? null : curr));
    }, 3000);
  }

  async function handleConfirmRevoke(peerId: string) {
    if (revokeResetTimerRef.current !== null) {
      window.clearTimeout(revokeResetTimerRef.current);
      revokeResetTimerRef.current = null;
    }
    setConfirmRevokeId(null);
    setRevokingId(peerId);
    try {
      await revokeTrustedPeer(peerId);
      await onRefreshSyncState();
      onToast("info", "已移除可信设备");
    } catch (err) {
      onToast("error", String(err));
    } finally {
      setRevokingId(null);
    }
  }

  async function handleTriggerPeerSync(peer: TrustedPeerDto) {
    const peerId = peer.peer_device_id;
    if (!peer.online || triggeringPeerIds.has(peerId)) {
      return;
    }
    setTriggeringPeerIds((prev) => {
      const next = new Set(prev);
      next.add(peerId);
      return next;
    });

    const existingTimer = triggerTimersRef.current.get(peerId);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
    }
    const timeoutId = window.setTimeout(() => {
      triggerTimersRef.current.delete(peerId);
      setTriggeringPeerIds((prev) => {
        if (!prev.has(peerId)) {
          return prev;
        }
        const next = new Set(prev);
        next.delete(peerId);
        return next;
      });
      onToast("info", "同步请求已超时，请确认手机端保持在前台并已解锁");
      void onRefreshSyncState();
    }, 15_000);
    triggerTimersRef.current.set(peerId, timeoutId);

    try {
      await triggerPeerSync(peerId);
    } catch (err) {
      const t = triggerTimersRef.current.get(peerId);
      if (t !== undefined) {
        window.clearTimeout(t);
        triggerTimersRef.current.delete(peerId);
      }
      setTriggeringPeerIds((prev) => {
        if (!prev.has(peerId)) {
          return prev;
        }
        const next = new Set(prev);
        next.delete(peerId);
        return next;
      });
      onToast("error", String(err));
      void onRefreshSyncState();
    }
  }

  const running = Boolean(syncStatus?.running);
  const hostList = Array.isArray(syncStatus?.hosts) ? syncStatus.hosts : [];
  const primaryHost = hostList[0] ?? null;
  const primaryAddr =
    running && primaryHost && syncStatus?.port
      ? `${primaryHost}:${syncStatus.port}`
      : null;
  const extraHosts = hostList.length > 1 ? hostList.slice(1) : [];

  const needsServerRestart =
    running &&
    syncStatus !== null &&
    (settings.sync_device_name !== syncStatus.device_name ||
      (syncStatus.configured_port !== null &&
        settings.sync_port !== syncStatus.configured_port));

  const remainingSecs = pairingMeta
    ? Math.max(0, pairingMeta.expiresAtUnix - nowSec)
    : 0;

  return (
    <div className="space-y-4">
      {/* 1. Service status & control card */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 min-w-0">
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                pairingMeta
                  ? "bg-accent animate-pulse"
                  : running
                  ? "bg-success"
                  : "bg-inkMuted/60"
              }`}
            />
            <span className="text-xs font-semibold text-ink">
              {pairingMeta
                ? "等待扫码配对"
                : running
                ? "局域网服务运行中"
                : "局域网服务未开启"}
            </span>
            {running && (
              <span className="inline-flex items-center gap-1 rounded bg-elevated border border-hairline px-1.5 py-0.5 text-[10px] text-inkSub shrink-0">
                {syncStatus?.mdns_active ? (
                  <>
                    <Wifi className="h-2.5 w-2.5 text-success" />
                    <span>自动发现</span>
                  </>
                ) : (
                  <>
                    <WifiOff className="h-2.5 w-2.5 text-inkMuted" />
                    <span>仅直连</span>
                  </>
                )}
              </span>
            )}
          </div>

          <button
            type="button"
            disabled={serverBusy}
            onClick={handleToggleServer}
            className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[11px] font-medium active:scale-[0.97] transition-all duration-150 disabled:opacity-50 shrink-0 ${
              running
                ? "border border-hairline bg-elevated hover:bg-cardHover text-ink"
                : "bg-accent hover:bg-accent/90 text-white"
            }`}
          >
            {serverBusy ? (
              <Loader2 className="h-3 w-3 animate-spin" />
            ) : running ? (
              <Square className="h-3 w-3 text-danger" />
            ) : (
              <Play className="h-3 w-3" />
            )}
            <span>{running ? "停止服务" : "开启服务"}</span>
          </button>
        </div>

        {primaryAddr && (
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2 rounded-md border border-hairline bg-elevated/60 px-2.5 py-1.5">
              <code className="font-mono text-[11px] text-ink tabular-nums truncate">
                {primaryAddr}
              </code>
              <button
                type="button"
                onClick={() => handleCopyAddr(primaryAddr)}
                className="inline-flex items-center gap-1 rounded border border-hairline bg-card hover:bg-cardHover px-2 py-0.5 text-[10px] text-inkSub hover:text-ink shrink-0"
              >
                {copiedKey === "addr" ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-success" />
                    <span>已复制</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5" />
                    <span>复制地址</span>
                  </>
                )}
              </button>
            </div>

            {extraHosts.length > 0 && (
              <div>
                <button
                  type="button"
                  onClick={() => setShowAllHosts((v) => !v)}
                  className="inline-flex items-center gap-1 text-[10px] text-inkMuted hover:text-inkSub"
                >
                  {showAllHosts ? (
                    <ChevronDown className="h-3 w-3" />
                  ) : (
                    <ChevronRight className="h-3 w-3" />
                  )}
                  <span>其余 {extraHosts.length} 个网卡地址</span>
                </button>
                {showAllHosts && (
                  <div className="mt-1 flex flex-wrap gap-1">
                    {extraHosts.map((h) => (
                      <span
                        key={h}
                        className="font-mono text-[10px] rounded border border-hairline bg-elevated/60 px-1.5 py-0.5 text-inkSub tabular-nums"
                      >
                        {h}:{syncStatus?.port}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {syncStatus?.mdns_warning && (
          <div className="flex items-start gap-2 rounded-md border border-warn/35 bg-warn/10 px-2.5 py-1.5 text-[11px] text-warn">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            <span>{syncStatus.mdns_warning}</span>
          </div>
        )}

        <div className="pt-2.5 border-t border-hairline flex items-center justify-between gap-3">
          <span className="text-[11px] text-inkSub">
            解锁后自动开启局域网同步
          </span>
          <ToggleSwitch
            checked={settings.sync_auto_start}
            onChange={(sync_auto_start) =>
              onPatchSettings({ sync_auto_start })
            }
            label="解锁后自动开启局域网同步"
          />
        </div>
      </div>

      {/* 2. Pair new device (always-mounted <canvas>, synchronous modules wipe) */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div>
            <div className="text-ink font-medium">配对新设备</div>
            <div className="text-[11px] text-inkMuted mt-0.5">
              生成单次有效配对码（180 秒过期，配对后立即失效）
            </div>
          </div>

          {!pairingMeta && (
            <button
              type="button"
              disabled={pairingBusy}
              onClick={handleStartPairing}
              className={`inline-flex items-center gap-1.5 rounded-lg disabled:opacity-50 px-3 py-1.5 text-[11px] font-medium active:scale-[0.97] transition-all duration-150 shrink-0 ${
                running
                  ? "bg-accent hover:bg-accent/90 text-white"
                  : "border border-hairline bg-elevated hover:bg-cardHover text-inkSub hover:text-ink"
              }`}
            >
              {pairingBusy ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <QrCode className="h-3.5 w-3.5" />
              )}
              <span>生成配对二维码</span>
            </button>
          )}
        </div>

        <div
          className={
            pairingMeta
              ? "flex flex-col items-center gap-2.5 pt-1 fk-tab-fade"
              : "hidden"
          }
        >
          <div className="rounded-xl border border-hairline bg-white p-2 shadow-inner">
            <canvas
              ref={canvasRef}
              style={{
                width: PAIRING_QR_CSS_SIZE,
                height: PAIRING_QR_CSS_SIZE,
              }}
              className="block rounded-md"
            />
          </div>

          {pairingMeta && (
            <>
              <div className="flex items-center gap-2 text-[11px]">
                <span className="font-mono tabular-nums rounded-full bg-accent/15 text-accent px-2.5 py-0.5 font-medium">
                  剩余 {remainingSecs}s
                </span>
                <span className="font-mono tabular-nums text-inkMuted">
                  {pairingMeta.hosts?.[0] ?? "—"}:{pairingMeta.port}
                </span>
              </div>

              <div className="w-full flex items-center gap-1.5">
                <div className="flex-1 min-w-0 text-[11px] rounded-md border border-hairline bg-elevated/60 px-2.5 py-1.5 text-inkSub select-none truncate">
                  一次性配对口令已就绪
                </div>
                <button
                  type="button"
                  onClick={handleCopyPairingUri}
                  className="inline-flex items-center gap-1 rounded-md border border-hairline bg-elevated hover:bg-cardHover px-2.5 py-1.5 text-[11px] text-ink shrink-0"
                >
                  {copiedKey === "uri" ? (
                    <>
                      <Check className="h-3 w-3 text-success" />
                      <span>已复制</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" />
                      <span>复制配对链接</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => cancelAndClearPairing(false)}
                  className="inline-flex items-center gap-1 rounded-md border border-hairline bg-elevated hover:bg-cardHover px-2.5 py-1.5 text-[11px] text-inkSub hover:text-danger shrink-0"
                >
                  <X className="h-3 w-3" />
                  <span>取消</span>
                </button>
              </div>
            </>
          )}
        </div>

        {!pairingMeta && pairingExpired && (
          <div className="rounded-md border border-warn/35 bg-warn/10 px-2.5 py-1.5 text-[11px] text-warn">
            配对二维码已过期并销毁，如需配对请重新生成。
          </div>
        )}
      </div>

      {/* 3. Local sync parameters */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <div className="text-ink font-medium">本机同步参数</div>
          {needsServerRestart && (
            <button
              type="button"
              disabled={serverBusy || Boolean(pairingMeta)}
              onClick={handleRestartServer}
              className="inline-flex items-center gap-1 rounded-md border border-accent/40 bg-accent/15 hover:bg-accent/25 px-2 py-0.5 text-[11px] font-medium text-accent disabled:opacity-50"
            >
              <RefreshCw className="h-3 w-3" />
              <span>重启服务以应用</span>
            </button>
          )}
        </div>

        <div className="grid grid-cols-3 gap-2.5">
          <div className="col-span-2">
            <label className="block text-[11px] text-inkSub mb-1">
              设备名称
            </label>
            <input
              type="text"
              maxLength={48}
              value={deviceNameDraft}
              onChange={(e) => setDeviceNameDraft(e.target.value)}
              onBlur={commitDeviceName}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) {
                  return;
                }
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              placeholder="FolioKey Desktop"
              className="w-full rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
            />
          </div>

          <div>
            <label className="block text-[11px] text-inkSub mb-1">
              监听端口
            </label>
            <input
              type="text"
              inputMode="numeric"
              value={portDraft}
              onChange={(e) => {
                if (/^\d*$/.test(e.target.value)) {
                  setPortError(null);
                  setPortDraft(e.target.value);
                }
              }}
              onBlur={commitSyncPort}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing || e.keyCode === 229) {
                  return;
                }
                if (e.key === "Enter") {
                  e.currentTarget.blur();
                }
              }}
              placeholder="自动"
              className="w-full tabular-nums font-mono rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
            />
          </div>
        </div>

        {portError && (
          <div className="text-[11px] text-danger">{portError}</div>
        )}
      </div>

      {/* 4. Trusted peers list with inline two-step confirm */}
      <div className="pt-2 border-t border-hairline space-y-2">
        <div className="flex items-center justify-between">
          <span className="text-ink font-medium">已配对设备</span>
          <span className="text-[11px] tabular-nums text-inkMuted">
            {trustedPeers.length} 台
          </span>
        </div>

        {trustedPeers.length === 0 ? (
          <div className="rounded-lg border border-hairline bg-card px-3 py-4 text-center text-[11px] text-inkMuted">
            暂无已配对设备
          </div>
        ) : (
          <div className="space-y-1.5">
            {trustedPeers.map((peer) => {
              const isConfirming = confirmRevokeId === peer.peer_device_id;
              const isRevoking = revokingId === peer.peer_device_id;
              const isTriggering = triggeringPeerIds.has(peer.peer_device_id);

              return (
                <div
                  key={peer.peer_device_id}
                  className="rounded-lg border border-hairline bg-card px-3 py-2.5 flex items-center justify-between gap-2"
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <div className="h-7 w-7 rounded-md bg-elevated border border-hairline flex items-center justify-center shrink-0 text-inkSub">
                      {isMobilePeer(peer) ? (
                        <Smartphone className="h-3.5 w-3.5" />
                      ) : (
                        <Laptop className="h-3.5 w-3.5" />
                      )}
                    </div>
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 min-w-0">
                        <span
                          className="text-xs font-medium text-ink truncate"
                          title={`${peer.peer_device_name} (${peer.peer_device_id})`}
                        >
                          {peer.peer_device_name}
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-medium shrink-0 ${
                            peer.online
                              ? "bg-success/15 text-success"
                              : "bg-elevated text-inkMuted border border-hairline"
                          }`}
                        >
                          <span
                            className={`h-1.5 w-1.5 rounded-full ${
                              peer.online ? "bg-success" : "bg-inkMuted/60"
                            }`}
                          />
                          <span>{peer.online ? "在线" : "离线"}</span>
                        </span>
                      </div>
                      <div
                        className="text-[10px] text-inkMuted tabular-nums truncate mt-0.5"
                        title={`配对时间：${formatUnixTime(peer.paired_at_unix)}`}
                      >
                        上次同步：{formatUnixTime(peer.last_synced_at_unix)}
                      </div>
                      {!peer.online && (
                        <div className="text-[10px] text-inkMuted/80 truncate">
                          请在手机打开并解锁 FolioKey
                        </div>
                      )}
                    </div>
                  </div>

                  {isConfirming ? (
                    <div className="flex items-center gap-1 shrink-0">
                      <button
                        type="button"
                        disabled={isRevoking}
                        onClick={() => handleConfirmRevoke(peer.peer_device_id)}
                        className="rounded bg-danger hover:bg-danger/90 px-2 py-1 text-[10px] font-medium text-white"
                      >
                        确认移除
                      </button>
                      <button
                        type="button"
                        onClick={() => setConfirmRevokeId(null)}
                        className="rounded border border-hairline bg-elevated px-2 py-1 text-[10px] text-inkSub hover:text-ink"
                      >
                        取消
                      </button>
                    </div>
                  ) : (
                    <div className="flex items-center gap-1.5 shrink-0">
                      <button
                        type="button"
                        disabled={!peer.online || isTriggering || isRevoking}
                        onClick={() => handleTriggerPeerSync(peer)}
                        className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[10px] font-medium transition-colors shrink-0 ${
                          peer.online
                            ? "border-accent/25 bg-accent/12 hover:bg-accent/20 text-accent disabled:opacity-60"
                            : "border-hairline bg-elevated/50 text-inkMuted opacity-50 cursor-not-allowed"
                        }`}
                      >
                        <RefreshCw
                          className={`h-3 w-3 ${isTriggering ? "animate-spin" : ""}`}
                        />
                        <span>{isTriggering ? "同步中" : "立即同步"}</span>
                      </button>
                      <button
                        type="button"
                        disabled={isRevoking}
                        onClick={() => armInlineRevoke(peer.peer_device_id)}
                        title="移除设备"
                        aria-label="移除设备"
                        className="p-1.5 rounded border border-hairline bg-elevated/60 hover:border-danger/40 hover:bg-danger/10 text-inkMuted hover:text-danger transition-colors shrink-0"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
