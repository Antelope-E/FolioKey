import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Database,
  FolderOpen,
  Info,
  Keyboard,
  KeyRound,
  LayoutGrid,
  Loader2,
  RefreshCw,
  Shield,
  X,
} from "lucide-react";
import {
  changeVaultPassword,
  disableQuickUnlock,
  openBackupDir,
} from "../api";
import type {
  AppSettings,
  CardDensity,
  GridColumns,
  NextOtpMode,
  SettingsTab,
  SortMode,
  SyncPeerPairedEvent,
  SyncStatusDto,
  ThemeMode,
  TrustedPeerDto,
  UpdateCheckResultDto,
  UpdateSettingsPayload,
  VaultStatusDto,
  VaultSyncedEvent,
} from "../types";
import { AboutPanel } from "./AboutPanel";
import { SyncPanel } from "./SyncPanel";
import { SegmentedControl } from "./ui/SegmentedControl";
import { ShortcutRecorder } from "./ui/ShortcutRecorder";
import { ToggleSwitch } from "./ui/ToggleSwitch";

export type SettingsSaveState = "idle" | "saving" | "saved" | "error";

interface SettingsModalProps {
  vaultStatus: VaultStatusDto;
  settings: AppSettings;
  saveState: SettingsSaveState;
  initialTab?: SettingsTab;
  syncStatus: SyncStatusDto | null;
  trustedPeers: TrustedPeerDto[];
  lastPairedEvent: SyncPeerPairedEvent | null;
  lastSyncedEvent: VaultSyncedEvent | null;
  updateInfo: UpdateCheckResultDto | null;
  checkingUpdate: boolean;
  updateError: string | null;
  isShortcutRecording: boolean;
  onClose: () => void;
  onPatchSettings: (partial: UpdateSettingsPayload) => void;
  onRefreshSyncState: () => Promise<SyncStatusDto | null>;
  onCheckUpdates: () => Promise<void>;
  onStatusChanged: () => void;
  onShortcutRecordingChange: (recording: boolean) => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function clampAutoLockDraft(raw: string, fallback: number = 5): number {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 0;
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(parsed)) {
    return Math.max(0, Math.min(240, fallback));
  }
  return Math.max(0, Math.min(240, parsed));
}

export function SettingsModal({
  vaultStatus,
  settings,
  saveState,
  initialTab = "appearance",
  syncStatus,
  trustedPeers,
  lastPairedEvent,
  lastSyncedEvent,
  updateInfo,
  checkingUpdate,
  updateError,
  isShortcutRecording,
  onClose,
  onPatchSettings,
  onRefreshSyncState,
  onCheckUpdates,
  onStatusChanged,
  onShortcutRecordingChange,
  onToast,
}: SettingsModalProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const thresholdTimerRef = useRef<number | null>(null);
  const thresholdPreviewRef = useRef<number>(settings.next_otp_threshold_secs);
  const closeTimerRef = useRef<number | null>(null);
  const [closing, setClosing] = useState(false);
  const [activeTab, setActiveTab] = useState<SettingsTab>(initialTab);

  useEffect(() => {
    setActiveTab(initialTab);
  }, [initialTab]);

  const [thresholdPreview, setThresholdPreview] = useState<number>(
    settings.next_otp_threshold_secs
  );
  thresholdPreviewRef.current = thresholdPreview;
  const [autoLockDraft, setAutoLockDraft] = useState<string>(
    String(settings.auto_lock_minutes)
  );
  const [copiedDeviceId, setCopiedDeviceId] = useState(false);

  // Password change collapsible block
  const [passwordSectionOpen, setPasswordSectionOpen] = useState(false);
  const [oldPass, setOldPass] = useState("");
  const [newPass, setNewPass] = useState("");
  const [confirmPass, setConfirmPass] = useState("");
  const [changingPass, setChangingPass] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    setThresholdPreview(settings.next_otp_threshold_secs);
  }, [settings.next_otp_threshold_secs]);

  useEffect(() => {
    setAutoLockDraft(String(settings.auto_lock_minutes));
  }, [settings.auto_lock_minutes]);

  useEffect(() => {
    if (activeTab !== "security") {
      setOldPass("");
      setNewPass("");
      setConfirmPass("");
      setPasswordSectionOpen(false);
    }
  }, [activeTab]);

  const flushPendingThreshold = useCallback(() => {
    if (thresholdTimerRef.current !== null) {
      window.clearTimeout(thresholdTimerRef.current);
      thresholdTimerRef.current = null;
      onPatchSettings({ next_otp_threshold_secs: thresholdPreviewRef.current });
    }
  }, [onPatchSettings]);

  const flushPendingThresholdRef = useRef(flushPendingThreshold);
  flushPendingThresholdRef.current = flushPendingThreshold;

  useEffect(() => {
    return () => {
      flushPendingThresholdRef.current();
      if (closeTimerRef.current !== null) {
        window.clearTimeout(closeTimerRef.current);
      }
      onShortcutRecordingChange(false);
      setOldPass("");
      setNewPass("");
      setConfirmPass("");
    };
  }, [onShortcutRecordingChange]);

  const wipeDomInputs = useCallback(() => {
    const root = containerRef.current;
    if (!root) {
      return;
    }
    const fields = root.querySelectorAll<HTMLInputElement>(
      'input[type="password"]'
    );
    for (const el of fields) {
      el.value = "";
    }
  }, []);

  const handleClose = useCallback(() => {
    if (closing) {
      return;
    }
    flushPendingThreshold();
    setOldPass("");
    setNewPass("");
    setConfirmPass("");
    wipeDomInputs();
    onShortcutRecordingChange(false);
    setClosing(true);
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null;
      onClose();
    }, 170);
  }, [closing, flushPendingThreshold, onClose, onShortcutRecordingChange, wipeDomInputs]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) {
        return;
      }
      if (e.key === "Escape" && !isShortcutRecording) {
        e.preventDefault();
        handleClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [handleClose, isShortcutRecording]);

  // DOM-level secret password input wipe on forced unmount (`Esc` / `vault-locked`)
  useLayoutEffect(() => {
    const root = containerRef.current;
    return () => {
      if (root) {
        const fields = root.querySelectorAll<HTMLInputElement>(
          'input[type="password"]'
        );
        for (const el of fields) {
          el.value = "";
        }
      }
    };
  }, []);

  function handleThresholdChange(nextVal: number) {
    const clamped = Math.max(3, Math.min(15, nextVal));
    thresholdPreviewRef.current = clamped;
    setThresholdPreview(clamped);
    if (thresholdTimerRef.current !== null) {
      window.clearTimeout(thresholdTimerRef.current);
    }
    thresholdTimerRef.current = window.setTimeout(() => {
      thresholdTimerRef.current = null;
      onPatchSettings({ next_otp_threshold_secs: clamped });
    }, 250);
  }

  function commitAutoLockDraft() {
    const normalized = clampAutoLockDraft(
      autoLockDraft,
      settings.auto_lock_minutes
    );
    setAutoLockDraft(String(normalized));
    if (normalized !== settings.auto_lock_minutes) {
      onPatchSettings({ auto_lock_minutes: normalized });
    }
  }

  async function handleClearDpapi() {
    setActionError(null);
    try {
      await disableQuickUnlock();
      onPatchSettings({
        quick_unlock_enabled: false,
        auto_unlock_with_dpapi: false,
      });
      onStatusChanged();
      onToast("info", "已清除已保存的快捷解锁凭据");
    } catch (err) {
      setActionError(String(err));
    }
  }

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setActionError(null);
    if (!oldPass || !newPass) {
      setActionError("请填写原主密码与新主密码");
      return;
    }
    if (newPass !== confirmPass) {
      setActionError("两次输入的新主密码不一致");
      return;
    }
    setChangingPass(true);
    try {
      await changeVaultPassword(oldPass, newPass);
      setOldPass("");
      setNewPass("");
      setConfirmPass("");
      setPasswordSectionOpen(false);
      onStatusChanged();
      onToast("success", "主密码已更换并重加密本地保险库");
    } catch (err) {
      setActionError(String(err));
    } finally {
      setChangingPass(false);
    }
  }

  async function handleOpenBackupDir() {
    try {
      await openBackupDir();
    } catch (err) {
      onToast("error", String(err));
    }
  }

  async function handleCopyDeviceId() {
    if (!settings.device_id) {
      return;
    }
    try {
      await navigator.clipboard.writeText(settings.device_id);
      setCopiedDeviceId(true);
      window.setTimeout(() => setCopiedDeviceId(false), 1500);
    } catch {
      onToast("info", `设备编号: ${settings.device_id}`);
    }
  }

  const navItems: ReadonlyArray<{
    id: SettingsTab;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    { id: "appearance", label: "外观", icon: LayoutGrid },
    { id: "security", label: "安全", icon: Shield },
    { id: "hotkey", label: "热键", icon: Keyboard },
    { id: "sync", label: "同步", icon: RefreshCw },
    { id: "backup", label: "备份", icon: Database },
    { id: "about", label: "关于", icon: Info },
  ];

  const clipboardOptions: Array<{ value: number; label: string }> = [
    { value: 10, label: "10 秒" },
    { value: 15, label: "15 秒" },
    { value: 30, label: "30 秒" },
    { value: 0, label: "关闭" },
  ];
  if (![10, 15, 30, 0].includes(settings.clipboard_clear_secs)) {
    clipboardOptions.splice(3, 0, {
      value: settings.clipboard_clear_secs,
      label: `${settings.clipboard_clear_secs} 秒`,
    });
  }

  return (
    <div
      ref={containerRef}
      onClick={handleClose}
      className={`fixed inset-0 z-40 flex justify-end ${
        activeTab === "appearance" ? "bg-black/10" : "bg-black/20"
      } ${closing ? "fk-backdrop-out" : "fk-backdrop-in"}`}
    >
      <aside
        onClick={(e) => e.stopPropagation()}
        className={`w-[460px] max-w-[92vw] h-full border-l border-hairline bg-modal flex flex-col shadow-2xl overflow-hidden ${
          closing ? "fk-drawer-out" : "fk-drawer-in"
        }`}
      >
        {/* Header with live auto-save status pill */}
        <div className="h-12 px-4 border-b border-hairline flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2 min-w-0">
            <h3 className="text-sm font-semibold text-ink">设置</h3>
            {saveState === "saving" && (
              <span className="inline-flex items-center gap-1 rounded-full bg-accent/15 px-2 py-0.5 text-[10px] font-medium text-accent">
                <Loader2 className="h-2.5 w-2.5 animate-spin" />
                <span>保存中</span>
              </span>
            )}
            {saveState === "saved" && (
              <span className="inline-flex items-center gap-1 rounded-full bg-success/15 px-2 py-0.5 text-[10px] font-medium text-success">
                <Check className="h-2.5 w-2.5" />
                <span>已自动保存</span>
              </span>
            )}
            {saveState === "error" && (
              <span className="inline-flex items-center gap-1 rounded-full bg-danger/15 px-2 py-0.5 text-[10px] font-medium text-danger">
                <span>保存失败</span>
              </span>
            )}
          </div>

          <button
            type="button"
            onClick={handleClose}
            className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] transition-colors"
            aria-label="关闭设置抽屉"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Compact horizontal 6-tab switcher */}
        <div className="px-3 py-2 border-b border-hairline bg-sidebar grid grid-cols-6 gap-1 shrink-0">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`relative flex items-center justify-center gap-1 px-1 py-1.5 rounded-md text-[11px] font-medium transition-colors whitespace-nowrap ${
                  active
                    ? "bg-card text-accent border border-accent/35 shadow-sm"
                    : "text-inkSub hover:text-ink hover:bg-line/[0.06] border border-transparent"
                }`}
              >
                <Icon
                  className={`h-3 w-3 shrink-0 ${
                    active ? "text-accent" : "text-inkMuted"
                  }`}
                />
                <span>{item.label}</span>
                {item.id === "hotkey" && vaultStatus.shortcut_warning && (
                  <span className="h-1.5 w-1.5 rounded-full bg-warn shrink-0" />
                )}
                {item.id === "sync" && syncStatus?.pairing_active && (
                  <span className="h-1.5 w-1.5 rounded-full bg-accent animate-pulse shrink-0" />
                )}
                {item.id === "about" && updateInfo?.has_update && (
                  <span className="h-1.5 w-1.5 rounded-full bg-accent shrink-0" />
                )}
              </button>
            );
          })}
        </div>

        {/* Scrollable instant-preview controls */}
        <div className="flex-1 overflow-y-auto p-4 text-xs">
          <div key={activeTab} className="fk-tab-fade space-y-4">
          {activeTab === "appearance" && (
            <div className="space-y-4">
              <div className="space-y-2">
                <div>
                  <div className="text-ink font-medium">主题外观</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    跟随系统设置或锁定深色 / 浅色（左侧实时预览）
                  </div>
                </div>
                <SegmentedControl<ThemeMode>
                  value={settings.theme_mode}
                  onChange={(theme_mode) => onPatchSettings({ theme_mode })}
                  options={[
                    { value: "system", label: "跟随系统" },
                    { value: "dark", label: "深色" },
                    { value: "light", label: "浅色" },
                  ]}
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] space-y-2">
                <div>
                  <div className="text-ink font-medium">网格列数</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    控制主工作区动态码卡片每行排列数量
                  </div>
                </div>
                <SegmentedControl<GridColumns>
                  value={settings.grid_columns}
                  onChange={(grid_columns) => onPatchSettings({ grid_columns })}
                  options={[
                    { value: "auto", label: "自动" },
                    { value: "1", label: "1 列" },
                    { value: "2", label: "2 列" },
                    { value: "3", label: "3 列" },
                    { value: "4", label: "4 列" },
                  ]}
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] space-y-2">
                <div>
                  <div className="text-ink font-medium">卡片密度</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    紧凑模式提高单屏承载量，窄列自动切为极简双行
                  </div>
                </div>
                <SegmentedControl<CardDensity>
                  value={settings.card_density}
                  onChange={(card_density) => onPatchSettings({ card_density })}
                  options={[
                    { value: "standard", label: "标准" },
                    { value: "compact", label: "紧凑" },
                  ]}
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] space-y-2">
                <div>
                  <div className="text-ink font-medium">排序方式</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    「自定义拖拽」且无搜索词时支持卡片长按排序；左侧目录随时支持长按排序
                  </div>
                </div>
                <SegmentedControl<SortMode>
                  value={settings.sort_mode}
                  onChange={(sort_mode) => onPatchSettings({ sort_mode })}
                  options={[
                    { value: "custom", label: "自定义拖拽" },
                    { value: "name_asc", label: "名称 A-Z" },
                    { value: "favorite_first", label: "收藏优先" },
                  ]}
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] space-y-3">
                <div className="space-y-2">
                  <div>
                    <div className="text-ink font-medium">
                      下一周期动态码预显示
                    </div>
                    <div className="text-[11px] text-inkMuted mt-0.5">
                      临近周期切换时预先显示下组验证码，点击可直接复制
                    </div>
                  </div>
                  <SegmentedControl<NextOtpMode>
                    value={settings.next_otp_mode}
                    onChange={(next_otp_mode) =>
                      onPatchSettings({ next_otp_mode })
                    }
                    options={[
                      { value: "off", label: "关闭" },
                      { value: "threshold", label: "临近切换" },
                      { value: "always", label: "始终" },
                    ]}
                  />
                </div>

                {settings.next_otp_mode === "threshold" && (
                  <div className="flex items-center justify-between gap-3 pl-3 border-l-2 border-accent/35">
                    <span className="text-[11px] text-inkSub">
                      触发阈值（剩余 3–15 秒）
                    </span>
                    <div className="flex items-center gap-2 shrink-0">
                      <input
                        type="range"
                        min={3}
                        max={15}
                        value={thresholdPreview}
                        onChange={(e) =>
                          handleThresholdChange(Number(e.target.value))
                        }
                        className="w-28 accent-accent"
                      />
                      <span className="font-mono tabular-nums w-8 text-right text-ink">
                        {thresholdPreview}s
                      </span>
                    </div>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === "security" && (
            <div className="space-y-4">
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">
                    解锁后默认隐藏验证码
                  </div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    防窥模式下显示占位点阵，点击卡片仍直接静默复制
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.hide_codes_by_default}
                  onChange={(hide_codes_by_default) =>
                    onPatchSettings({ hide_codes_by_default })
                  }
                  label="解锁后默认隐藏验证码"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">防截屏与录屏</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    阻止截图软件或屏幕共享捕获窗口内容
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.prevent_screen_capture}
                  onChange={(prevent_screen_capture) =>
                    onPatchSettings({ prevent_screen_capture })
                  }
                  label="防截屏与录屏"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">
                    系统锁屏或休眠时自动锁定
                  </div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    按下 Win+L、切换用户或设备进入休眠时立即锁定保险库
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.lock_on_system_lock}
                  onChange={(lock_on_system_lock) =>
                    onPatchSettings({ lock_on_system_lock })
                  }
                  label="系统锁屏或休眠时自动锁定"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] space-y-2">
                <div>
                  <div className="text-ink font-medium">剪贴板自动清空时长</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    关闭定时清空后，手动锁定或退出应用时仍会清理
                  </div>
                </div>
                <SegmentedControl<number>
                  value={settings.clipboard_clear_secs}
                  onChange={(clipboard_clear_secs) =>
                    onPatchSettings({ clipboard_clear_secs })
                  }
                  options={clipboardOptions}
                />
              </div>

              <div className="pt-3 border-t border-hairline space-y-2.5">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <div className="text-ink font-medium">本机快捷解锁</div>
                    <div className="text-[11px] text-inkMuted mt-0.5">
                      由本机系统凭据加密托管解锁口令，仅限当前登录用户可用
                    </div>
                  </div>
                  <ToggleSwitch
                    checked={settings.quick_unlock_enabled}
                    onChange={(enabled) =>
                      onPatchSettings({
                        quick_unlock_enabled: enabled,
                        auto_unlock_with_dpapi: enabled
                          ? settings.auto_unlock_with_dpapi
                          : false,
                      })
                    }
                    label="本机快捷解锁"
                  />
                </div>

                {settings.quick_unlock_enabled && (
                  <div className="flex items-center justify-between gap-4 pl-3 border-l-2 border-accent/35">
                    <div>
                      <div className="text-ink">启动时自动解锁</div>
                      <div className="text-[11px] text-inkMuted">
                        启动应用时自动解锁保险库
                      </div>
                    </div>
                    <ToggleSwitch
                      checked={settings.auto_unlock_with_dpapi}
                      onChange={(auto_unlock_with_dpapi) =>
                        onPatchSettings({ auto_unlock_with_dpapi })
                      }
                      label="启动时自动解锁"
                    />
                  </div>
                )}

                {vaultStatus.quick_unlock_available && (
                  <button
                    type="button"
                    onClick={handleClearDpapi}
                    className="text-[11px] text-danger hover:underline"
                  >
                    清除已保存的快捷解锁凭据
                  </button>
                )}
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">无操作自动锁定时长</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    设为 0 关闭空闲自动锁定（0–240 分钟，失焦保存）
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <input
                    type="text"
                    inputMode="numeric"
                    value={autoLockDraft}
                    onChange={(e) => {
                      if (/^\d*$/.test(e.target.value)) {
                        setAutoLockDraft(e.target.value);
                      }
                    }}
                    onBlur={commitAutoLockDraft}
                    onKeyDown={(e) => {
                      if (e.nativeEvent.isComposing || e.keyCode === 229) {
                        return;
                      }
                      if (e.key === "Enter") {
                        e.currentTarget.blur();
                      }
                    }}
                    className="w-16 tabular-nums rounded-lg border border-line/15 bg-input px-2.5 py-1.5 text-right text-ink focus:border-accent/60 focus:outline-none"
                  />
                  <span className="text-inkSub">分钟</span>
                </div>
              </div>

              {/* Collapsible password change section */}
              <div className="pt-3 border-t border-line/[0.08]">
                <button
                  type="button"
                  onClick={() => setPasswordSectionOpen((v) => !v)}
                  className="flex items-center gap-1.5 text-ink font-medium hover:text-accent transition-colors"
                >
                  {passwordSectionOpen ? (
                    <ChevronDown className="h-3.5 w-3.5" />
                  ) : (
                    <ChevronRight className="h-3.5 w-3.5" />
                  )}
                  <KeyRound className="h-3.5 w-3.5 text-accent" />
                  <span>修改保险库主密码</span>
                </button>

                {passwordSectionOpen && (
                  <form
                    onSubmit={handleChangePassword}
                    className="mt-3 rounded-lg border border-hairline bg-card p-3 space-y-2.5"
                  >
                    <input
                      type="password"
                      value={oldPass}
                      onChange={(e) => setOldPass(e.target.value)}
                      placeholder="原主密码"
                      className="w-full rounded-md border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <div className="grid grid-cols-2 gap-2">
                      <input
                        type="password"
                        value={newPass}
                        onChange={(e) => setNewPass(e.target.value)}
                        placeholder="新主密码"
                        className="rounded-md border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                      />
                      <input
                        type="password"
                        value={confirmPass}
                        onChange={(e) => setConfirmPass(e.target.value)}
                        placeholder="确认新密码"
                        className="rounded-md border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                      />
                    </div>
                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={changingPass}
                        className="rounded-md border border-hairline bg-elevated hover:bg-cardHover px-3 py-1.5 text-ink disabled:opacity-50"
                      >
                        {changingPass ? "正在更新…" : "确认更新主密码"}
                      </button>
                    </div>
                  </form>
                )}
              </div>
            </div>
          )}

          {activeTab === "hotkey" && (
            <div className="space-y-4">
              {vaultStatus.shortcut_warning && (
                <div className="flex items-start gap-2 rounded-lg border border-warn/35 bg-warn/10 px-3 py-2 text-[11px] text-warn">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                  <span>{vaultStatus.shortcut_warning}</span>
                </div>
              )}

              <div className="space-y-2">
                <div>
                  <div className="text-ink font-medium">全局呼出快捷键</div>
                  <p className="text-[11px] text-inkMuted mt-0.5">
                    点击录制按钮并按下组合键（默认 Alt+Shift+K）；冲突时自动回滚
                  </p>
                </div>
                <ShortcutRecorder
                  value={settings.global_shortcut}
                  onChange={(global_shortcut) =>
                    onPatchSettings({ global_shortcut })
                  }
                  onRecordingChange={onShortcutRecordingChange}
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">
                    关闭主窗口时最小化到系统托盘
                  </div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    保持后台驻留以实现秒级快捷键呼出，不彻底退出进程
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.minimize_to_tray_on_close}
                  onChange={(minimize_to_tray_on_close) =>
                    onPatchSettings({ minimize_to_tray_on_close })
                  }
                  label="关闭主窗口时最小化到系统托盘"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">
                    复制动态码后自动隐身到托盘
                  </div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    成功复制验证码后自动隐藏窗口，立即回到原有工作窗口
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.minimize_to_tray_after_copy}
                  onChange={(minimize_to_tray_after_copy) =>
                    onPatchSettings({ minimize_to_tray_after_copy })
                  }
                  label="复制动态码后自动隐身到托盘"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">开机自动启动</div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    登录 Windows 时自动启动 FolioKey（自动跟随当前程序路径）
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.launch_at_startup}
                  onChange={(launch_at_startup) =>
                    onPatchSettings({ launch_at_startup })
                  }
                  label="开机自动启动"
                />
              </div>

              <div className="pt-3 border-t border-line/[0.08] flex items-center justify-between gap-4">
                <div>
                  <div className="text-ink font-medium">
                    启动时静默隐藏至托盘
                  </div>
                  <div className="text-[11px] text-inkMuted mt-0.5">
                    启动后直接驻留系统托盘不弹出主窗口，可通过托盘图标或快捷键呼出
                  </div>
                </div>
                <ToggleSwitch
                  checked={settings.silent_start}
                  onChange={(silent_start) => onPatchSettings({ silent_start })}
                  label="启动时静默隐藏至托盘"
                />
              </div>
            </div>
          )}

          {activeTab === "sync" && (
            <SyncPanel
              settings={settings}
              syncStatus={syncStatus}
              trustedPeers={trustedPeers}
              lastPairedEvent={lastPairedEvent}
              lastSyncedEvent={lastSyncedEvent}
              closing={closing}
              onPatchSettings={onPatchSettings}
              onRefreshSyncState={onRefreshSyncState}
              onToast={onToast}
            />
          )}

          {activeTab === "backup" && (
            <div className="space-y-4">
              <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-3">
                <div>
                  <div className="text-ink font-medium">
                    本地自动滚动备份（最多保留 30 份）
                  </div>
                  <div className="text-[11px] text-inkMuted mt-1">
                    每次更改前自动保存历史备份 · 当前已有{" "}
                    <span className="tabular-nums text-ink font-medium">
                      {vaultStatus.backup_count}
                    </span>{" "}
                    份
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleOpenBackupDir}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-hairline bg-elevated hover:bg-cardHover px-3 py-1.5 text-ink transition-colors"
                >
                  <FolderOpen className="h-3.5 w-3.5 text-accent" />
                  <span>打开备份目录</span>
                </button>
              </div>

              <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-2">
                <div className="text-ink font-medium">本机设备编号</div>
                <div className="flex items-center justify-between gap-2 rounded-md border border-hairline bg-elevated/60 px-2.5 py-1.5">
                  <code className="font-mono text-[11px] text-inkSub whitespace-nowrap overflow-x-auto">
                    {settings.device_id || "—"}
                  </code>
                  <button
                    type="button"
                    onClick={handleCopyDeviceId}
                    title="复制设备编号"
                    className="flex items-center gap-1 rounded border border-hairline bg-card hover:bg-cardHover px-2 py-0.5 text-[11px] text-ink shrink-0"
                  >
                    {copiedDeviceId ? (
                      <>
                        <Check className="h-3 w-3 text-success" />
                        <span>已复制</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>复制</span>
                      </>
                    )}
                  </button>
                </div>
              </div>
            </div>
          )}

          {activeTab === "about" && (
            <AboutPanel
              settings={settings}
              updateInfo={updateInfo}
              checkingUpdate={checkingUpdate}
              updateError={updateError}
              onCheckUpdates={onCheckUpdates}
              onPatchSettings={onPatchSettings}
              onToast={onToast}
            />
          )}

          {actionError && (
            <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-danger">
              {actionError}
            </div>
          )}
          </div>
        </div>
      </aside>
    </div>
  );
}
