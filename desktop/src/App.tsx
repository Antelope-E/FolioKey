import {
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { listen } from "@tauri-apps/api/event";
import {
  advanceHotp,
  applyWindowTheme,
  checkForUpdates,
  copyOtpCode,
  deleteEntry,
  deleteFolder,
  ensureFolder,
  getPublicBootstrapPrefs,
  getSettings,
  getSyncStatus,
  getVaultStatus,
  getWorkspaceSnapshot,
  hideMainWindow,
  listTrustedPeers,
  lockVault,
  nowUnixSecs,
  recordUserActivity,
  refreshOtps,
  renameFolder,
  setShortcutRecording,
  startSyncServer,
  toggleEntryFavorite,
  updateEntryOrder,
  updateFolderOrder,
  updateSettings,
} from "./api";
import { EntryModal } from "./components/EntryModal";
import { ErrorBoundary } from "./components/ErrorBoundary";
import {
  FolderActionModal,
  type FolderDialogState,
} from "./components/FolderActionModal";
import { ImportExportModal } from "./components/ImportExportModal";
import { OnboardingLockScreen } from "./components/OnboardingLockScreen";
import { OtpCardGrid } from "./components/OtpCardGrid";
import { QrExportModal } from "./components/QrExportModal";
import {
  SettingsModal,
  type SettingsSaveState,
} from "./components/SettingsModal";
import { Sidebar } from "./components/Sidebar";
import { ToastStack } from "./components/Toast";
import { TopBar } from "./components/TopBar";
import type {
  ActiveFilter,
  AppSettings,
  DesktopOtpSnapshot,
  EntrySummary,
  FolderTree,
  SettingsTab,
  SyncPeerPairedEvent,
  SyncStatusDto,
  ToastMessage,
  TrustedPeerDto,
  UpdateCheckResultDto,
  UpdateSettingsPayload,
  VaultStatusDto,
  VaultSyncedEvent,
  WorkspaceSnapshotDto,
} from "./types";
import {
  reorderVisibleWithSlotPreservation,
  sortEntriesForDisplay,
  sortFolderTree,
} from "./utils/ordering";
import {
  collectUniqueEntriesInNode,
  findFolderNodeByPath,
  flattenFolderTree,
} from "./utils/otpFormat";
import {
  buildEntrySearchIndex,
  clearPinyinCache,
  matchesSearchIndex,
  type EntrySearchIndex,
} from "./utils/pinyin";

const DEFAULT_APP_SETTINGS: AppSettings = {
  device_id: "",
  quick_unlock_enabled: false,
  auto_unlock_with_dpapi: false,
  auto_lock_minutes: 5,
  global_shortcut: "Alt+Shift+K",
  minimize_to_tray_on_close: true,
  grid_columns: "auto",
  card_density: "standard",
  sort_mode: "custom",
  hide_codes_by_default: false,
  next_otp_mode: "threshold",
  next_otp_threshold_secs: 8,
  clipboard_clear_secs: 15,
  minimize_to_tray_after_copy: false,
  prevent_screen_capture: true,
  lock_on_system_lock: true,
  launch_at_startup: false,
  silent_start: false,
  theme_mode: "system",
  sync_device_name: "",
  sync_port: 0,
  sync_auto_start: false,
  auto_check_updates: false,
  last_update_check_ms: 0,
  entry_order: [],
  folder_order: {},
};

const SIDEBAR_COLLAPSED_KEY = "foliokey.sidebarCollapsed";
const REVEAL_AUTO_HIDE_MS = 10_000;
const AUTO_UPDATE_INTERVAL_MS = 24 * 60 * 60 * 1000;
const AUTO_UPDATE_DELAY_MS = 3_000;

function toOtpRecord(list: DesktopOtpSnapshot[]): Record<string, DesktopOtpSnapshot> {
  const rec: Record<string, DesktopOtpSnapshot> = {};
  for (const item of list) {
    rec[item.uuid] = item;
  }
  return rec;
}

function isSameOtpSnapshot(
  a: DesktopOtpSnapshot | undefined,
  b: DesktopOtpSnapshot
): boolean {
  if (!a || a.uuid !== b.uuid || a.next_code !== b.next_code) {
    return false;
  }
  const ar = a.result;
  const br = b.result;
  if ("Err" in br) {
    return "Err" in ar && ar.Err === br.Err;
  }
  if (!("Ok" in ar)) {
    return false;
  }
  const ao = ar.Ok;
  const bo = br.Ok;
  if ("Hotp" in bo) {
    return (
      "Hotp" in ao &&
      ao.Hotp.code === bo.Hotp.code &&
      ao.Hotp.counter === bo.Hotp.counter
    );
  }
  return (
    "Totp" in ao &&
    ao.Totp.code === bo.Totp.code &&
    ao.Totp.period === bo.Totp.period &&
    ao.Totp.remaining_seconds === bo.Totp.remaining_seconds
  );
}

function mergeOtpSnapshots(
  prev: Record<string, DesktopOtpSnapshot>,
  updated: DesktopOtpSnapshot[]
): Record<string, DesktopOtpSnapshot> {
  const prevKeys = Object.keys(prev);
  let changed = prevKeys.length !== updated.length;
  const next: Record<string, DesktopOtpSnapshot> = {};
  for (const item of updated) {
    const existing = prev[item.uuid];
    if (isSameOtpSnapshot(existing, item)) {
      next[item.uuid] = existing;
    } else {
      next[item.uuid] = item;
      changed = true;
    }
  }
  return changed ? next : prev;
}

export function App() {
  const [vaultStatus, setVaultStatus] = useState<VaultStatusDto | null>(null);
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_APP_SETTINGS);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const [settingsSaveState, setSettingsSaveState] =
    useState<SettingsSaveState>("idle");
  const [isShortcutRecording, setIsShortcutRecording] = useState(false);
  const [entries, setEntries] = useState<EntrySummary[]>([]);
  const [folderTree, setFolderTree] = useState<FolderTree>({
    roots: [],
    ungrouped_entry_uuids: [],
  });
  const [otpMap, setOtpMap] = useState<Record<string, DesktopOtpSnapshot>>({});
  const [syncEpoch, setSyncEpoch] = useState(0);
  const [autoAttemptDpapi, setAutoAttemptDpapi] = useState(true);

  const [activeFilter, setActiveFilter] = useState<ActiveFilter>({
    kind: "all",
  });
  const [searchQuery, setSearchQuery] = useState("");
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SIDEBAR_COLLAPSED_KEY) === "true";
    } catch {
      return false;
    }
  });
  const [globalHidden, setGlobalHidden] = useState(false);
  const [revealedUuids, setRevealedUuids] = useState<Set<string>>(
    () => new Set()
  );
  const revealTimersRef = useRef<Map<string, number>>(new Map());
  const globalHiddenRef = useRef(globalHidden);
  globalHiddenRef.current = globalHidden;
  const [selectedUuid, setSelectedUuid] = useState<string | null>(null);
  const [copiedUuid, setCopiedUuid] = useState<string | null>(null);

  // Modal states
  const [entryModal, setEntryModal] = useState<{
    open: boolean;
    editUuid: string | null;
  }>({ open: false, editUuid: null });
  const [importExportMode, setImportExportMode] = useState<
    "import" | "export" | null
  >(null);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [settingsInitialTab, setSettingsInitialTab] =
    useState<SettingsTab>("appearance");
  const [syncStatus, setSyncStatus] = useState<SyncStatusDto | null>(null);
  const [trustedPeers, setTrustedPeers] = useState<TrustedPeerDto[]>([]);
  const [lastPairedEvent, setLastPairedEvent] =
    useState<SyncPeerPairedEvent | null>(null);
  const [lastSyncedEvent, setLastSyncedEvent] =
    useState<VaultSyncedEvent | null>(null);
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResultDto | null>(
    null
  );
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const checkingUpdateRef = useRef(false);
  const autoUpdateTriggeredRef = useRef(false);
  const [entryModalConflict, setEntryModalConflict] = useState<
    "updated" | "deleted" | null
  >(null);
  const [qrExportEntry, setQrExportEntry] = useState<EntrySummary | null>(null);
  const [folderDialog, setFolderDialog] = useState<FolderDialogState | null>(
    null
  );

  const [toasts, setToasts] = useState<ToastMessage[]>([]);
  const toastSeqRef = useRef(1);
  const activeToastRef = useRef<{
    id: number;
    kind: "success" | "error" | "info";
    text: string;
    remainingMs: number;
    startedAt: number | null;
    paused: boolean;
    timerId: number | null;
    exitTimerId: number | null;
  } | null>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);
  const lastActivityPingRef = useRef(0);
  const copiedTimerRef = useRef<number | null>(null);
  const hideWindowTimerRef = useRef<number | null>(null);
  const sessionEpochRef = useRef(0);
  const fullSettingsLoadedRef = useRef(false);
  const entryOrderSeqRef = useRef(0);
  const folderOrderSeqRef = useRef(0);
  const favoriteSeqByUuidRef = useRef<Map<string, number>>(new Map());
  const searchIndexCacheRef = useRef<
    Map<string, { issuer: string; name: string; index: EntrySearchIndex }>
  >(new Map());
  const otpFetchSeqRef = useRef(0);
  const lastCycleByPeriodRef = useRef<Map<number, number>>(new Map());
  const pendingPatchRef = useRef<UpdateSettingsPayload>({});
  const patchInFlightRef = useRef(false);
  const saveStateResetTimerRef = useRef<number | null>(null);
  const autoStartedSyncRef = useRef(false);
  const activeFilterRef = useRef(activeFilter);
  activeFilterRef.current = activeFilter;
  const qrExportEntryRef = useRef(qrExportEntry);
  qrExportEntryRef.current = qrExportEntry;
  const entryModalRef = useRef(entryModal);
  entryModalRef.current = entryModal;
  const folderDialogRef = useRef(folderDialog);
  folderDialogRef.current = folderDialog;

  const dismissToast = useCallback((id: number) => {
    const curr = activeToastRef.current;
    if (curr && curr.id === id) {
      if (curr.timerId !== null) {
        window.clearTimeout(curr.timerId);
        curr.timerId = null;
      }
      if (curr.exitTimerId !== null) {
        window.clearTimeout(curr.exitTimerId);
      }
      curr.paused = false;
      curr.exitTimerId = window.setTimeout(() => {
        if (activeToastRef.current?.id === id) {
          activeToastRef.current = null;
        }
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, 160);
    }
    setToasts((prev) =>
      prev.map((t) => (t.id === id ? { ...t, exiting: true } : t))
    );
  }, []);

  const pauseToast = useCallback((id: number) => {
    const curr = activeToastRef.current;
    if (!curr || curr.id !== id || curr.paused || curr.exitTimerId !== null) {
      return;
    }
    if (curr.timerId !== null) {
      window.clearTimeout(curr.timerId);
      curr.timerId = null;
    }
    if (curr.startedAt !== null) {
      curr.remainingMs = Math.max(
        250,
        curr.remainingMs - (Date.now() - curr.startedAt)
      );
    }
    curr.startedAt = null;
    curr.paused = true;
  }, []);

  const resumeToast = useCallback(
    (id: number) => {
      const curr = activeToastRef.current;
      if (!curr || curr.id !== id || !curr.paused || curr.exitTimerId !== null) {
        return;
      }
      curr.paused = false;
      curr.startedAt = Date.now();
      curr.timerId = window.setTimeout(() => dismissToast(id), curr.remainingMs);
    },
    [dismissToast]
  );

  const handleCheckUpdates = useCallback(async (silent: boolean = false) => {
    if (checkingUpdateRef.current) {
      return;
    }
    checkingUpdateRef.current = true;
    if (!silent) {
      setUpdateError(null);
      setCheckingUpdate(true);
    }
    try {
      const res = await checkForUpdates();
      setUpdateInfo(res);
      setUpdateError(null);
      setSettings((prev) => ({
        ...prev,
        last_update_check_ms: res.checked_at_ms,
      }));
    } catch (err) {
      if (!silent) {
        setUpdateError(String(err));
      }
    } finally {
      checkingUpdateRef.current = false;
      if (!silent) {
        setCheckingUpdate(false);
      }
    }
  }, []);

  useEffect(() => {
    if (
      !settingsLoaded ||
      !settings.auto_check_updates ||
      autoUpdateTriggeredRef.current
    ) {
      return;
    }
    const lastCheck = settings.last_update_check_ms;
    const due =
      lastCheck === 0 || Date.now() - lastCheck >= AUTO_UPDATE_INTERVAL_MS;
    if (!due) {
      return;
    }
    const timerId = window.setTimeout(() => {
      autoUpdateTriggeredRef.current = true;
      void handleCheckUpdates(true);
    }, AUTO_UPDATE_DELAY_MS);
    return () => {
      window.clearTimeout(timerId);
    };
  }, [
    settingsLoaded,
    settings.auto_check_updates,
    settings.last_update_check_ms,
    handleCheckUpdates,
  ]);

  const pushToast = useCallback(
    (
      kind: "success" | "error" | "info",
      text: string,
      durationMs?: number
    ) => {
      const effectiveDuration =
        durationMs ?? (kind === "error" ? 4500 : 2200);
      const curr = activeToastRef.current;
      if (
        curr &&
        curr.kind === kind &&
        curr.text === text &&
        curr.exitTimerId === null
      ) {
        if (curr.timerId !== null) {
          window.clearTimeout(curr.timerId);
          curr.timerId = null;
        }
        curr.remainingMs = effectiveDuration;
        if (!curr.paused) {
          curr.startedAt = Date.now();
          curr.timerId = window.setTimeout(
            () => dismissToast(curr.id),
            effectiveDuration
          );
        }
        return;
      }

      if (curr) {
        if (curr.timerId !== null) {
          window.clearTimeout(curr.timerId);
        }
        if (curr.exitTimerId !== null) {
          window.clearTimeout(curr.exitTimerId);
        }
      }

      const id = toastSeqRef.current++;
      const timerId = window.setTimeout(
        () => dismissToast(id),
        effectiveDuration
      );
      activeToastRef.current = {
        id,
        kind,
        text,
        remainingMs: effectiveDuration,
        startedAt: Date.now(),
        paused: false,
        timerId,
        exitTimerId: null,
      };
      setToasts([{ id, kind, text, durationMs: effectiveDuration }]);
    },
    [dismissToast]
  );

  useEffect(() => {
    try {
      window.localStorage.setItem(
        SIDEBAR_COLLAPSED_KEY,
        String(sidebarCollapsed)
      );
    } catch {
      // Ignore storage quota / privacy mode failures.
    }
  }, [sidebarCollapsed]);

  useEffect(() => {
    return () => {
      const curr = activeToastRef.current;
      if (curr) {
        if (curr.timerId !== null) {
          window.clearTimeout(curr.timerId);
        }
        if (curr.exitTimerId !== null) {
          window.clearTimeout(curr.exitTimerId);
        }
        activeToastRef.current = null;
      }
      if (saveStateResetTimerRef.current !== null) {
        window.clearTimeout(saveStateResetTimerRef.current);
      }
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = null;
      }
      if (hideWindowTimerRef.current !== null) {
        window.clearTimeout(hideWindowTimerRef.current);
        hideWindowTimerRef.current = null;
      }
      for (const timerId of revealTimersRef.current.values()) {
        window.clearTimeout(timerId);
      }
      revealTimersRef.current.clear();
    };
  }, []);

  const clearAllRevealed = useCallback(() => {
    const timers = revealTimersRef.current;
    if (timers.size > 0) {
      for (const timerId of timers.values()) {
        window.clearTimeout(timerId);
      }
      timers.clear();
    }
    setRevealedUuids((prev) => (prev.size === 0 ? prev : new Set()));
  }, []);

  const clearAllToasts = useCallback(() => {
    const curr = activeToastRef.current;
    if (curr) {
      if (curr.timerId !== null) {
        window.clearTimeout(curr.timerId);
      }
      if (curr.exitTimerId !== null) {
        window.clearTimeout(curr.exitTimerId);
      }
      activeToastRef.current = null;
    }
    setToasts((prev) => (prev.length === 0 ? prev : []));
  }, []);

  const handleShortcutRecordingChange = useCallback((recording: boolean) => {
    setIsShortcutRecording(recording);
    void setShortcutRecording(recording).catch(() => {});
  }, []);

  const clearUnlockedUiState = useCallback(() => {
    sessionEpochRef.current += 1;
    fullSettingsLoadedRef.current = false;
    favoriteSeqByUuidRef.current.clear();
    searchIndexCacheRef.current.clear();
    otpFetchSeqRef.current += 1;
    lastCycleByPeriodRef.current.clear();
    if (copiedTimerRef.current !== null) {
      window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = null;
    }
    if (hideWindowTimerRef.current !== null) {
      window.clearTimeout(hideWindowTimerRef.current);
      hideWindowTimerRef.current = null;
    }
    pendingPatchRef.current = {};
    patchInFlightRef.current = false;
    clearAllToasts();
    clearPinyinCache();
    setEntries([]);
    setFolderTree({ roots: [], ungrouped_entry_uuids: [] });
    setOtpMap({});
    setActiveFilter({ kind: "all" });
    setIsShortcutRecording(false);
    void setShortcutRecording(false).catch(() => {});
    setEntryModal({ open: false, editUuid: null });
    setImportExportMode(null);
    setSettingsOpen(false);
    setSettingsInitialTab("appearance");
    setSettingsSaveState("idle");
    setSettings((prev) => ({
      ...DEFAULT_APP_SETTINGS,
      theme_mode: prev.theme_mode,
      auto_check_updates: prev.auto_check_updates,
      last_update_check_ms: prev.last_update_check_ms,
    }));
    setSyncStatus(null);
    setTrustedPeers([]);
    setLastPairedEvent(null);
    setLastSyncedEvent(null);
    setEntryModalConflict(null);
    autoStartedSyncRef.current = false;
    setQrExportEntry(null);
    setFolderDialog(null);
    setCopiedUuid(null);
    setSelectedUuid(null);
    setSearchQuery("");
    setGlobalHidden(false);
    clearAllRevealed();
  }, [clearAllRevealed, clearAllToasts]);

  const forceSyncLockUi = useCallback(
    (reason?: string) => {
      clearUnlockedUiState();
      setAutoAttemptDpapi(false);
      setVaultStatus((prev) =>
        prev ? { ...prev, status: "locked" } : prev
      );
      if (reason === "idle_timeout") {
        pushToast("info", "长时间未操作，保险库已自动安全锁定");
      } else if (reason === "system_lock") {
        pushToast("info", "系统已锁屏，保险库已自动锁定");
      } else if (reason === "system_suspend") {
        pushToast("info", "系统进入休眠，保险库已自动锁定");
      }
      void getVaultStatus()
        .then((status) => {
          setVaultStatus(status);
        })
        .catch(() => {});
    },
    [clearUnlockedUiState, pushToast]
  );

  const isLockedError = (err: unknown): boolean => {
    const msg = String(err);
    return msg.includes("VaultLocked") || msg.includes("已锁定");
  };

  const loadStatus = useCallback(async () => {
    try {
      const status = await getVaultStatus();
      setVaultStatus(status);
      if (status.status !== "unlocked") {
        clearUnlockedUiState();
      }
    } catch (err) {
      pushToast("error", `状态读取失败: ${String(err)}`);
    }
  }, [clearUnlockedUiState, pushToast]);

  const refreshSyncState = useCallback(async (): Promise<SyncStatusDto | null> => {
    const epoch = sessionEpochRef.current;
    try {
      const [st, peers] = await Promise.all([
        getSyncStatus(),
        listTrustedPeers(),
      ]);
      if (epoch !== sessionEpochRef.current) {
        return null;
      }
      setSyncStatus(st);
      setTrustedPeers(peers);
      return st;
    } catch (err) {
      if (epoch === sessionEpochRef.current && isLockedError(err)) {
        forceSyncLockUi();
      }
      return null;
    }
  }, [forceSyncLockUi]);

  const loadWorkspace = useCallback(
    async (
      applyInitialPrivacy: boolean = false
    ): Promise<WorkspaceSnapshotDto | null> => {
      const epoch = sessionEpochRef.current;
      const seq = ++otpFetchSeqRef.current;
      try {
        const [ws, loadedSettings] = await Promise.all([
          getWorkspaceSnapshot(nowUnixSecs()),
          getSettings(),
        ]);
        if (
          epoch !== sessionEpochRef.current ||
          seq !== otpFetchSeqRef.current
        ) {
          return null;
        }
        fullSettingsLoadedRef.current = true;
        // Always clear per-card temporary reveals on workspace reload; apply default privacy on initial unlock.
        clearAllRevealed();
        if (applyInitialPrivacy) {
          setGlobalHidden(loadedSettings.hide_codes_by_default);
        }
        setSettings(loadedSettings);
        setSettingsLoaded(true);
        setEntries(ws.entries);
        setFolderTree(ws.folder_tree);
        setOtpMap(toOtpRecord(ws.otps));
        setSyncEpoch((v) => v + 1);

        const currFilter = activeFilterRef.current;
        if (
          currFilter.kind === "folder" &&
          !findFolderNodeByPath(ws.folder_tree, currFilter.path)
        ) {
          setActiveFilter({ kind: "all" });
          pushToast("info", "当前分组已在同步中变更，已自动切换至全部账号");
        }

        const st = await refreshSyncState();
        if (epoch !== sessionEpochRef.current) {
          return null;
        }
        if (
          applyInitialPrivacy &&
          loadedSettings.sync_auto_start &&
          !autoStartedSyncRef.current
        ) {
          autoStartedSyncRef.current = true;
          if (!st?.running) {
            try {
              await startSyncServer();
              if (epoch !== sessionEpochRef.current) {
                return null;
              }
              await refreshSyncState();
            } catch (err) {
              if (epoch !== sessionEpochRef.current) {
                return null;
              }
              if (isLockedError(err)) {
                forceSyncLockUi();
                return null;
              }
              pushToast("info", `自动启动局域网同步未成功: ${String(err)}`);
            }
          }
        }
        return ws;
      } catch (err) {
        if (epoch !== sessionEpochRef.current) {
          return null;
        }
        if (isLockedError(err)) {
          forceSyncLockUi();
          return null;
        }
        pushToast("error", String(err));
        return null;
      }
    },
    [clearAllRevealed, forceSyncLockUi, pushToast, refreshSyncState]
  );

  useEffect(() => {
    void loadStatus();
    getPublicBootstrapPrefs()
      .then((prefs) => {
        if (fullSettingsLoadedRef.current) {
          return;
        }
        setSettings((prev) => ({
          ...prev,
          theme_mode: prefs.theme_mode,
          auto_check_updates: prefs.auto_check_updates,
          last_update_check_ms: prefs.last_update_check_ms,
        }));
        setSettingsLoaded(true);
      })
      .catch(() => {
        if (!fullSettingsLoadedRef.current) {
          setSettingsLoaded(true);
        }
      });
  }, [loadStatus]);

  // Synchronize DOM `data-theme` & `colorScheme`; only notify Win32 DWM on OS changes or post-load.
  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const applyDomTheme = () => {
      const isDark =
        settings.theme_mode === "dark" ||
        (settings.theme_mode === "system" && media.matches);
      document.documentElement.dataset.theme = isDark ? "dark" : "light";
      document.documentElement.style.colorScheme = isDark ? "dark" : "light";
    };

    applyDomTheme();
    if (!settingsLoaded) {
      return;
    }
    try {
      window.localStorage.setItem("foliokey.themeMode", settings.theme_mode);
    } catch {
      // Ignore storage quota / privacy mode failures.
    }
    if (settings.theme_mode !== "system") {
      return;
    }

    const handleOsThemeChange = () => {
      applyDomTheme();
      void applyWindowTheme("system").catch(() => {});
    };
    media.addEventListener("change", handleOsThemeChange);
    return () => {
      media.removeEventListener("change", handleOsThemeChange);
    };
  }, [settings.theme_mode, settingsLoaded]);

  useEffect(() => {
    if (vaultStatus?.status === "unlocked") {
      void loadWorkspace(true);
    }
  }, [vaultStatus?.status, loadWorkspace]);

  // Listen to backend auto-lock / tray-lock events with disposal guard
  useEffect(() => {
    let unlisten: (() => void) | null = null;
    let disposed = false;

    listen<string>("vault-locked", (event) => {
      if (disposed) {
        return;
      }
      forceSyncLockUi(event.payload);
    })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unlisten) {
        void Promise.resolve(unlisten()).catch(() => {});
      }
    };
  }, [forceSyncLockUi]);

  // Listen to backend LAN sync lifecycle & vault merge events with disposal guards.
  useEffect(() => {
    let unlistenSynced: (() => void) | null = null;
    let unlistenStatus: (() => void) | null = null;
    let unlistenPaired: (() => void) | null = null;
    let unlistenPresence: (() => void) | null = null;
    let disposed = false;

    listen<VaultSyncedEvent>("vault-synced", (event) => {
      if (disposed) {
        return;
      }
      if (event.payload) {
        setLastSyncedEvent(event.payload);
      }
      const updatedSet = new Set(event.payload?.entries_updated_uuids ?? []);
      const deletedSet = new Set(event.payload?.entries_deleted_uuids ?? []);

      const activeQr = qrExportEntryRef.current;
      if (
        activeQr &&
        (deletedSet.has(activeQr.uuid) || updatedSet.has(activeQr.uuid))
      ) {
        setQrExportEntry(null);
        pushToast("info", "该条目已在同步中变更，已自动关闭二维码窗口");
      }

      const activeEdit = entryModalRef.current;
      if (activeEdit.open && activeEdit.editUuid) {
        if (deletedSet.has(activeEdit.editUuid)) {
          setEntryModalConflict("deleted");
        } else if (updatedSet.has(activeEdit.editUuid)) {
          setEntryModalConflict("updated");
        }
      }

      void loadWorkspace(false).then((ws) => {
        if (!ws || disposed) {
          return;
        }
        const currQr = qrExportEntryRef.current;
        if (currQr && !ws.entries.some((e) => e.uuid === currQr.uuid)) {
          setQrExportEntry(null);
          pushToast("info", "该条目已在同步中删除，已关闭二维码窗口");
        }
        const currDialog = folderDialogRef.current;
        if (currDialog) {
          const invalidDialog =
            (currDialog.kind === "rename" &&
              !findFolderNodeByPath(ws.folder_tree, currDialog.oldPrefix)) ||
            (currDialog.kind === "delete" &&
              !findFolderNodeByPath(ws.folder_tree, currDialog.prefix)) ||
            (currDialog.kind === "create" &&
              currDialog.parentPath !== null &&
              !findFolderNodeByPath(ws.folder_tree, currDialog.parentPath)) ||
            (currDialog.kind === "delete-entry" &&
              !ws.entries.some((e) => e.uuid === currDialog.uuid));
          if (invalidDialog) {
            setFolderDialog(null);
            pushToast("info", "目标对象已在同步中变更，已关闭当前操作窗口");
          }
        }
      });

      void loadStatus();
      void refreshSyncState();
      const peerLabel = event.payload?.peer_device_name;
      const added = event.payload?.entries_added ?? 0;
      const updated = event.payload?.entries_updated ?? 0;
      const deleted = event.payload?.entries_deleted ?? 0;
      const deltaParts: string[] = [];
      if (added > 0) deltaParts.push(`+${added} 新增`);
      if (updated > 0) deltaParts.push(`${updated} 更新`);
      if (deleted > 0) deltaParts.push(`${deleted} 删除`);
      const baseMsg = peerLabel
        ? `已与「${peerLabel}」完成同步`
        : "已完成局域网同步";
      pushToast(
        "success",
        deltaParts.length > 0
          ? `${baseMsg}（${deltaParts.join("，")}）`
          : baseMsg
      );
    })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlistenSynced = fn;
        }
      })
      .catch(() => {});

    listen("sync-status-changed", () => {
      if (!disposed) {
        void refreshSyncState();
      }
    })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlistenStatus = fn;
        }
      })
      .catch(() => {});

    listen<SyncPeerPairedEvent>("sync-peer-paired", (event) => {
      if (!disposed && event.payload) {
        setLastPairedEvent(event.payload);
      }
    })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlistenPaired = fn;
        }
      })
      .catch(() => {});

    listen("sync-peer-presence-changed", () => {
      if (!disposed) {
        void refreshSyncState();
      }
    })
      .then((fn) => {
        if (disposed) {
          void Promise.resolve(fn()).catch(() => {});
        } else {
          unlistenPresence = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unlistenSynced) {
        void Promise.resolve(unlistenSynced()).catch(() => {});
      }
      if (unlistenStatus) {
        void Promise.resolve(unlistenStatus()).catch(() => {});
      }
      if (unlistenPaired) {
        void Promise.resolve(unlistenPaired()).catch(() => {});
      }
      if (unlistenPresence) {
        void Promise.resolve(unlistenPresence()).catch(() => {});
      }
    };
  }, [loadStatus, loadWorkspace, pushToast, refreshSyncState]);

  // Collect unique TOTP/Steam periods for boundary-only IPC scheduling (never 1s polling).
  const uniquePeriods = useMemo(() => {
    const set = new Set<number>();
    for (const entry of entries) {
      const kind = (entry.entry_type ?? "").trim().toLowerCase();
      if (kind === "totp" || kind === "steam") {
        const period = entry.period && entry.period > 0 ? entry.period : 30;
        set.add(period);
      }
    }
    return Array.from(set);
  }, [entries]);

  const uniquePeriodsRef = useRef<number[]>([]);
  uniquePeriodsRef.current = uniquePeriods;

  const settingsRef = useRef(settings);
  settingsRef.current = settings;

  const entriesRef = useRef(entries);
  entriesRef.current = entries;

  const otpMapRef = useRef(otpMap);
  otpMapRef.current = otpMap;

  // Period-boundary-only OTP refresh with cycle-index tracking, sequence guard, and resume calibration
  useEffect(() => {
    if (vaultStatus?.status !== "unlocked") {
      return;
    }
    let timerId: number | null = null;
    let disposed = false;

    const clearTimer = () => {
      if (timerId !== null) {
        window.clearTimeout(timerId);
        timerId = null;
      }
    };

    const syncPeriodCycleBaseline = (nowSec: number) => {
      const map = new Map<number, number>();
      for (const p of uniquePeriodsRef.current) {
        map.set(p, Math.floor(nowSec / Math.max(1, p)));
      }
      lastCycleByPeriodRef.current = map;
    };

    const promoteRolledPeriodsOptimistically = (effectiveSec: number) => {
      const rolledPeriods = new Set<number>();
      for (const p of uniquePeriodsRef.current) {
        const safeP = Math.max(1, p);
        const currCycle = Math.floor(effectiveSec / safeP);
        const prevCycle = lastCycleByPeriodRef.current.get(safeP);
        if (prevCycle !== undefined && currCycle > prevCycle) {
          rolledPeriods.add(safeP);
        }
        lastCycleByPeriodRef.current.set(safeP, currCycle);
      }
      if (rolledPeriods.size === 0) {
        return;
      }

      setOtpMap((prev) => {
        let changed = false;
        const nextMap: Record<string, DesktopOtpSnapshot> = { ...prev };
        for (const [uuid, snap] of Object.entries(prev)) {
          const res = snap?.result;
          if (
            typeof res === "object" &&
            res !== null &&
            "Ok" in res &&
            typeof res.Ok === "object" &&
            res.Ok !== null &&
            "Totp" in res.Ok &&
            snap.next_code &&
            rolledPeriods.has(Math.max(1, res.Ok.Totp.period))
          ) {
            const p = Math.max(1, res.Ok.Totp.period);
            nextMap[uuid] = {
              ...snap,
              result: {
                Ok: {
                  Totp: {
                    code: snap.next_code,
                    period: p,
                    remaining_seconds: p,
                  },
                },
              },
              next_code: null,
            };
            changed = true;
          }
        }
        return changed ? nextMap : prev;
      });
    };

    const fetchFreshOtps = async (targetUnixSec?: number) => {
      if (disposed || document.hidden) {
        return;
      }
      const epoch = sessionEpochRef.current;
      const seq = ++otpFetchSeqRef.current;
      const reqSec =
        targetUnixSec !== undefined
          ? Math.max(nowUnixSecs(), targetUnixSec)
          : nowUnixSecs();
      try {
        const updated = await refreshOtps(reqSec);
        if (
          !disposed &&
          epoch === sessionEpochRef.current &&
          seq === otpFetchSeqRef.current
        ) {
          setOtpMap((prev) => mergeOtpSnapshots(prev, updated));
        }
      } catch (err) {
        if (
          !disposed &&
          epoch === sessionEpochRef.current &&
          isLockedError(err)
        ) {
          forceSyncLockUi();
        }
      }
    };

    const scheduleBoundary = () => {
      clearTimer();
      if (disposed || document.hidden) {
        return;
      }
      const periods = uniquePeriodsRef.current;
      if (periods.length === 0) {
        return;
      }

      const nowMs = Date.now();
      let minDelayMs = Number.MAX_SAFE_INTEGER;
      for (const p of periods) {
        const pMs = Math.max(1, p) * 1000;
        const waitMs = pMs - (nowMs % pMs);
        if (waitMs < minDelayMs) {
          minDelayMs = waitMs;
        }
      }
      if (!Number.isFinite(minDelayMs)) {
        return;
      }

      const targetUnixSec = Math.ceil((nowMs + minDelayMs) / 1000);
      timerId = window.setTimeout(() => {
        if (disposed || document.hidden) {
          return;
        }
        const effectiveSec = Math.max(nowUnixSecs(), targetUnixSec);
        promoteRolledPeriodsOptimistically(effectiveSec);
        void fetchFreshOtps(effectiveSec);
        scheduleBoundary();
      }, minDelayMs + 25);
    };

    const handleVisibilityOrFocus = () => {
      if (disposed) {
        return;
      }
      if (document.hidden) {
        clearTimer();
        clearAllRevealed();
        setGlobalHidden(settingsRef.current.hide_codes_by_default);
        return;
      }
      const nowSec = nowUnixSecs();
      syncPeriodCycleBaseline(nowSec);
      setSyncEpoch((v) => v + 1);
      void fetchFreshOtps(nowSec).then(() => {
        if (!disposed && !document.hidden) {
          scheduleBoundary();
        }
      });
    };

    syncPeriodCycleBaseline(nowUnixSecs());
    scheduleBoundary();
    document.addEventListener("visibilitychange", handleVisibilityOrFocus);
    window.addEventListener("focus", handleVisibilityOrFocus);
    return () => {
      disposed = true;
      clearTimer();
      document.removeEventListener("visibilitychange", handleVisibilityOrFocus);
      window.removeEventListener("focus", handleVisibilityOrFocus);
    };
  }, [vaultStatus?.status, uniquePeriods, clearAllRevealed, forceSyncLockUi]);

  const sortedFolderTree = useMemo(
    () => sortFolderTree(folderTree, settings.folder_order),
    [folderTree, settings.folder_order]
  );

  // Derived metadata memos (isolated from `otpMap` updates!)
  const groupNameByUuid = useMemo(() => {
    const map = new Map<string, string>();
    for (const g of flattenFolderTree(sortedFolderTree)) {
      for (const gid of g.groupUuids) {
        map.set(gid, g.fullPath);
      }
    }
    return map;
  }, [sortedFolderTree]);

  const searchIndexMap = useMemo(() => {
    const cache = searchIndexCacheRef.current;
    const activeUuids = new Set<string>();
    const map = new Map<string, EntrySearchIndex>();
    for (const entry of entries) {
      const issuer = entry.issuer ?? "";
      const name = entry.name ?? "";
      activeUuids.add(entry.uuid);
      const cached = cache.get(entry.uuid);
      if (cached && cached.issuer === issuer && cached.name === name) {
        map.set(entry.uuid, cached.index);
      } else {
        const index = buildEntrySearchIndex(issuer, name);
        cache.set(entry.uuid, { issuer, name, index });
        map.set(entry.uuid, index);
      }
    }
    for (const key of cache.keys()) {
      if (!activeUuids.has(key)) {
        cache.delete(key);
      }
    }
    return map;
  }, [entries]);

  const favoriteCount = useMemo(
    () => entries.filter((e) => e.favorite).length,
    [entries]
  );

  const sortedEntries = useMemo(
    () =>
      sortEntriesForDisplay(
        entries,
        settings.sort_mode,
        settings.entry_order
      ),
    [entries, settings.sort_mode, settings.entry_order]
  );

  const deferredSearchQuery = useDeferredValue(searchQuery);

  const filteredEntries = useMemo(() => {
    let base: EntrySummary[] = sortedEntries;
    if (activeFilter.kind === "favorites") {
      base = base.filter((e) => e.favorite);
    } else if (activeFilter.kind === "ungrouped") {
      const set = new Set(sortedFolderTree.ungrouped_entry_uuids);
      base = base.filter((e) => set.has(e.uuid));
    } else if (activeFilter.kind === "folder") {
      const node = findFolderNodeByPath(sortedFolderTree, activeFilter.path);
      if (node) {
        const set = collectUniqueEntriesInNode(node);
        base = base.filter((e) => set.has(e.uuid));
      } else {
        base = [];
      }
    }

    if (!deferredSearchQuery.trim()) {
      return base;
    }
    return base.filter((e) => {
      const idx = searchIndexMap.get(e.uuid);
      return idx ? matchesSearchIndex(idx, deferredSearchQuery) : true;
    });
  }, [
    sortedEntries,
    sortedFolderTree,
    activeFilter,
    deferredSearchQuery,
    searchIndexMap,
  ]);

  // Keep selected card scrolled into view during keyboard navigation.
  useEffect(() => {
    if (!selectedUuid) {
      return;
    }
    const cards = document.querySelectorAll<HTMLElement>("[data-entry-uuid]");
    for (const el of cards) {
      if (el.dataset.entryUuid === selectedUuid) {
        el.scrollIntoView({ block: "nearest", behavior: "smooth" });
        break;
      }
    }
  }, [selectedUuid]);

  const handleCopyOtp = useCallback(
    async (uuid: string, useNext: boolean = false) => {
      const epoch = sessionEpochRef.current;
      try {
        const res = await copyOtpCode(uuid, nowUnixSecs(), useNext);
        if (epoch !== sessionEpochRef.current) {
          return;
        }
        setCopiedUuid(uuid);
        if (copiedTimerRef.current !== null) {
          window.clearTimeout(copiedTimerRef.current);
        }
        copiedTimerRef.current = window.setTimeout(() => {
          copiedTimerRef.current = null;
          setCopiedUuid((curr) => (curr === uuid ? null : curr));
        }, 1100);

        if (useNext) {
          pushToast(
            "success",
            res.clear_after_secs > 0
              ? `已安全复制下组验证码，${res.clear_after_secs} 秒后自动清空`
              : "已安全复制下组验证码"
          );
        } else {
          pushToast(
            "success",
            res.clear_after_secs > 0
              ? `已安全复制，${res.clear_after_secs} 秒后自动清空`
              : "已安全复制（未启用定时清空）"
          );
        }

        if (settingsRef.current.minimize_to_tray_after_copy) {
          if (hideWindowTimerRef.current !== null) {
            window.clearTimeout(hideWindowTimerRef.current);
          }
          hideWindowTimerRef.current = window.setTimeout(() => {
            hideWindowTimerRef.current = null;
            void hideMainWindow().catch(() => {});
          }, 180);
        }
      } catch (err) {
        if (epoch !== sessionEpochRef.current) {
          return;
        }
        if (isLockedError(err)) {
          forceSyncLockUi();
          return;
        }
        pushToast("error", String(err));
      }
    },
    [forceSyncLockUi, pushToast]
  );

  const handleToggleFavorite = useCallback(
    async (uuid: string) => {
      const prevEntry = entriesRef.current.find((e) => e.uuid === uuid);
      if (!prevEntry) {
        return;
      }
      const epoch = sessionEpochRef.current;
      const seq = (favoriteSeqByUuidRef.current.get(uuid) ?? 0) + 1;
      favoriteSeqByUuidRef.current.set(uuid, seq);
      const prevFav = prevEntry.favorite;
      setEntries((prev) =>
        prev.map((e) => (e.uuid === uuid ? { ...e, favorite: !prevFav } : e))
      );

      try {
        const confirmedFav = await toggleEntryFavorite(uuid, nowUnixSecs());
        if (
          epoch !== sessionEpochRef.current ||
          favoriteSeqByUuidRef.current.get(uuid) !== seq
        ) {
          return;
        }
        setEntries((prev) =>
          prev.map((e) =>
            e.uuid === uuid ? { ...e, favorite: confirmedFav } : e
          )
        );
      } catch (err) {
        if (epoch !== sessionEpochRef.current) {
          return;
        }
        if (isLockedError(err)) {
          forceSyncLockUi();
          return;
        }
        if (favoriteSeqByUuidRef.current.get(uuid) !== seq) {
          return;
        }
        setEntries((prev) =>
          prev.map((e) => (e.uuid === uuid ? { ...e, favorite: prevFav } : e))
        );
        pushToast("error", String(err));
      }
    },
    [forceSyncLockUi, pushToast]
  );

  const handleToggleReveal = useCallback((uuid: string) => {
    if (!globalHiddenRef.current) {
      return;
    }

    const existingTimer = revealTimersRef.current.get(uuid);
    if (existingTimer !== undefined) {
      window.clearTimeout(existingTimer);
      revealTimersRef.current.delete(uuid);
      setRevealedUuids((prev) => {
        if (!prev.has(uuid)) {
          return prev;
        }
        const next = new Set(prev);
        next.delete(uuid);
        return next;
      });
      return;
    }

    const timerId = window.setTimeout(() => {
      revealTimersRef.current.delete(uuid);
      setRevealedUuids((prev) => {
        if (!prev.has(uuid)) {
          return prev;
        }
        const next = new Set(prev);
        next.delete(uuid);
        return next;
      });
    }, REVEAL_AUTO_HIDE_MS);
    revealTimersRef.current.set(uuid, timerId);

    setRevealedUuids((prev) => {
      if (prev.has(uuid)) {
        return prev;
      }
      const next = new Set(prev);
      next.add(uuid);
      return next;
    });
  }, []);

  const handleToggleGlobalHidden = useCallback(() => {
    clearAllRevealed();
    setGlobalHidden((prev) => !prev);
  }, [clearAllRevealed]);

  const handleSelectFilter = useCallback(
    (next: ActiveFilter) => {
      clearAllRevealed();
      setActiveFilter(next);
    },
    [clearAllRevealed]
  );

  const handleSearchChange = useCallback(
    (next: string) => {
      clearAllRevealed();
      setSearchQuery(next);
    },
    [clearAllRevealed]
  );

  const handleReorderVisible = useCallback(
    (reorderedVisibleUuids: string[]) => {
      const epoch = sessionEpochRef.current;
      const seq = ++entryOrderSeqRef.current;
      const prevOrder = settingsRef.current.entry_order;
      const nextOrder = reorderVisibleWithSlotPreservation(
        entriesRef.current,
        prevOrder,
        reorderedVisibleUuids
      );

      setSettings((prev) => ({ ...prev, entry_order: nextOrder }));
      updateEntryOrder(nextOrder)
        .then((cleaned) => {
          if (
            epoch !== sessionEpochRef.current ||
            seq !== entryOrderSeqRef.current
          ) {
            return;
          }
          setSettings((prev) => ({ ...prev, entry_order: cleaned }));
        })
        .catch((err) => {
          if (epoch !== sessionEpochRef.current) {
            return;
          }
          if (isLockedError(err)) {
            forceSyncLockUi();
            return;
          }
          if (seq !== entryOrderSeqRef.current) {
            return;
          }
          setSettings((prev) => ({ ...prev, entry_order: prevOrder }));
          pushToast("error", `排序保存失败: ${String(err)}`);
        });
    },
    [forceSyncLockUi, pushToast]
  );

  const handleReorderFolders = useCallback(
    (parentPath: string, nextOrder: string[]) => {
      const epoch = sessionEpochRef.current;
      const seq = ++folderOrderSeqRef.current;
      const prevFolderOrder = settingsRef.current.folder_order;
      const optimisticFolderOrder = {
        ...prevFolderOrder,
        [parentPath]: nextOrder,
      };
      setSettings((prev) => ({
        ...prev,
        folder_order: optimisticFolderOrder,
      }));
      updateFolderOrder(parentPath, nextOrder)
        .then((cleaned) => {
          if (
            epoch !== sessionEpochRef.current ||
            seq !== folderOrderSeqRef.current
          ) {
            return;
          }
          setSettings((prev) => ({ ...prev, folder_order: cleaned }));
        })
        .catch((err) => {
          if (epoch !== sessionEpochRef.current) {
            return;
          }
          if (isLockedError(err)) {
            forceSyncLockUi();
            return;
          }
          if (seq !== folderOrderSeqRef.current) {
            return;
          }
          setSettings((prev) => ({ ...prev, folder_order: prevFolderOrder }));
          pushToast("error", `目录排序保存失败: ${String(err)}`);
        });
    },
    [forceSyncLockUi, pushToast]
  );

  // Coalescing serial patch queue so rapid instant-preview toggles never race or snap back.
  const patchSettings = useCallback(
    (partial: UpdateSettingsPayload) => {
      if (partial.hide_codes_by_default !== undefined) {
        setGlobalHidden(partial.hide_codes_by_default);
        clearAllRevealed();
      }

      setSettings((prev) => {
        const merged: AppSettings = { ...prev, ...partial };
        if (partial.quick_unlock_enabled === false) {
          merged.auto_unlock_with_dpapi = false;
        }
        return merged;
      });

      pendingPatchRef.current = { ...pendingPatchRef.current, ...partial };
      if (saveStateResetTimerRef.current !== null) {
        window.clearTimeout(saveStateResetTimerRef.current);
        saveStateResetTimerRef.current = null;
      }
      setSettingsSaveState("saving");

      if (patchInFlightRef.current) {
        return;
      }

      const runEpoch = sessionEpochRef.current;
      patchInFlightRef.current = true;
      void (async () => {
        let hadError = false;
        while (
          runEpoch === sessionEpochRef.current &&
          Object.keys(pendingPatchRef.current).length > 0
        ) {
          const batch = pendingPatchRef.current;
          pendingPatchRef.current = {};
          const touchedStatusFields =
            batch.global_shortcut !== undefined ||
            batch.quick_unlock_enabled !== undefined ||
            batch.auto_unlock_with_dpapi !== undefined;

          try {
            const saved = await updateSettings(batch);
            if (runEpoch !== sessionEpochRef.current) {
              return;
            }
            if (Object.keys(pendingPatchRef.current).length === 0) {
              setSettings(saved);
            }
            if (touchedStatusFields) {
              void loadStatus();
            }
          } catch (err) {
            if (runEpoch !== sessionEpochRef.current) {
              return;
            }
            hadError = true;
            pendingPatchRef.current = {};
            if (isLockedError(err)) {
              forceSyncLockUi();
              return;
            }
            setSettingsSaveState("error");
            pushToast("error", String(err));
            try {
              const latest = await getSettings();
              if (runEpoch !== sessionEpochRef.current) {
                return;
              }
              setSettings(latest);
            } catch (fetchErr) {
              if (
                runEpoch === sessionEpochRef.current &&
                isLockedError(fetchErr)
              ) {
                forceSyncLockUi();
                return;
              }
              // Keep existing state if fallback fetch also fails.
            }
            if (touchedStatusFields) {
              void loadStatus();
            }
            break;
          }
        }

        if (runEpoch !== sessionEpochRef.current) {
          return;
        }
        patchInFlightRef.current = false;
        if (!hadError) {
          setSettingsSaveState("saved");
          saveStateResetTimerRef.current = window.setTimeout(() => {
            saveStateResetTimerRef.current = null;
            setSettingsSaveState((curr) => (curr === "saved" ? "idle" : curr));
          }, 1800);
        }
      })();
    },
    [clearAllRevealed, forceSyncLockUi, loadStatus, pushToast]
  );

  const handleExportQr = useCallback((entry: EntrySummary) => {
    setQrExportEntry(entry);
  }, []);

  const handleEditEntry = useCallback((uuid: string) => {
    setEntryModalConflict(null);
    setEntryModal({ open: true, editUuid: uuid });
  }, []);

  const handleDeleteEntryPrompt = useCallback((entry: EntrySummary) => {
    setFolderDialog({
      kind: "delete-entry",
      uuid: entry.uuid,
      label: entry.issuer || entry.name || entry.uuid,
    });
  }, []);

  const handleOpenAddEntry = useCallback(() => {
    setEntryModalConflict(null);
    setEntryModal({ open: true, editUuid: null });
  }, []);

  const handleAdvanceHotp = useCallback(
    async (uuid: string) => {
      try {
        await advanceHotp(uuid, nowUnixSecs());
        await loadWorkspace(false);
      } catch (err) {
        pushToast("error", String(err));
      }
    },
    [loadWorkspace, pushToast]
  );

  const handleLockNow = useCallback(async () => {
    setAutoAttemptDpapi(false);
    try {
      const next = await lockVault();
      clearUnlockedUiState();
      setVaultStatus(next);
    } catch (err) {
      if (isLockedError(err)) {
        forceSyncLockUi();
        return;
      }
      pushToast("error", String(err));
    }
  }, [clearUnlockedUiState, forceSyncLockUi, pushToast]);

  const anyModalOpen =
    entryModal.open ||
    importExportMode !== null ||
    settingsOpen ||
    qrExportEntry !== null ||
    folderDialog !== null;

  // Full keyboard navigation + modal-guarded Ctrl+F / Ctrl+H + search-box ArrowDown/Enter + cascading Esc
  useEffect(() => {
    if (vaultStatus?.status !== "unlocked") {
      return;
    }

    const pingActivity = () => {
      const now = Date.now();
      if (now - lastActivityPingRef.current > 15_000) {
        lastActivityPingRef.current = now;
        void recordUserActivity().catch(() => {});
      }
    };

    const getColumnCount = (): number => {
      const gridEl = document.getElementById("fk-otp-grid");
      if (!gridEl) {
        return 1;
      }
      const cols = getComputedStyle(gridEl)
        .gridTemplateColumns.split(" ")
        .filter((s) => s.trim().length > 0).length;
      return Math.max(1, cols);
    };

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) {
        return;
      }
      pingActivity();

      if (e.key === "Escape") {
        if (isShortcutRecording) {
          return;
        }
        if (qrExportEntry) {
          setQrExportEntry(null);
          return;
        }
        if (folderDialog) {
          setFolderDialog(null);
          return;
        }
        if (entryModal.open) {
          setEntryModalConflict(null);
          setEntryModal({ open: false, editUuid: null });
          return;
        }
        if (importExportMode) {
          setImportExportMode(null);
          return;
        }
        if (settingsOpen) {
          // Handled inside SettingsModal so closing plays its 170ms slide-out animation.
          return;
        }
        if (
          searchInputRef.current !== null &&
          document.activeElement === searchInputRef.current
        ) {
          if (searchQuery) {
            handleSearchChange("");
          } else {
            searchInputRef.current.blur();
          }
          return;
        }
        if (searchQuery) {
          handleSearchChange("");
          return;
        }
        if (selectedUuid) {
          setSelectedUuid(null);
          return;
        }
        void hideMainWindow().catch(() => {});
        return;
      }

      if (anyModalOpen) {
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        searchInputRef.current?.focus();
        searchInputRef.current?.select();
        return;
      }

      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "h") {
        e.preventDefault();
        handleToggleGlobalHidden();
        return;
      }

      const activeEl = document.activeElement;
      const inSearchBox =
        searchInputRef.current !== null && activeEl === searchInputRef.current;

      if (inSearchBox) {
        if (e.key === "ArrowDown" && filteredEntries.length > 0) {
          e.preventDefault();
          searchInputRef.current?.blur();
          setSelectedUuid(filteredEntries[0].uuid);
          return;
        }
        if (e.key === "Enter" && filteredEntries.length > 0) {
          const targetUuid =
            selectedUuid &&
            filteredEntries.some((item) => item.uuid === selectedUuid)
              ? selectedUuid
              : filteredEntries[0].uuid;
          const snap = otpMapRef.current[targetUuid];
          if (
            snap &&
            typeof snap.result === "object" &&
            snap.result !== null &&
            "Ok" in snap.result
          ) {
            e.preventDefault();
            void handleCopyOtp(targetUuid, false);
          }
          return;
        }
        return;
      }

      const inEditable =
        activeEl instanceof HTMLInputElement ||
        activeEl instanceof HTMLTextAreaElement ||
        activeEl instanceof HTMLSelectElement;

      if (inEditable || filteredEntries.length === 0) {
        return;
      }

      if (
        e.key === "ArrowRight" ||
        e.key === "ArrowLeft" ||
        e.key === "ArrowDown" ||
        e.key === "ArrowUp"
      ) {
        e.preventDefault();
        const cols = getColumnCount();
        const currIdx = selectedUuid
          ? filteredEntries.findIndex((item) => item.uuid === selectedUuid)
          : -1;

        let nextIdx = 0;
        if (currIdx === -1) {
          nextIdx = 0;
        } else if (e.key === "ArrowRight") {
          nextIdx = Math.min(filteredEntries.length - 1, currIdx + 1);
        } else if (e.key === "ArrowLeft") {
          nextIdx = Math.max(0, currIdx - 1);
        } else if (e.key === "ArrowDown") {
          nextIdx = Math.min(filteredEntries.length - 1, currIdx + cols);
        } else if (e.key === "ArrowUp") {
          nextIdx = Math.max(0, currIdx - cols);
        }

        const nextTarget = filteredEntries[nextIdx];
        if (nextTarget) {
          setSelectedUuid(nextTarget.uuid);
        }
        return;
      }

      if (e.key === "Enter" && selectedUuid) {
        const snap = otpMapRef.current[selectedUuid];
        if (
          snap &&
          typeof snap.result === "object" &&
          snap.result !== null &&
          "Ok" in snap.result
        ) {
          e.preventDefault();
          void handleCopyOtp(selectedUuid, false);
        }
      }
    };

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener("mousedown", pingActivity);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("mousedown", pingActivity);
    };
  }, [
    vaultStatus?.status,
    anyModalOpen,
    isShortcutRecording,
    qrExportEntry,
    folderDialog,
    entryModal.open,
    importExportMode,
    settingsOpen,
    searchQuery,
    selectedUuid,
    filteredEntries,
    handleSearchChange,
    handleToggleGlobalHidden,
    handleCopyOtp,
  ]);

  if (!vaultStatus) {
    return (
      <div className="h-screen w-screen bg-canvas flex items-center justify-center text-xs text-inkSub">
        正在初始化安全工作区...
      </div>
    );
  }

  if (vaultStatus.status !== "unlocked") {
    return (
      <>
        <OnboardingLockScreen
          vaultStatus={vaultStatus}
          autoAttemptDpapi={autoAttemptDpapi}
          onUnlocked={(next) => {
            setVaultStatus(next);
            setAutoAttemptDpapi(false);
          }}
          onToast={pushToast}
        />
        <ToastStack
          toasts={toasts}
          onDismiss={dismissToast}
          onPause={pauseToast}
          onResume={resumeToast}
        />
      </>
    );
  }

  return (
    <div className="h-screen w-screen bg-canvas text-ink flex overflow-hidden">
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        folderTree={sortedFolderTree}
        totalCount={entries.length}
        favoriteCount={favoriteCount}
        activeFilter={activeFilter}
        shortcutWarning={vaultStatus.shortcut_warning}
        hasUpdate={Boolean(updateInfo?.has_update)}
        syncStatus={syncStatus}
        onSelectFilter={handleSelectFilter}
        onReorderFolders={handleReorderFolders}
        onCreateFolder={(parentPath) =>
          setFolderDialog({ kind: "create", parentPath })
        }
        onRenameFolder={(oldPrefix) =>
          setFolderDialog({ kind: "rename", oldPrefix })
        }
        onDeleteFolder={(prefix) =>
          setFolderDialog({ kind: "delete", prefix })
        }
        onOpenImport={() => setImportExportMode("import")}
        onOpenExport={() => setImportExportMode("export")}
        onOpenSettings={() => {
          setSettingsInitialTab("appearance");
          setSettingsOpen(true);
        }}
        onOpenSyncSettings={() => {
          setSettingsInitialTab("sync");
          setSettingsOpen(true);
        }}
        onOpenAboutSettings={() => {
          setSettingsInitialTab("about");
          setSettingsOpen(true);
        }}
        onLockNow={handleLockNow}
      />

      <main className="flex-1 min-w-0 h-full flex flex-col bg-canvas">
        <TopBar
          activeFilter={activeFilter}
          visibleCount={filteredEntries.length}
          searchQuery={searchQuery}
          globalHidden={globalHidden}
          searchInputRef={searchInputRef}
          onSearchChange={handleSearchChange}
          onToggleGlobalHidden={handleToggleGlobalHidden}
          onAddEntry={handleOpenAddEntry}
        />

        <div
          className="flex-1 overflow-y-auto overflow-x-hidden"
          onClick={() => setSelectedUuid(null)}
        >
          <ErrorBoundary
            mode="local"
            title="账号列表"
            onReset={() => void loadWorkspace(false)}
          >
            <OtpCardGrid
              entries={filteredEntries}
              otpMap={otpMap}
              groupNameByUuid={groupNameByUuid}
              gridColumns={settings.grid_columns}
              cardDensity={settings.card_density}
              sortMode={settings.sort_mode}
              nextOtpMode={settings.next_otp_mode}
              nextOtpThresholdSecs={settings.next_otp_threshold_secs}
              globalHidden={globalHidden}
              revealedUuids={revealedUuids}
              selectedUuid={selectedUuid}
              copiedUuid={copiedUuid}
              searchQuery={searchQuery}
              syncEpoch={syncEpoch}
              onReorderVisible={handleReorderVisible}
              onCopy={handleCopyOtp}
              onToggleFavorite={handleToggleFavorite}
              onToggleReveal={handleToggleReveal}
              onExportQr={handleExportQr}
              onEdit={handleEditEntry}
              onDelete={handleDeleteEntryPrompt}
              onAdvanceHotp={handleAdvanceHotp}
              onAddEntry={handleOpenAddEntry}
            />
          </ErrorBoundary>
        </div>
      </main>

      {entryModal.open && (
        <ErrorBoundary
          mode="local"
          title="编辑认证条目"
          resetKey={entryModal.editUuid ?? "new"}
          onClose={() => {
            setEntryModalConflict(null);
            setEntryModal({ open: false, editUuid: null });
          }}
        >
          <EntryModal
            editUuid={entryModal.editUuid}
            folderTree={sortedFolderTree}
            defaultFolderPath={
              activeFilter.kind === "folder" ? activeFilter.path : null
            }
            remoteConflict={entryModalConflict}
            onDismissConflict={() => setEntryModalConflict(null)}
            onClose={() => {
              setEntryModalConflict(null);
              setEntryModal({ open: false, editUuid: null });
            }}
            onSaved={() => {
              void loadWorkspace(false);
              void loadStatus();
            }}
            onToast={pushToast}
          />
        </ErrorBoundary>
      )}

      {importExportMode && (
        <ErrorBoundary
          mode="local"
          title={importExportMode === "import" ? "导入备份" : "导出备份"}
          resetKey={importExportMode}
          onClose={() => setImportExportMode(null)}
        >
          <ImportExportModal
            mode={importExportMode}
            onClose={() => setImportExportMode(null)}
            onImported={() => {
              void loadWorkspace(false);
              void loadStatus();
            }}
            onToast={pushToast}
          />
        </ErrorBoundary>
      )}

      {settingsOpen && (
        <ErrorBoundary
          mode="local"
          title="设置"
          resetKey={settingsInitialTab}
          onClose={() => {
            handleShortcutRecordingChange(false);
            setSettingsOpen(false);
          }}
        >
          <SettingsModal
            vaultStatus={vaultStatus}
            settings={settings}
            saveState={settingsSaveState}
            initialTab={settingsInitialTab}
            syncStatus={syncStatus}
            trustedPeers={trustedPeers}
            lastPairedEvent={lastPairedEvent}
            lastSyncedEvent={lastSyncedEvent}
            updateInfo={updateInfo}
            checkingUpdate={checkingUpdate}
            updateError={updateError}
            isShortcutRecording={isShortcutRecording}
            onClose={() => {
              handleShortcutRecordingChange(false);
              setSettingsOpen(false);
            }}
            onPatchSettings={patchSettings}
            onRefreshSyncState={refreshSyncState}
            onCheckUpdates={() => handleCheckUpdates(false)}
            onStatusChanged={() => void loadStatus()}
            onShortcutRecordingChange={handleShortcutRecordingChange}
            onToast={pushToast}
          />
        </ErrorBoundary>
      )}

      {qrExportEntry && (
        <ErrorBoundary
          mode="local"
          title="离线迁移二维码"
          resetKey={qrExportEntry.uuid}
          onClose={() => setQrExportEntry(null)}
        >
          <QrExportModal
            entry={qrExportEntry}
            onClose={() => setQrExportEntry(null)}
          />
        </ErrorBoundary>
      )}

      {folderDialog && (
        <ErrorBoundary
          mode="local"
          title="分组与条目操作"
          resetKey={folderDialog.kind}
          onClose={() => setFolderDialog(null)}
        >
          <FolderActionModal
            dialog={folderDialog}
            onClose={() => setFolderDialog(null)}
            onConfirmCreate={async (path) => {
              await ensureFolder(path, nowUnixSecs());
              await loadWorkspace(false);
              await loadStatus();
              pushToast("success", `已创建分组「${path}」`);
            }}
            onConfirmRename={async (oldPrefix, newPrefix) => {
              await renameFolder(oldPrefix, newPrefix, nowUnixSecs());
              if (
                activeFilter.kind === "folder" &&
                (activeFilter.path === oldPrefix ||
                  activeFilter.path.startsWith(`${oldPrefix}/`))
              ) {
                setActiveFilter({ kind: "all" });
              }
              await loadWorkspace(false);
              await loadStatus();
              pushToast("success", `分组已重命名为「${newPrefix}」`);
            }}
            onConfirmDeleteFolder={async (prefix) => {
              await deleteFolder(prefix, nowUnixSecs());
              if (
                activeFilter.kind === "folder" &&
                (activeFilter.path === prefix ||
                  activeFilter.path.startsWith(`${prefix}/`))
              ) {
                setActiveFilter({ kind: "all" });
              }
              await loadWorkspace(false);
              await loadStatus();
              pushToast("info", "分组标签已删除，关联密钥条目已保留");
            }}
            onConfirmDeleteEntry={async (uuid) => {
              await deleteEntry(uuid, nowUnixSecs());
              await loadWorkspace(false);
              await loadStatus();
              pushToast("info", "条目已删除（已在本地自动备份）");
            }}
          />
        </ErrorBoundary>
      )}

      <ToastStack
        toasts={toasts}
        onDismiss={dismissToast}
        onPause={pauseToast}
        onResume={resumeToast}
      />
    </div>
  );
}

export default App;
