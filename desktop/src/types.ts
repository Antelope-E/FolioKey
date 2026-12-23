import { version as PACKAGE_VERSION } from "../package.json";
export const APP_VERSION: string = PACKAGE_VERSION;
export const REPO_URL = "https://github.com/Antelope-E/FolioKey";

export type VaultLifecycleStatus = "uninitialized" | "locked" | "unlocked";

export type ThemeMode = "system" | "dark" | "light";
export type GridColumns = "auto" | "1" | "2" | "3" | "4";
export type CardDensity = "standard" | "compact";
export type SortMode = "custom" | "name_asc" | "favorite_first";
export type NextOtpMode = "off" | "threshold" | "always";

export interface VaultStatusDto {
  status: VaultLifecycleStatus;
  quick_unlock_enabled: boolean;
  quick_unlock_available: boolean;
  auto_unlock_with_dpapi: boolean;
  backup_count: number;
  shortcut_warning: string | null;
}

export interface EntrySummary {
  uuid: string;
  entry_type: string;
  name: string;
  issuer: string;
  favorite: boolean;
  has_note: boolean;
  icon: string | null;
  icon_mime: string | null;
  groups: string[];
  digits: number | null;
  period: number | null;
  counter: number | null;
}

export type OtpOutput =
  | {
      Totp: {
        code: string;
        period: number;
        remaining_seconds: number;
      };
    }
  | {
      Hotp: {
        code: string;
        counter: number;
      };
    };

export type EntryOtpResult = { Ok: OtpOutput } | { Err: string };

export interface DesktopOtpSnapshot {
  uuid: string;
  result: EntryOtpResult;
  next_code: string | null;
}

export interface FolderNode {
  name: string;
  full_path: string;
  group_uuids: string[];
  entry_uuids: string[];
  children: FolderNode[];
}

export interface FolderTree {
  roots: FolderNode[];
  ungrouped_entry_uuids: string[];
}

export interface WorkspaceSnapshotDto {
  entries: EntrySummary[];
  otps: DesktopOtpSnapshot[];
  folder_tree: FolderTree;
}

export interface OtpInfo {
  secret: string;
  algo: string;
  digits: number;
  period?: number | null;
  counter?: number | null;
  pin?: string | null;
  [extraKey: string]: unknown;
}

export interface VaultEntry {
  type: string;
  uuid: string;
  name: string;
  issuer: string;
  note: string;
  favorite: boolean;
  icon: string | null;
  icon_mime: string | null;
  info: OtpInfo;
  groups: string[];
  [extraKey: string]: unknown;
}

export interface CopyOtpResultDto {
  clear_after_secs: number;
}

export interface ProbeAegisResultDto {
  encrypted: boolean;
  file_name: string;
}

export interface QrMatrixDto {
  size: number;
  modules: number[];
}

export type ImportConflictPolicy =
  | "SkipExisting"
  | "OverwriteExisting"
  | "KeepBoth";

export interface ImportSummary {
  added: number;
  updated: number;
  skipped: number;
  duplicated: number;
  groups_merged: number;
  groups_added: number;
}

export interface AppSettings {
  device_id: string;
  quick_unlock_enabled: boolean;
  auto_unlock_with_dpapi: boolean;
  auto_lock_minutes: number;
  global_shortcut: string;
  minimize_to_tray_on_close: boolean;
  grid_columns: GridColumns;
  card_density: CardDensity;
  sort_mode: SortMode;
  hide_codes_by_default: boolean;
  next_otp_mode: NextOtpMode;
  next_otp_threshold_secs: number;
  clipboard_clear_secs: number;
  minimize_to_tray_after_copy: boolean;
  prevent_screen_capture: boolean;
  lock_on_system_lock: boolean;
  launch_at_startup: boolean;
  silent_start: boolean;
  theme_mode: ThemeMode;
  sync_device_name: string;
  sync_port: number;
  sync_auto_start: boolean;
  auto_check_updates: boolean;
  last_update_check_ms: number;
  entry_order: string[];
  folder_order: Record<string, string[]>;
}

export type SettingsTab =
  | "appearance"
  | "security"
  | "hotkey"
  | "sync"
  | "backup"
  | "about";

export interface UpdateCheckResultDto {
  current_version: string;
  latest_version: string;
  has_update: boolean;
  published_at: string | null;
  release_url: string;
  download_url: string | null;
  checksums_url: string | null;
  asset_size_bytes: number | null;
  asset_sha256: string | null;
  notes_plain: string;
  checked_at_ms: number;
}

export interface PublicBootstrapPrefsDto {
  theme_mode: ThemeMode;
  auto_check_updates: boolean;
  last_update_check_ms: number;
}

export interface CrashLogStatusDto {
  exists: boolean;
  size_bytes: number;
}

export interface SyncStatusDto {
  running: boolean;
  port: number | null;
  configured_port: number | null;
  hosts: string[];
  device_id: string;
  device_name: string;
  mdns_active: boolean;
  mdns_warning: string | null;
  pairing_active: boolean;
  pairing_expires_at_unix: number | null;
  trusted_peer_count: number;
  last_sync_at_unix: number | null;
  last_sync_peer_name: string | null;
}

export interface PairingSessionDto {
  session_id: string;
  qr: QrMatrixDto;
  hosts: string[];
  port: number;
  expires_at_unix: number;
  device_name: string;
}

export interface SyncPeerPairedEvent {
  session_id: string;
  peer_device_id: string;
  peer_device_name: string;
  repaired: boolean;
}

export interface TrustedPeerDto {
  peer_device_id: string;
  peer_device_name: string;
  paired_at_unix: number;
  last_synced_at_unix: number | null;
  online: boolean;
}

export interface VaultSyncedEvent {
  peer_device_id: string;
  peer_device_name: string;
  synced_at_unix: number;
  entries_added: number;
  entries_updated: number;
  entries_deleted: number;
  entries_updated_uuids: string[];
  entries_deleted_uuids: string[];
  groups_added: number;
  groups_updated: number;
  groups_deleted: number;
  conflict_copies: number;
}

export type UpdateSettingsPayload = Partial<
  Omit<
    AppSettings,
    "device_id" | "entry_order" | "folder_order" | "last_update_check_ms"
  >
>;

export type ActiveFilter =
  | { kind: "all" }
  | { kind: "favorites" }
  | { kind: "ungrouped" }
  | { kind: "folder"; path: string };

export interface ToastMessage {
  id: number;
  kind: "success" | "error" | "info";
  text: string;
  durationMs: number;
  exiting?: boolean;
}
