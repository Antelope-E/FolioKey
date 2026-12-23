import { invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import type {
  AppSettings,
  CopyOtpResultDto,
  CrashLogStatusDto,
  DesktopOtpSnapshot,
  ImportConflictPolicy,
  ImportSummary,
  PairingSessionDto,
  ProbeAegisResultDto,
  PublicBootstrapPrefsDto,
  QrMatrixDto,
  SyncStatusDto,
  ThemeMode,
  TrustedPeerDto,
  UpdateCheckResultDto,
  UpdateSettingsPayload,
  VaultEntry,
  VaultStatusDto,
  WorkspaceSnapshotDto,
} from "./types";

export function nowUnixSecs(): number {
  return Math.floor(Date.now() / 1000);
}

export function getVaultStatus(): Promise<VaultStatusDto> {
  return invoke("get_vault_status");
}

export function createVault(
  password: string,
  enableQuickUnlock: boolean
): Promise<VaultStatusDto> {
  return invoke("create_vault", {
    password,
    enableQuickUnlock,
  });
}

export function initVaultFromAegis(
  aegisPath: string,
  aegisPassword: string,
  masterPassword: string,
  enableQuickUnlock: boolean
): Promise<VaultStatusDto> {
  return invoke("init_vault_from_aegis", {
    aegisPath,
    aegisPassword,
    masterPassword,
    enableQuickUnlock,
  });
}

export function unlockVault(
  password: string,
  enableQuickUnlock: boolean
): Promise<VaultStatusDto> {
  return invoke("unlock_vault", {
    password,
    enableQuickUnlock,
  });
}

export function unlockVaultRebuildSyncMeta(
  password: string
): Promise<VaultStatusDto> {
  return invoke("unlock_vault_rebuild_sync_meta", { password });
}

export function setShortcutRecording(recording: boolean): Promise<void> {
  return invoke("set_shortcut_recording", { recording });
}

export function unlockVaultWithDpapi(): Promise<VaultStatusDto> {
  return invoke("unlock_vault_with_dpapi");
}

export function lockVault(): Promise<VaultStatusDto> {
  return invoke("lock_vault");
}

export function changeVaultPassword(
  oldPassword: string,
  newPassword: string
): Promise<VaultStatusDto> {
  return invoke("change_vault_password", {
    oldPassword,
    newPassword,
  });
}

export function getWorkspaceSnapshot(
  unixTs: number = nowUnixSecs()
): Promise<WorkspaceSnapshotDto> {
  return invoke("get_workspace_snapshot", { unixTs });
}

export function refreshOtps(
  unixTs: number = nowUnixSecs()
): Promise<DesktopOtpSnapshot[]> {
  return invoke("refresh_otps", { unixTs });
}

export function copyOtpCode(
  uuid: string,
  unixTs: number = nowUnixSecs(),
  useNext: boolean = false
): Promise<CopyOtpResultDto> {
  return invoke("copy_otp_code", { uuid, unixTs, useNext });
}

export function getEntryDetail(uuid: string): Promise<VaultEntry> {
  return invoke("get_entry_detail", { uuid });
}

export function parseOtpauthUri(uri: string): Promise<VaultEntry> {
  return invoke("parse_otpauth_uri_cmd", { uri });
}

export function upsertEntry(
  entry: VaultEntry,
  unixTs: number = nowUnixSecs()
): Promise<string> {
  return invoke("upsert_entry_cmd", { entry, unixTs });
}

export function deleteEntry(
  uuid: string,
  unixTs: number = nowUnixSecs()
): Promise<boolean> {
  return invoke("delete_entry_cmd", { uuid, unixTs });
}

export function advanceHotp(
  uuid: string,
  unixTs: number = nowUnixSecs()
): Promise<number> {
  return invoke("advance_hotp_cmd", { uuid, unixTs });
}

export function toggleEntryFavorite(
  uuid: string,
  unixTs: number = nowUnixSecs()
): Promise<boolean> {
  return invoke("toggle_entry_favorite_cmd", { uuid, unixTs });
}

export function updateEntryOrder(order: string[]): Promise<string[]> {
  return invoke("update_entry_order", { order });
}

export function updateFolderOrder(
  parentPath: string,
  order: string[]
): Promise<Record<string, string[]>> {
  return invoke("update_folder_order", { parentPath, order });
}

export function exportEntryQrMatrix(uuid: string): Promise<QrMatrixDto> {
  return invoke("export_entry_qr_matrix_cmd", { uuid });
}

export function hideMainWindow(): Promise<void> {
  return invoke("hide_main_window_cmd");
}

export function applyWindowTheme(themeMode: ThemeMode): Promise<boolean> {
  return invoke("apply_window_theme_cmd", { themeMode });
}

export function ensureFolder(
  path: string,
  unixTs: number = nowUnixSecs()
): Promise<string> {
  return invoke("ensure_folder_cmd", { path, unixTs });
}

export function renameFolder(
  oldPrefix: string,
  newPrefix: string,
  unixTs: number = nowUnixSecs()
): Promise<number> {
  return invoke("rename_folder_cmd", { oldPrefix, newPrefix, unixTs });
}

export function deleteFolder(
  prefix: string,
  unixTs: number = nowUnixSecs()
): Promise<number> {
  return invoke("delete_folder_cmd", { prefix, unixTs });
}

export function probeAegisFile(path: string): Promise<ProbeAegisResultDto> {
  return invoke("probe_aegis_file", { path });
}

export function importAegisFile(
  path: string,
  password: string,
  policy: ImportConflictPolicy,
  unixTs: number = nowUnixSecs()
): Promise<ImportSummary> {
  return invoke("import_aegis_file", { path, password, policy, unixTs });
}

export function exportAegisFile(
  path: string,
  password: string
): Promise<boolean> {
  return invoke("export_aegis_file", { path, password });
}

export function getPublicBootstrapPrefs(): Promise<PublicBootstrapPrefsDto> {
  return invoke("get_public_bootstrap_prefs");
}

export function getSettings(): Promise<AppSettings> {
  return invoke("get_settings");
}

export function updateSettings(
  payload: UpdateSettingsPayload
): Promise<AppSettings> {
  return invoke("update_settings", { payload });
}

export function disableQuickUnlock(): Promise<VaultStatusDto> {
  return invoke("disable_quick_unlock");
}

export function openBackupDir(): Promise<void> {
  return invoke("open_backup_dir");
}

export function recordUserActivity(): Promise<void> {
  return invoke("record_user_activity");
}

export function getSyncStatus(): Promise<SyncStatusDto> {
  return invoke("get_sync_status_cmd");
}

export function startSyncServer(): Promise<SyncStatusDto> {
  return invoke("start_sync_server_cmd");
}

export function stopSyncServer(): Promise<SyncStatusDto> {
  return invoke("stop_sync_server_cmd");
}

export function startPairingSession(): Promise<PairingSessionDto> {
  return invoke("start_pairing_session_cmd");
}

export function cancelPairingSession(): Promise<void> {
  return invoke("cancel_pairing_session_cmd");
}

export function copyActivePairingUri(): Promise<number> {
  return invoke("copy_active_pairing_uri_cmd");
}

export function listTrustedPeers(): Promise<TrustedPeerDto[]> {
  return invoke("list_trusted_peers_cmd");
}

export function revokeTrustedPeer(
  peerDeviceId: string
): Promise<TrustedPeerDto[]> {
  return invoke("revoke_trusted_peer_cmd", { peerDeviceId });
}

export function triggerPeerSync(peerDeviceId: string): Promise<void> {
  return invoke("trigger_peer_sync_cmd", { peerDeviceId });
}

export function checkForUpdates(): Promise<UpdateCheckResultDto> {
  return invoke("check_for_updates");
}

export function openAllowedUrl(url: string): Promise<void> {
  return invoke("open_allowed_url", { url });
}

export function getCrashLogStatus(): Promise<CrashLogStatusDto> {
  return invoke("get_crash_log_status");
}

export function openCrashLogDir(): Promise<void> {
  return invoke("open_crash_log_dir");
}

export function clearCrashLog(): Promise<CrashLogStatusDto> {
  return invoke("clear_crash_log");
}

export async function pickAegisImportFile(): Promise<string | null> {
  const selected = await open({
    title: "选择 Aegis 备份文件",
    multiple: false,
    directory: false,
    filters: [{ name: "Aegis Vault JSON", extensions: ["json"] }],
  });
  return typeof selected === "string" ? selected : null;
}

export async function pickAegisExportPath(): Promise<string | null> {
  const target = await save({
    title: "导出标准加密 Aegis 备份",
    defaultPath: "foliokey-aegis-export.json",
    filters: [{ name: "Aegis Vault JSON", extensions: ["json"] }],
  });
  return typeof target === "string" ? target : null;
}
