use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use foliokey_core::{
    create_vault_key_material, decrypt_aegis_vault, encrypt_aegis_vault,
    encrypt_aegis_vault_with_key_material, encrypt_sync_meta, export_otpauth_uri,
    generate_otp_for_entry, is_encrypted_aegis_vault, parse_otpauth_uri,
    verify_password_against_key_material, EntryOtpSnapshot, EntrySummary, FolderTree,
    FolderTreeOptions, ImportConflictPolicy, ImportSummary, OtpOutput, VaultDb, VaultEntry,
    VaultSession, DEFAULT_TOTP_PERIOD, MAX_VAULT_JSON_BYTES,
};
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut};
use zeroize::Zeroizing;

use crate::dpapi;
use crate::error::{AppError, AppResult};
use crate::state::{now_unix, AppState, UnlockedVault};
use crate::storage::{
    self, archive_corrupt_sync_meta_files, backups_dir_path, clamp_clipboard_clear_secs,
    clamp_next_otp_threshold, clear_vault_backups_and_write_baseline,
    commit_vault_and_meta_atomically, count_backups, load_encrypted_vault_with_key,
    load_or_migrate_sync_meta, normalize_folder_path, read_file_bounded, sanitize_folder_order,
    sanitize_sync_device_name, save_settings, validate_card_density, validate_grid_columns,
    validate_next_otp_mode, validate_sort_mode, validate_sync_port, validate_theme_mode,
    vault_exists, write_sync_meta, AppSettings,
};
use crate::sync_peers::{self, TrustedPeerDto};
use crate::sync_server::{
    self, PairingSessionDto, SyncEventSink, SyncStatusDto, TauriSyncEventSink,
};
use crate::updater::{self, UpdateCheckResultDto};

#[derive(Debug, Clone, Serialize)]
pub struct VaultStatusDto {
    /// One of: `"uninitialized"`, `"locked"`, `"unlocked"`.
    pub status: String,
    pub quick_unlock_enabled: bool,
    pub quick_unlock_available: bool,
    pub auto_unlock_with_dpapi: bool,
    pub backup_count: usize,
    pub shortcut_warning: Option<String>,
}

/// Redacted workspace payload for list rendering. Never exposes `secret`, `pin`, or `note`.
#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSnapshotDto {
    pub entries: Vec<EntrySummary>,
    pub otps: Vec<EntryOtpSnapshot>,
    pub folder_tree: FolderTree,
}

#[derive(Debug, Clone, Serialize)]
pub struct CopyOtpResultDto {
    pub clear_after_secs: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicBootstrapPrefsDto {
    pub theme_mode: String,
    pub auto_check_updates: bool,
    pub last_update_check_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeAegisResultDto {
    pub encrypted: bool,
    pub file_name: String,
}

/// Row-major QR matrix (`0` = light, `1` = dark) generated entirely inside Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct QrMatrixDto {
    pub size: u32,
    pub modules: Vec<u8>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrashLogStatusDto {
    pub exists: bool,
    pub size_bytes: u64,
}

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct UpdateSettingsPayload {
    pub quick_unlock_enabled: Option<bool>,
    pub auto_unlock_with_dpapi: Option<bool>,
    pub auto_lock_minutes: Option<u32>,
    pub global_shortcut: Option<String>,
    pub minimize_to_tray_on_close: Option<bool>,
    pub grid_columns: Option<String>,
    pub card_density: Option<String>,
    pub sort_mode: Option<String>,
    pub hide_codes_by_default: Option<bool>,
    pub next_otp_mode: Option<String>,
    pub next_otp_threshold_secs: Option<u64>,
    pub clipboard_clear_secs: Option<u64>,
    pub minimize_to_tray_after_copy: Option<bool>,
    pub launch_at_startup: Option<bool>,
    pub silent_start: Option<bool>,
    pub theme_mode: Option<String>,
    pub sync_device_name: Option<String>,
    pub sync_port: Option<u16>,
    pub sync_auto_start: Option<bool>,
    pub auto_check_updates: Option<bool>,
    pub prevent_screen_capture: Option<bool>,
    pub lock_on_system_lock: Option<bool>,
}

/// Applies an incremental settings patch on top of `previous`, preserving omitted fields,
/// `entry_order`, and `folder_order`.
pub(crate) fn apply_settings_patch(
    previous: &AppSettings,
    payload: &UpdateSettingsPayload,
) -> AppResult<AppSettings> {
    let mut next = previous.clone();

    if let Some(quick_unlock) = payload.quick_unlock_enabled {
        next.quick_unlock_enabled = quick_unlock;
    }
    if let Some(auto_unlock) = payload.auto_unlock_with_dpapi {
        next.auto_unlock_with_dpapi = auto_unlock;
    }
    if !next.quick_unlock_enabled {
        next.auto_unlock_with_dpapi = false;
    }
    if let Some(auto_lock_minutes) = payload.auto_lock_minutes {
        next.auto_lock_minutes = auto_lock_minutes.min(240);
    }
    if let Some(ref global_shortcut) = payload.global_shortcut {
        next.global_shortcut = global_shortcut.trim().to_owned();
    }
    if let Some(minimize_to_tray_on_close) = payload.minimize_to_tray_on_close {
        next.minimize_to_tray_on_close = minimize_to_tray_on_close;
    }
    if let Some(ref grid_columns) = payload.grid_columns {
        next.grid_columns = validate_grid_columns(grid_columns)?;
    }
    if let Some(ref card_density) = payload.card_density {
        next.card_density = validate_card_density(card_density)?;
    }
    if let Some(ref sort_mode) = payload.sort_mode {
        next.sort_mode = validate_sort_mode(sort_mode)?;
    }
    if let Some(hide_codes) = payload.hide_codes_by_default {
        next.hide_codes_by_default = hide_codes;
    }
    if let Some(ref next_otp_mode) = payload.next_otp_mode {
        next.next_otp_mode = validate_next_otp_mode(next_otp_mode)?;
    }
    if let Some(threshold) = payload.next_otp_threshold_secs {
        next.next_otp_threshold_secs = clamp_next_otp_threshold(threshold);
    }
    if let Some(clear_secs) = payload.clipboard_clear_secs {
        next.clipboard_clear_secs = clamp_clipboard_clear_secs(clear_secs);
    }
    if let Some(min_after_copy) = payload.minimize_to_tray_after_copy {
        next.minimize_to_tray_after_copy = min_after_copy;
    }
    if let Some(launch_at_startup) = payload.launch_at_startup {
        next.launch_at_startup = launch_at_startup;
    }
    if let Some(silent_start) = payload.silent_start {
        next.silent_start = silent_start;
    }
    if let Some(ref theme_mode) = payload.theme_mode {
        next.theme_mode = validate_theme_mode(theme_mode)?;
    }
    if let Some(ref sync_device_name) = payload.sync_device_name {
        next.sync_device_name = sanitize_sync_device_name(sync_device_name);
    }
    if let Some(sync_port) = payload.sync_port {
        next.sync_port = validate_sync_port(sync_port)?;
    }
    if let Some(sync_auto_start) = payload.sync_auto_start {
        next.sync_auto_start = sync_auto_start;
    }
    if let Some(auto_check_updates) = payload.auto_check_updates {
        next.auto_check_updates = auto_check_updates;
    }
    if let Some(prevent_screen_capture) = payload.prevent_screen_capture {
        next.prevent_screen_capture = prevent_screen_capture;
    }
    if let Some(lock_on_system_lock) = payload.lock_on_system_lock {
        next.lock_on_system_lock = lock_on_system_lock;
    }

    Ok(next)
}

async fn run_blocking<F, T>(f: F) -> AppResult<T>
where
    F: FnOnce() -> AppResult<T> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|err| AppError::Io(format!("后台任务调度失败: {err}")))?
}

fn read_validated_aegis_file(path: &str) -> AppResult<Zeroizing<Vec<u8>>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "请选择有效的 Aegis JSON 文件".to_owned(),
        ));
    }
    let bytes = read_file_bounded(Path::new(trimmed), MAX_VAULT_JSON_BYTES as u64).map_err(
        |err| match err {
            AppError::InvalidInput(_) => AppError::InvalidInput(
                "文件体积超过 32 MiB 安全上限，已拒绝读取".to_owned(),
            ),
            other => other,
        },
    )?;
    Ok(Zeroizing::new(bytes))
}

fn validate_new_password(password: &str) -> AppResult<()> {
    if password.is_empty() {
        return Err(AppError::InvalidInput("主密码不能为空".to_owned()));
    }
    Ok(())
}

/// Stably reorders `entries` by `entry_order`, placing unlisted entries at the end in
/// their original relative order.
pub(crate) fn sort_entries_by_order(entries: &mut [VaultEntry], entry_order: &[String]) {
    if entry_order.is_empty() || entries.len() <= 1 {
        return;
    }
    let mut rank_by_uuid: HashMap<&str, usize> = HashMap::with_capacity(entry_order.len());
    for (idx, uuid) in entry_order.iter().enumerate() {
        rank_by_uuid.entry(uuid.as_str()).or_insert(idx);
    }
    let fallback_rank = entry_order.len();
    entries.sort_by_key(|entry| {
        rank_by_uuid
            .get(entry.uuid.as_str())
            .copied()
            .unwrap_or(fallback_rank)
    });
}

/// Encodes a supported vault entry's `otpauth://` URI into a QR module matrix entirely inside Rust.
pub(crate) fn build_entry_qr_matrix(entry: &VaultEntry) -> AppResult<QrMatrixDto> {
    let uri = export_otpauth_uri(entry)?;
    let code = QrCode::new(uri.as_bytes())
        .map_err(|err| AppError::InvalidInput(format!("无法生成二维码矩阵: {err}")))?;
    let width = code.width();
    let size = u32::try_from(width)
        .map_err(|_| AppError::InvalidInput("二维码尺寸超出范围".to_owned()))?;
    let modules = code
        .into_colors()
        .into_iter()
        .map(|c| match c {
            Color::Dark => 1u8,
            Color::Light => 0u8,
        })
        .collect();
    Ok(QrMatrixDto { size, modules })
}

/// Ensures the vault is unlocked before serving privileged management IPC commands.
fn require_unlocked(state: &AppState) -> AppResult<()> {
    if !state.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }
    Ok(())
}

/// Resolves `%SystemRoot%\explorer.exe` via `GetSystemWindowsDirectoryW` (never relies on PATH).
#[cfg(windows)]
fn resolve_system_explorer_path() -> AppResult<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    let mut buf = vec![0u16; 260];
    let len = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if len == 0 {
        return Err(AppError::Io("无法定位系统目录".to_owned()));
    }
    if len >= buf.len() {
        buf.resize(len + 1, 0);
        let len2 = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
        if len2 == 0 || len2 >= buf.len() {
            return Err(AppError::Io("无法定位系统目录".to_owned()));
        }
        let dir = OsString::from_wide(&buf[..len2]);
        return Ok(std::path::PathBuf::from(dir).join("explorer.exe"));
    }
    let dir = OsString::from_wide(&buf[..len]);
    Ok(std::path::PathBuf::from(dir).join("explorer.exe"))
}

/// Executes a copy-on-write mutation on `UnlockedVault::session`, commits dirty `vault` and/or
/// `sync_meta` atomically using staged `.tmp` files and rollback snapshots, and replaces the
/// in-memory session only after disk persistence succeeds.
///
/// Lock order: `io_mutex` (held by caller) -> `unlocked`.
fn mutate_and_persist_with_io_guard<F, R>(
    state: &AppState,
    _io_guard: &std::sync::MutexGuard<'_, ()>,
    f: F,
) -> AppResult<R>
where
    F: FnOnce(&mut VaultSession) -> AppResult<R>,
{
    let (mut tx_session, km) = {
        let guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        let vault = guard.as_ref().ok_or(AppError::VaultLocked)?;
        (vault.session.clone_for_tx(), vault.key_material.clone())
    };

    let result = f(&mut tx_session)?;

    let vault_bytes = if tx_session.is_vault_dirty() {
        Some(encrypt_aegis_vault_with_key_material(tx_session.db(), &km)?)
    } else {
        None
    };
    let meta_bytes = if tx_session.is_meta_dirty() {
        Some(encrypt_sync_meta(
            tx_session.sync_meta(),
            km.master_key(),
        )?)
    } else {
        None
    };

    if vault_bytes.is_some() || meta_bytes.is_some() {
        if !state.is_unlocked()? {
            return Err(AppError::VaultLocked);
        }
        commit_vault_and_meta_atomically(
            &state.data_dir,
            vault_bytes.as_deref().map(Vec::as_slice),
            meta_bytes.as_deref(),
            vault_bytes.is_some(),
        )?;
        if vault_bytes.is_some() {
            tx_session.mark_vault_saved();
        }
        if meta_bytes.is_some() {
            tx_session.mark_meta_saved();
        }

        let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        if let Some(vault) = guard.as_mut() {
            vault.session = tx_session;
        } else {
            return Err(AppError::VaultLocked);
        }
    }

    state.touch_activity();
    Ok(result)
}

fn mutate_and_persist_off_lock<F, R>(state: &AppState, f: F) -> AppResult<R>
where
    F: FnOnce(&mut VaultSession) -> AppResult<R>,
{
    let io_guard = state.lock_io();
    mutate_and_persist_with_io_guard(state, &io_guard, f)
}

fn init_session_with_io_lock(
    state: &AppState,
    mut session: VaultSession,
    password: Zeroizing<String>,
    enable_quick_unlock: bool,
) -> AppResult<VaultStatusDto> {
    let _io_guard = state.lock_io();
    if vault_exists(&state.data_dir) {
        return Err(AppError::VaultAlreadyExists);
    }

    let key_material = create_vault_key_material(&*password)?;
    let vault_bytes = encrypt_aegis_vault_with_key_material(session.db(), &key_material)?;
    let meta_bytes = encrypt_sync_meta(session.sync_meta(), key_material.master_key())?;
    let dpapi_cipher = if enable_quick_unlock {
        Some(dpapi::protect_quick_unlock_password(&password)?)
    } else {
        None
    };

    commit_vault_and_meta_atomically(
        &state.data_dir,
        Some(&vault_bytes),
        Some(&meta_bytes),
        false,
    )?;
    session.mark_vault_saved();
    session.mark_meta_saved();

    let mut dpapi_enabled = false;
    if let Some(cipher) = dpapi_cipher {
        dpapi::write_quick_unlock_bytes(&state.data_dir, &cipher)?;
        dpapi_enabled = true;
    }

    {
        let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        *guard = Some(UnlockedVault {
            session,
            key_material,
        });
    }
    let settings_snap = {
        let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        settings.quick_unlock_enabled = dpapi_enabled;
        settings.clone()
    };
    save_settings(&state.data_dir, &settings_snap)?;

    state.touch_activity();
    build_vault_status(state)
}

fn persist_unlocked_session_dirty(
    data_dir: &Path,
    session: &mut VaultSession,
    key_material: &foliokey_core::VaultKeyMaterial,
) -> AppResult<()> {
    let vault_bytes = if session.is_vault_dirty() {
        Some(encrypt_aegis_vault_with_key_material(
            session.db(),
            key_material,
        )?)
    } else {
        None
    };
    let meta_bytes = if session.is_meta_dirty() {
        Some(encrypt_sync_meta(
            session.sync_meta(),
            key_material.master_key(),
        )?)
    } else {
        None
    };
    if vault_bytes.is_some() || meta_bytes.is_some() {
        commit_vault_and_meta_atomically(
            data_dir,
            vault_bytes.as_deref().map(Vec::as_slice),
            meta_bytes.as_deref(),
            vault_bytes.is_some(),
        )?;
        if vault_bytes.is_some() {
            session.mark_vault_saved();
        }
        if meta_bytes.is_some() {
            session.mark_meta_saved();
        }
    }
    Ok(())
}

fn seed_orders_from_settings(
    session: &mut VaultSession,
    local_entry_order: Vec<String>,
    local_folder_order: BTreeMap<String, Vec<String>>,
    now: u64,
) {
    if session.sync_meta().entry_order.is_none() && !local_entry_order.is_empty() {
        let _ = session.set_entry_order(local_entry_order, now);
    }
    if session.sync_meta().folder_orders.is_empty() && !local_folder_order.is_empty() {
        for (parent, items) in local_folder_order {
            let _ = session.set_folder_order(parent, items, now);
        }
    }
}

fn unlock_with_password_internal(
    state: &AppState,
    password: Zeroizing<String>,
    enable_quick_unlock: Option<bool>,
    upgrade_dpapi_v2: bool,
) -> AppResult<VaultStatusDto> {
    if password.is_empty() {
        return Err(AppError::InvalidInput("主密码不能为空".to_owned()));
    }
    let _io_guard = state.lock_io();

    if !vault_exists(&state.data_dir) {
        return Err(AppError::VaultNotInitialized);
    }

    let (db, key_material) = load_encrypted_vault_with_key(&state.data_dir, &password)?;
    let existing_meta = load_or_migrate_sync_meta(&state.data_dir, key_material.master_key())?;
    let (device_id, local_entry_order, local_folder_order) = {
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        (
            settings.device_id.clone(),
            settings.entry_order.clone(),
            settings.folder_order.clone(),
        )
    };

    let now = now_unix();
    let mut session = VaultSession::open(db, existing_meta, device_id, now);
    seed_orders_from_settings(&mut session, local_entry_order, local_folder_order, now);
    if let Err(err) = persist_unlocked_session_dirty(&state.data_dir, &mut session, &key_material) {
        eprintln!(
            "FolioKey warning: failed to persist dirty session state during unlock: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
    }

    if matches!(enable_quick_unlock, Some(true)) {
        dpapi::save_quick_unlock_password(&state.data_dir, &password)?;
        let settings_snap = {
            let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            settings.quick_unlock_enabled = true;
            settings.clone()
        };
        save_settings(&state.data_dir, &settings_snap)?;
    } else if upgrade_dpapi_v2 {
        if let Ok(upgraded) = dpapi::protect_quick_unlock_password(&password) {
            if let Err(err) = dpapi::write_quick_unlock_bytes(&state.data_dir, &upgraded) {
                eprintln!(
                    "FolioKey warning: failed to upgrade quick unlock credential to v2: {}",
                    crate::sanitize_crash_text(&err.to_string())
                );
            }
        }
    }

    {
        let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        *guard = Some(UnlockedVault {
            session,
            key_material,
        });
    }
    state.touch_activity();

    build_vault_status(state)
}

fn unlock_vault_rebuild_sync_meta_internal(
    state: &AppState,
    password: Zeroizing<String>,
) -> AppResult<VaultStatusDto> {
    if password.is_empty() {
        return Err(AppError::InvalidInput("主密码不能为空".to_owned()));
    }
    let _io_guard = state.lock_io();

    if !vault_exists(&state.data_dir) {
        return Err(AppError::VaultNotInitialized);
    }

    // Verify master password FIRST; wrong password fails cleanly with zero disk modifications.
    let (db, key_material) = load_encrypted_vault_with_key(&state.data_dir, &password)?;

    // Archive unreadable sync_meta.enc (and legacy local_meta.dpapi if present) before rebuilding.
    archive_corrupt_sync_meta_files(&state.data_dir)?;

    let (device_id, local_entry_order, local_folder_order) = {
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        (
            settings.device_id.clone(),
            settings.entry_order.clone(),
            settings.folder_order.clone(),
        )
    };

    let now = now_unix();
    let mut session = VaultSession::open(db, None, device_id, now);
    seed_orders_from_settings(&mut session, local_entry_order, local_folder_order, now);

    // Always emit a fresh FKSM v2 sync_meta.enc (plus vault if deduplicated).
    let vault_bytes = if session.is_vault_dirty() {
        Some(encrypt_aegis_vault_with_key_material(
            session.db(),
            &key_material,
        )?)
    } else {
        None
    };
    let meta_bytes = encrypt_sync_meta(session.sync_meta(), key_material.master_key())?;
    commit_vault_and_meta_atomically(
        &state.data_dir,
        vault_bytes.as_deref().map(Vec::as_slice),
        Some(&meta_bytes),
        vault_bytes.is_some(),
    )?;
    if vault_bytes.is_some() {
        session.mark_vault_saved();
    }
    session.mark_meta_saved();

    {
        let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        *guard = Some(UnlockedVault {
            session,
            key_material,
        });
    }
    state.touch_activity();

    build_vault_status(state)
}

pub fn build_vault_status(state: &AppState) -> AppResult<VaultStatusDto> {
    let unlocked = state.is_unlocked()?;
    let status = if !vault_exists(&state.data_dir) {
        "uninitialized"
    } else if unlocked {
        "unlocked"
    } else {
        "locked"
    };

    let settings = state
        .settings
        .lock()
        .map_err(|_| AppError::StatePoisoned)?
        .clone();
    let quick_available =
        settings.quick_unlock_enabled && dpapi::has_quick_unlock_password(&state.data_dir);
    let shortcut_warning = state
        .shortcut_warning
        .lock()
        .map_err(|_| AppError::StatePoisoned)?
        .clone();

    Ok(VaultStatusDto {
        status: status.to_owned(),
        quick_unlock_enabled: settings.quick_unlock_enabled,
        quick_unlock_available: quick_available,
        auto_unlock_with_dpapi: settings.auto_unlock_with_dpapi,
        backup_count: count_backups(&state.data_dir),
        shortcut_warning,
    })
}

fn with_session_ref<F, R>(state: &AppState, touch: bool, f: F) -> AppResult<R>
where
    F: FnOnce(&VaultSession) -> AppResult<R>,
{
    let guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
    let vault = guard.as_ref().ok_or(AppError::VaultLocked)?;
    let out = f(&vault.session)?;
    if touch {
        state.touch_activity();
    }
    Ok(out)
}

#[tauri::command]
pub fn get_vault_status(state: State<'_, AppState>) -> AppResult<VaultStatusDto> {
    build_vault_status(&state)
}

#[tauri::command]
pub fn get_public_bootstrap_prefs(
    state: State<'_, AppState>,
) -> AppResult<PublicBootstrapPrefsDto> {
    let guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
    Ok(PublicBootstrapPrefsDto {
        theme_mode: guard.theme_mode.clone(),
        auto_check_updates: guard.auto_check_updates,
        last_update_check_ms: guard.last_update_check_ms,
    })
}

#[tauri::command]
pub async fn create_vault(
    app: AppHandle,
    password: String,
    enable_quick_unlock: bool,
) -> AppResult<VaultStatusDto> {
    let pass_guard = Zeroizing::new(password);
    validate_new_password(&pass_guard)?;
    run_blocking(move || {
        let state = app.state::<AppState>();
        let (device_id, shortcut_cfg) = {
            let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            (settings.device_id.clone(), settings.global_shortcut.clone())
        };
        let session = VaultSession::new_empty(device_id);
        let status = init_session_with_io_lock(&state, session, pass_guard, enable_quick_unlock)?;
        #[cfg(desktop)]
        crate::register_configured_global_shortcut(&app, &shortcut_cfg);
        build_vault_status(&state).or(Ok(status))
    })
    .await
}

#[tauri::command]
pub async fn init_vault_from_aegis(
    app: AppHandle,
    aegis_path: String,
    aegis_password: String,
    master_password: String,
    enable_quick_unlock: bool,
) -> AppResult<VaultStatusDto> {
    let aegis_pass = Zeroizing::new(aegis_password);
    let master_pass = Zeroizing::new(master_password);
    validate_new_password(&master_pass)?;

    run_blocking(move || {
        let state = app.state::<AppState>();
        if vault_exists(&state.data_dir) {
            return Err(AppError::VaultAlreadyExists);
        }
        let raw_bytes = read_validated_aegis_file(&aegis_path)?;
        let db = decrypt_aegis_vault(&raw_bytes, &*aegis_pass)?;
        let (device_id, shortcut_cfg) = {
            let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            (settings.device_id.clone(), settings.global_shortcut.clone())
        };
        let session = VaultSession::open(db, None, device_id, now_unix());
        let status = init_session_with_io_lock(&state, session, master_pass, enable_quick_unlock)?;
        #[cfg(desktop)]
        crate::register_configured_global_shortcut(&app, &shortcut_cfg);
        build_vault_status(&state).or(Ok(status))
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault(
    app: AppHandle,
    password: String,
    enable_quick_unlock: bool,
) -> AppResult<VaultStatusDto> {
    let pass_guard = Zeroizing::new(password);
    run_blocking(move || {
        let state = app.state::<AppState>();
        unlock_with_password_internal(
            &state,
            pass_guard,
            if enable_quick_unlock { Some(true) } else { None },
            false,
        )
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault_rebuild_sync_meta(
    app: AppHandle,
    password: String,
) -> AppResult<VaultStatusDto> {
    let pass_guard = Zeroizing::new(password);
    run_blocking(move || {
        let state = app.state::<AppState>();
        unlock_vault_rebuild_sync_meta_internal(&state, pass_guard)
    })
    .await
}

#[tauri::command]
pub async fn unlock_vault_with_dpapi(app: AppHandle) -> AppResult<VaultStatusDto> {
    run_blocking(move || {
        let state = app.state::<AppState>();
        if !vault_exists(&state.data_dir) {
            return Err(AppError::VaultNotInitialized);
        }
        let enabled = {
            let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            settings.quick_unlock_enabled
        };
        if !enabled {
            return Err(AppError::InvalidInput("未启用系统凭据快捷解锁".to_owned()));
        }
        let (password, needs_upgrade) = dpapi::load_quick_unlock_password(&state.data_dir)?;
        unlock_with_password_internal(&state, password, None, needs_upgrade)
    })
    .await
}

#[tauri::command]
pub fn set_shortcut_recording(state: State<'_, AppState>, recording: bool) -> AppResult<()> {
    state.set_shortcut_recording(recording);
    Ok(())
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> AppResult<VaultStatusDto> {
    let was_unlocked = state.lock_internal()?;
    if was_unlocked {
        let _ = app.emit("vault-locked", "manual");
    }
    build_vault_status(&state)
}

fn change_vault_password_with_hook<F>(
    state: &AppState,
    old_pass: Zeroizing<String>,
    new_pass: Zeroizing<String>,
    before_memory_commit: F,
) -> AppResult<VaultStatusDto>
where
    F: FnOnce(),
{
    let _io_guard = state.lock_io();

    let (db_clone, current_km, meta_clone, quick_enabled) = {
        let guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        let vault = guard.as_ref().ok_or(AppError::VaultLocked)?;
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        (
            vault.session.db().clone(),
            vault.key_material.clone(),
            vault.session.sync_meta().clone(),
            settings.quick_unlock_enabled,
        )
    };

    verify_password_against_key_material(&current_km, &*old_pass)
        .map_err(|_| AppError::InvalidInput("原主密码不正确".to_owned()))?;

    let new_km = create_vault_key_material(&*new_pass)?;
    let new_vault_bytes = encrypt_aegis_vault_with_key_material(&db_clone, &new_km)?;
    let new_meta_bytes = encrypt_sync_meta(&meta_clone, new_km.master_key())?;
    let dpapi_cipher = if quick_enabled {
        Some(dpapi::protect_quick_unlock_password(&new_pass)?)
    } else {
        None
    };

    if !state.is_unlocked()? {
        drop(new_km);
        return Err(AppError::VaultLocked);
    }

    commit_vault_and_meta_atomically(
        &state.data_dir,
        Some(&new_vault_bytes),
        Some(&new_meta_bytes),
        false,
    )?;

    before_memory_commit();

    let committed = {
        let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        if let Some(vault) = guard.as_mut() {
            vault.session.mark_vault_saved();
            vault.session.mark_meta_saved();
            vault.key_material = new_km;
            true
        } else {
            drop(new_km);
            false
        }
    };

    if let Err(err) = clear_vault_backups_and_write_baseline(&state.data_dir, &new_vault_bytes) {
        eprintln!(
            "FolioKey warning: failed to rotate backups after password change: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
    }

    if let Some(cipher) = dpapi_cipher {
        if let Err(err) = dpapi::write_quick_unlock_bytes(&state.data_dir, &cipher) {
            let _ = dpapi::clear_quick_unlock_password(&state.data_dir);
            let settings_snap = state.settings.lock().ok().map(|mut settings| {
                settings.quick_unlock_enabled = false;
                settings.auto_unlock_with_dpapi = false;
                settings.clone()
            });
            if let Some(snap) = settings_snap {
                let _ = save_settings(&state.data_dir, &snap);
            }
            if committed {
                state.touch_activity();
            }
            return Err(AppError::Dpapi(format!(
                "主密码已更新，但保存新的快捷解锁凭据失败，已自动禁用快捷解锁：{err}"
            )));
        }
    }

    if committed {
        state.touch_activity();
    }
    build_vault_status(state)
}

#[tauri::command]
pub async fn change_vault_password(
    app: AppHandle,
    old_password: String,
    new_password: String,
) -> AppResult<VaultStatusDto> {
    let old_pass = Zeroizing::new(old_password);
    let new_pass = Zeroizing::new(new_password);
    validate_new_password(&old_pass)?;
    validate_new_password(&new_pass)?;

    run_blocking(move || {
        let state = app.state::<AppState>();
        change_vault_password_with_hook(&state, old_pass, new_pass, || {})
    })
    .await
}

#[tauri::command]
pub fn get_workspace_snapshot(
    state: State<'_, AppState>,
    unix_ts: Option<u64>,
) -> AppResult<WorkspaceSnapshotDto> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    with_session_ref(&state, true, |session| {
        let entries = session.list_summaries();
        let otps = session.generate_all_otps(ts);
        let folder_tree = session.build_folder_tree_with_options(FolderTreeOptions {
            case_insensitive_merge: true,
        });
        Ok(WorkspaceSnapshotDto {
            entries,
            otps,
            folder_tree,
        })
    })
}

/// Refreshes live OTP codes without resetting the user inactivity auto-lock timer.
#[tauri::command]
pub fn refresh_otps(
    state: State<'_, AppState>,
    unix_ts: Option<u64>,
) -> AppResult<Vec<EntryOtpSnapshot>> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    with_session_ref(&state, false, |session| Ok(session.generate_all_otps(ts)))
}

#[tauri::command]
pub fn copy_otp_code(
    state: State<'_, AppState>,
    uuid: String,
    unix_ts: Option<u64>,
    use_next: Option<bool>,
) -> AppResult<CopyOtpResultDto> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let want_next = use_next.unwrap_or(false);

    let code: Zeroizing<String> = with_session_ref(&state, true, |session| {
        let entry = session.get_entry_detail(&uuid)?;
        let target_ts = if want_next {
            let kind = entry.entry_type.trim().to_ascii_lowercase();
            if kind != "totp" && kind != "steam" {
                return Err(AppError::InvalidInput(
                    "仅 TOTP / Steam 条目支持复制下一周期动态码".to_owned(),
                ));
            }
            let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
            if period == 0 {
                return Err(AppError::InvalidInput(
                    "TOTP 周期必须大于 0 秒".to_owned(),
                ));
            }
            ts.saturating_add(period)
        } else {
            ts
        };

        let output = generate_otp_for_entry(&entry, target_ts)?;
        let code = match output {
            OtpOutput::Totp(t) => t.code,
            OtpOutput::Hotp { code, .. } => code,
        };
        Ok(Zeroizing::new(code))
    })?;

    let clear_secs = {
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        settings.clipboard_clear_secs
    };

    state.clipboard.copy_sensitive_text(&code, clear_secs)?;
    Ok(CopyOtpResultDto {
        clear_after_secs: clear_secs,
    })
}

#[tauri::command]
pub fn get_entry_detail(state: State<'_, AppState>, uuid: String) -> AppResult<VaultEntry> {
    with_session_ref(&state, true, |session| Ok(session.get_entry_detail(&uuid)?))
}

#[tauri::command]
pub fn parse_otpauth_uri_cmd(state: State<'_, AppState>, uri: String) -> AppResult<VaultEntry> {
    if !state.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }
    let uri_guard = Zeroizing::new(uri);
    state.touch_activity();
    Ok(parse_otpauth_uri(&uri_guard)?)
}

#[tauri::command]
pub async fn upsert_entry_cmd(
    app: AppHandle,
    entry: VaultEntry,
    unix_ts: Option<u64>,
) -> AppResult<String> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let uuid = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        mutate_and_persist_off_lock(&state, |session| Ok(session.upsert_entry(entry, ts)?))
    })
    .await?;
    sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    Ok(uuid)
}

#[tauri::command]
pub async fn delete_entry_cmd(
    app: AppHandle,
    uuid: String,
    unix_ts: Option<u64>,
) -> AppResult<bool> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let io_guard = state.lock_io();
        let next_entry_order = mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
            let _ = session.delete_entry(&uuid, ts)?;
            Ok(session.get_entry_order())
        })?;

        // Mirror `core` single-source `entry_order` back to `settings.json` off the settings lock.
        let settings_to_save = state.settings.lock().ok().and_then(|mut settings| {
            if settings.entry_order != next_entry_order {
                settings.entry_order = next_entry_order;
                Some(settings.clone())
            } else {
                None
            }
        });
        if let Some(snap) = settings_to_save {
            if let Err(err) = save_settings(&state.data_dir, &snap) {
                eprintln!(
                    "FolioKey warning: failed to mirror entry_order after delete: {}",
                    crate::sanitize_crash_text(&err.to_string())
                );
            }
        }
        Ok(true)
    })
    .await?;
    sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    Ok(true)
}

#[tauri::command]
pub async fn advance_hotp_cmd(
    app: AppHandle,
    uuid: String,
    unix_ts: Option<u64>,
) -> AppResult<u64> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let next = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        mutate_and_persist_off_lock(&state, |session| {
            Ok(session.advance_hotp_counter(&uuid, ts)?)
        })
    })
    .await?;
    sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    Ok(next)
}

#[tauri::command]
pub async fn toggle_entry_favorite_cmd(
    app: AppHandle,
    uuid: String,
    unix_ts: Option<u64>,
) -> AppResult<bool> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let next_fav = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        mutate_and_persist_off_lock(&state, |session| {
            let mut entry = session.get_entry_detail(&uuid)?;
            let next_favorite = !entry.favorite;
            entry.favorite = next_favorite;
            let _ = session.upsert_entry(entry, ts)?;
            Ok(next_favorite)
        })
    })
    .await?;
    sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    Ok(next_fav)
}

#[tauri::command]
pub async fn update_entry_order(app: AppHandle, order: Vec<String>) -> AppResult<Vec<String>> {
    let app_for_task = app.clone();
    let (cleaned_order, meta_changed) = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let _io_guard = state.lock_io();

        let (mut tx_session, mk) = {
            let guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
            let vault = guard.as_ref().ok_or(AppError::VaultLocked)?;
            (
                vault.session.clone_for_tx(),
                vault.key_material.master_key().clone(),
            )
        };

        let existing_uuids: HashSet<String> = tx_session
            .db()
            .entries
            .iter()
            .map(|e| e.uuid.clone())
            .collect();
        let mut seen = HashSet::new();
        let cleaned: Vec<String> = order
            .into_iter()
            .filter(|uuid| existing_uuids.contains(uuid) && seen.insert(uuid.clone()))
            .collect();

        let now = now_unix();
        let changed = tx_session.set_entry_order(cleaned.clone(), now);
        let wrote_meta = if changed && tx_session.is_meta_dirty() {
            if !state.is_unlocked()? {
                return Err(AppError::VaultLocked);
            }
            write_sync_meta(&state.data_dir, tx_session.sync_meta(), &mk)?;
            tx_session.mark_meta_saved();
            let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(vault) = guard.as_mut() {
                vault.session = tx_session;
            } else {
                return Err(AppError::VaultLocked);
            }
            true
        } else {
            false
        };

        let settings_snap = {
            let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            settings.entry_order = cleaned.clone();
            settings.clone()
        };
        save_settings(&state.data_dir, &settings_snap)?;

        state.touch_activity();
        Ok((cleaned, wrote_meta))
    })
    .await?;

    if meta_changed {
        sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    }
    Ok(cleaned_order)
}

#[tauri::command]
pub fn export_entry_qr_matrix_cmd(
    state: State<'_, AppState>,
    uuid: String,
) -> AppResult<QrMatrixDto> {
    with_session_ref(&state, true, |session| {
        let entry = session.get_entry_detail(&uuid)?;
        build_entry_qr_matrix(&entry)
    })
}

#[tauri::command]
pub fn hide_main_window_cmd(app: AppHandle) -> AppResult<()> {
    if let Some(window) = app.get_webview_window("main") {
        window
            .hide()
            .map_err(|err| AppError::Io(format!("隐藏主窗口失败: {err}")))?;
    }
    Ok(())
}

#[tauri::command]
pub fn apply_window_theme_cmd(app: AppHandle, theme_mode: String) -> AppResult<bool> {
    let validated = validate_theme_mode(&theme_mode)?;
    if let Some(window) = app.get_webview_window("main") {
        Ok(crate::apply_windows_titlebar_theme(&window, &validated))
    } else {
        Ok(validated != "light")
    }
}

#[tauri::command]
pub async fn update_folder_order(
    app: AppHandle,
    parent_path: String,
    order: Vec<String>,
) -> AppResult<BTreeMap<String, Vec<String>>> {
    let app_for_task = app.clone();
    let (next_folder_order, meta_changed) = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let _io_guard = state.lock_io();

        let parent_norm = normalize_folder_path(&parent_path);
        let (mut tx_session, mk) = {
            let guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
            let vault = guard.as_ref().ok_or(AppError::VaultLocked)?;
            (
                vault.session.clone_for_tx(),
                vault.key_material.master_key().clone(),
            )
        };

        let tree = tx_session.build_folder_tree_with_options(FolderTreeOptions {
            case_insensitive_merge: true,
        });
        let (canon, direct_children_by_lower) = if parent_norm.is_empty() {
            let map: HashMap<String, String> = tree
                .roots
                .iter()
                .map(|n| (n.full_path.to_lowercase(), n.full_path.clone()))
                .collect();
            (String::new(), map)
        } else if let Some(node) = tree.find_node_case_insensitive(&parent_norm) {
            let map: HashMap<String, String> = node
                .children
                .iter()
                .map(|n| (n.full_path.to_lowercase(), n.full_path.clone()))
                .collect();
            (node.full_path.clone(), map)
        } else {
            (parent_norm, HashMap::new())
        };

        let mut seen = HashSet::new();
        let cleaned: Vec<String> = order
            .into_iter()
            .filter_map(|raw| {
                let norm = normalize_folder_path(&raw);
                if norm.is_empty() {
                    return None;
                }
                direct_children_by_lower
                    .get(&norm.to_lowercase())
                    .cloned()
            })
            .filter(|path| seen.insert(path.clone()))
            .collect();

        let now = now_unix();
        let changed = tx_session.set_folder_order(canon.clone(), cleaned.clone(), now);
        let wrote_meta = if changed && tx_session.is_meta_dirty() {
            if !state.is_unlocked()? {
                return Err(AppError::VaultLocked);
            }
            write_sync_meta(&state.data_dir, tx_session.sync_meta(), &mk)?;
            tx_session.mark_meta_saved();
            let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(vault) = guard.as_mut() {
                vault.session = tx_session;
            } else {
                return Err(AppError::VaultLocked);
            }
            true
        } else {
            false
        };

        let (next_folder_order, settings_snap) = {
            let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            if cleaned.is_empty() {
                settings.folder_order.remove(&canon);
            } else {
                settings.folder_order.insert(canon, cleaned);
            }
            let _ = sanitize_folder_order(&mut settings.folder_order);
            (settings.folder_order.clone(), settings.clone())
        };
        save_settings(&state.data_dir, &settings_snap)?;

        state.touch_activity();
        Ok((next_folder_order, wrote_meta))
    })
    .await?;

    if meta_changed {
        sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    }
    Ok(next_folder_order)
}

#[tauri::command]
pub async fn ensure_folder_cmd(
    app: AppHandle,
    path: String,
    unix_ts: Option<u64>,
) -> AppResult<String> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let uuid = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        mutate_and_persist_off_lock(&state, |session| Ok(session.ensure_group_path(&path, ts)?))
    })
    .await?;
    sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    Ok(uuid)
}

#[tauri::command]
pub async fn rename_folder_cmd(
    app: AppHandle,
    old_prefix: String,
    new_prefix: String,
    unix_ts: Option<u64>,
) -> AppResult<usize> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let count = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let io_guard = state.lock_io();
        let (count, mut next_folder_orders) =
            mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
                let renamed = session.rename_folder_prefix(&old_prefix, &new_prefix, ts)?;
                Ok((renamed, session.get_folder_orders()))
            })?;

        if count > 0 {
            let _ = sanitize_folder_order(&mut next_folder_orders);
            let settings_snap = state.settings.lock().ok().and_then(|mut settings| {
                if settings.folder_order != next_folder_orders {
                    settings.folder_order = next_folder_orders;
                    Some(settings.clone())
                } else {
                    None
                }
            });
            if let Some(snap) = settings_snap {
                if let Err(err) = save_settings(&state.data_dir, &snap) {
                    eprintln!(
                        "FolioKey warning: failed to mirror folder_order after rename: {}",
                        crate::sanitize_crash_text(&err.to_string())
                    );
                }
            }
        }
        Ok(count)
    })
    .await?;
    if count > 0 {
        sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    }
    Ok(count)
}

#[tauri::command]
pub async fn delete_folder_cmd(
    app: AppHandle,
    prefix: String,
    unix_ts: Option<u64>,
) -> AppResult<usize> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let app_for_task = app.clone();
    let count = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let io_guard = state.lock_io();
        let (count, mut next_folder_orders) =
            mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
                let deleted = session.delete_folder_prefix(&prefix, ts)?;
                Ok((deleted, session.get_folder_orders()))
            })?;

        if count > 0 {
            let _ = sanitize_folder_order(&mut next_folder_orders);
            let settings_snap = state.settings.lock().ok().and_then(|mut settings| {
                if settings.folder_order != next_folder_orders {
                    settings.folder_order = next_folder_orders;
                    Some(settings.clone())
                } else {
                    None
                }
            });
            if let Some(snap) = settings_snap {
                if let Err(err) = save_settings(&state.data_dir, &snap) {
                    eprintln!(
                        "FolioKey warning: failed to mirror folder_order after delete: {}",
                        crate::sanitize_crash_text(&err.to_string())
                    );
                }
            }
        }
        Ok(count)
    })
    .await?;
    if count > 0 {
        sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    }
    Ok(count)
}

#[tauri::command]
pub async fn probe_aegis_file(path: String) -> AppResult<ProbeAegisResultDto> {
    run_blocking(move || {
        let raw = read_validated_aegis_file(&path)?;
        let encrypted = is_encrypted_aegis_vault(&raw)?;
        let file_name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("aegis.json")
            .to_owned();
        Ok(ProbeAegisResultDto {
            encrypted,
            file_name,
        })
    })
    .await
}

#[tauri::command]
pub async fn import_aegis_file(
    app: AppHandle,
    path: String,
    password: String,
    policy: ImportConflictPolicy,
    unix_ts: Option<u64>,
) -> AppResult<ImportSummary> {
    let ts = unix_ts.unwrap_or_else(now_unix);
    let pass_guard = Zeroizing::new(password);
    let app_for_task = app.clone();
    let summary = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        let raw = read_validated_aegis_file(&path)?;
        let incoming: VaultDb = decrypt_aegis_vault(&raw, &*pass_guard)?;
        drop(pass_guard);

        let summary = mutate_and_persist_off_lock(&state, move |session| {
            Ok(session.merge_decrypted_vault_db(incoming, policy, ts)?)
        })?;
        Ok(summary)
    })
    .await?;

    if summary.added > 0 || summary.updated > 0 || summary.duplicated > 0 || summary.groups_added > 0
    {
        sync_server::schedule_vault_changed_notify(app.state::<AppState>().sync_handle());
    }
    Ok(summary)
}

#[tauri::command]
pub async fn export_aegis_file(
    app: AppHandle,
    path: String,
    password: String,
) -> AppResult<bool> {
    let pass_guard = Zeroizing::new(password);
    validate_new_password(&pass_guard)?;
    let trimmed = path.trim().to_owned();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput("请选择导出目标路径".to_owned()));
    }

    run_blocking(move || {
        let state = app.state::<AppState>();
        let mut db_clone = with_session_ref(&state, true, |session| Ok(session.db().clone()))?;
        let entry_order = {
            let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            settings.entry_order.clone()
        };
        sort_entries_by_order(&mut db_clone.entries, &entry_order);
        let bytes = encrypt_aegis_vault(&db_clone, &*pass_guard)?;
        storage::atomic_write(Path::new(&trimmed), &bytes)?;
        Ok(true)
    })
    .await
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> AppResult<AppSettings> {
    require_unlocked(&state)?;
    let guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
    Ok(guard.clone())
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    payload: UpdateSettingsPayload,
) -> AppResult<AppSettings> {
    let state = app.state::<AppState>();
    require_unlocked(&state)?;
    let _op_guard = state.settings_op_mutex.lock().await;
    require_unlocked(&state)?;

    let previous = {
        let guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        guard.clone()
    };

    let mut next = apply_settings_patch(&previous, &payload)?;

    // 1) Validate and apply global shortcut ONLY when `payload.global_shortcut` was explicitly
    //    provided and normalized value actually differs from `previous.global_shortcut`.
    let shortcut_changed =
        payload.global_shortcut.is_some() && previous.global_shortcut != next.global_shortcut;
    if shortcut_changed {
        let parsed_new_shortcut = if next.global_shortcut.is_empty() {
            None
        } else {
            Some(next.global_shortcut.parse::<Shortcut>().map_err(|err| {
                AppError::Shortcut(format!(
                    "全局快捷键 \"{}\" 格式无效: {err}",
                    next.global_shortcut
                ))
            })?)
        };

        if !crate::is_global_shortcut_ready(&app) {
            if parsed_new_shortcut.is_some() {
                return Err(AppError::Shortcut(
                    "全局快捷键插件未就绪，无法注册快捷键，请重启应用后重试".to_owned(),
                ));
            }
        } else {
            let gs = app.global_shortcut();
            let _ = gs.unregister_all();

            if let Some(parsed) = parsed_new_shortcut {
                if let Err(err) = gs.register(parsed) {
                    if !previous.global_shortcut.is_empty() {
                        if let Ok(prev_parsed) = previous.global_shortcut.parse::<Shortcut>() {
                            if let Err(rollback_err) = gs.register(prev_parsed) {
                                state.set_shortcut_warning(Some(format!(
                                    "新快捷键 \"{}\" 注册失败，且恢复原快捷键 \"{}\" 也失败: {rollback_err}",
                                    next.global_shortcut, previous.global_shortcut
                                )));
                            }
                        }
                    }
                    let msg = format!(
                        "全局快捷键 \"{}\" 注册失败（可能已被其他程序占用）: {err}",
                        next.global_shortcut
                    );
                    return Err(AppError::Shortcut(msg));
                }
            }
            state.set_shortcut_warning(None);
        }
    }

    let theme_changed = previous.theme_mode != next.theme_mode;
    let capture_changed = previous.prevent_screen_capture != next.prevent_screen_capture;
    let prev_quick_unlock = previous.quick_unlock_enabled;
    let explicit_quick_unlock = payload.quick_unlock_enabled;
    let autostart_changed =
        payload.launch_at_startup.is_some() && previous.launch_at_startup != next.launch_at_startup;
    let app_for_io = app.clone();

    // 2) Execute selective Windows autostart + DPAPI updates + order merges + save inside `io_mutex`.
    let saved_res = run_blocking(move || {
        let state = app_for_io.state::<AppState>();
        let _io_guard = state.lock_io();
        require_unlocked(&state)?;

        if autostart_changed {
            crate::autostart::set_autostart_enabled(next.launch_at_startup)?;
        }

        if next.quick_unlock_enabled
            && (!prev_quick_unlock
                || (explicit_quick_unlock == Some(true)
                    && !dpapi::has_quick_unlock_password(&state.data_dir)))
        {
            if !dpapi::has_quick_unlock_password(&state.data_dir) {
                return Err(AppError::InvalidInput(
                    "出于安全考虑，不在内存中保留主密码，请锁定后在解锁界面勾选启用快捷解锁"
                        .to_owned(),
                ));
            }
        } else if !next.quick_unlock_enabled && prev_quick_unlock {
            dpapi::clear_quick_unlock_password(&state.data_dir)?;
        }

        let merged = {
            let guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            next.entry_order = guard.entry_order.clone();
            next.folder_order = guard.folder_order.clone();
            next.last_update_check_ms = guard.last_update_check_ms;
            next
        };
        save_settings(&state.data_dir, &merged)?;
        {
            let mut guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            *guard = merged.clone();
        }
        state.touch_activity();
        Ok(merged)
    })
    .await;

    let saved = match saved_res {
        Ok(s) => s,
        Err(err) => {
            if shortcut_changed && crate::is_global_shortcut_ready(&app) {
                let gs = app.global_shortcut();
                let _ = gs.unregister_all();
                if !previous.global_shortcut.is_empty() {
                    if let Ok(prev_parsed) = previous.global_shortcut.parse::<Shortcut>() {
                        if let Err(rb_err) = gs.register(prev_parsed) {
                            state.set_shortcut_warning(Some(format!(
                                "设置保存失败，且恢复原快捷键 \"{}\" 也失败：{rb_err}",
                                previous.global_shortcut
                            )));
                        }
                    }
                }
            }
            return Err(err);
        }
    };

    if let Some(window) = app.get_webview_window("main") {
        if theme_changed {
            crate::apply_windows_titlebar_theme(&window, &saved.theme_mode);
        }
        if capture_changed {
            crate::apply_window_screen_capture_protection(&window, saved.prevent_screen_capture);
        }
    }

    Ok(saved)
}

#[tauri::command]
pub fn disable_quick_unlock(state: State<'_, AppState>) -> AppResult<VaultStatusDto> {
    require_unlocked(&state)?;
    let _io_guard = state.lock_io();
    dpapi::clear_quick_unlock_password(&state.data_dir)?;
    let settings_snap = {
        let mut guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        guard.quick_unlock_enabled = false;
        guard.auto_unlock_with_dpapi = false;
        guard.clone()
    };
    save_settings(&state.data_dir, &settings_snap)?;
    state.touch_activity();
    build_vault_status(&state)
}

#[tauri::command]
pub fn open_backup_dir(state: State<'_, AppState>) -> AppResult<()> {
    require_unlocked(&state)?;
    let dir = backups_dir_path(&state.data_dir);
    fs::create_dir_all(&dir)?;

    #[cfg(windows)]
    {
        let explorer = resolve_system_explorer_path()?;
        Command::new(explorer)
            .arg(&dir)
            .spawn()
            .map_err(|e| AppError::Io(format!("无法打开备份目录: {e}")))?;
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(&dir).spawn();
    }

    state.touch_activity();
    Ok(())
}

#[tauri::command]
pub fn record_user_activity(state: State<'_, AppState>) -> AppResult<()> {
    if state.is_unlocked()? {
        state.touch_activity();
    }
    Ok(())
}

#[tauri::command]
pub async fn get_sync_status_cmd(app: AppHandle) -> AppResult<SyncStatusDto> {
    let state = app.state::<AppState>();
    let handle = state.sync_handle();
    sync_server::get_sync_status(&handle).await
}

#[tauri::command]
pub async fn start_sync_server_cmd(app: AppHandle) -> AppResult<SyncStatusDto> {
    let state = app.state::<AppState>();
    if !state.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }
    let handle = state.sync_handle();
    let sink: Arc<dyn SyncEventSink> = Arc::new(TauriSyncEventSink::new(app.clone()));
    sync_server::start_sync_server(&handle, sink).await
}

#[tauri::command]
pub async fn stop_sync_server_cmd(app: AppHandle) -> AppResult<SyncStatusDto> {
    let state = app.state::<AppState>();
    let handle = state.sync_handle();
    let sink: Arc<dyn SyncEventSink> = Arc::new(TauriSyncEventSink::new(app.clone()));
    sync_server::stop_sync_server(&handle, sink).await
}

#[tauri::command]
pub async fn start_pairing_session_cmd(app: AppHandle) -> AppResult<PairingSessionDto> {
    let state = app.state::<AppState>();
    let handle = state.sync_handle();
    let sink: Arc<dyn SyncEventSink> = Arc::new(TauriSyncEventSink::new(app.clone()));
    let (dto, _token) = sync_server::start_pairing_session_with_options(&handle, sink, None, true)
        .await?;
    Ok(dto)
}

#[tauri::command]
pub async fn cancel_pairing_session_cmd(app: AppHandle) -> AppResult<()> {
    let state = app.state::<AppState>();
    let handle = state.sync_handle();
    let sink: Arc<dyn SyncEventSink> = Arc::new(TauriSyncEventSink::new(app.clone()));
    sync_server::cancel_pairing_session(&handle, sink).await
}

#[tauri::command]
pub fn copy_active_pairing_uri_cmd(state: State<'_, AppState>) -> AppResult<u64> {
    let uri = sync_server::build_active_pairing_uri(&state.sync_handle())?;
    let clear_secs = {
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        if settings.clipboard_clear_secs == 0 {
            30
        } else {
            settings.clipboard_clear_secs
        }
    };
    state.clipboard.copy_sensitive_text(&uri, clear_secs)?;
    state.touch_activity();
    Ok(clear_secs)
}

#[tauri::command]
pub async fn list_trusted_peers_cmd(app: AppHandle) -> AppResult<Vec<TrustedPeerDto>> {
    let app_for_task = app.clone();
    let mut dtos: Vec<TrustedPeerDto> = run_blocking(move || {
        let state = app_for_task.state::<AppState>();
        require_unlocked(&state)?;
        let _io_guard = state.lock_io();
        let peers = sync_peers::load_peers(&state.data_dir)?;
        let handle = state.sync_handle();
        sync_server::sync_peer_cache_from_disk(&handle, &peers);
        Ok(peers.iter().map(TrustedPeerDto::from).collect())
    })
    .await?;

    let handle = app.state::<AppState>().sync_handle();
    let online_ids = sync_server::online_peer_ids(&handle).await;
    for dto in &mut dtos {
        dto.online = online_ids.contains(&dto.peer_device_id);
    }
    Ok(dtos)
}

#[tauri::command]
pub async fn revoke_trusted_peer_cmd(
    app: AppHandle,
    peer_device_id: String,
) -> AppResult<Vec<TrustedPeerDto>> {
    let app_clone = app.clone();
    let peer_id_for_task = peer_device_id.clone();
    let mut remaining: Vec<TrustedPeerDto> = run_blocking(move || {
        let state = app_clone.state::<AppState>();
        require_unlocked(&state)?;
        let _io_guard = state.lock_io();
        let (_removed, peers) = sync_peers::remove_peer(&state.data_dir, &peer_id_for_task)?;
        let handle = state.sync_handle();
        sync_server::remove_peer_from_cache(&handle, &peer_id_for_task);
        state.touch_activity();
        Ok(peers.iter().map(TrustedPeerDto::from).collect())
    })
    .await?;

    let handle = app.state::<AppState>().sync_handle();
    let sink = TauriSyncEventSink::new(app.clone());
    sync_server::cancel_active_syncs_for_peer(&handle, &peer_device_id).await;
    sync_server::disconnect_online_peer(&handle, Some(&sink), &peer_device_id).await;
    let online_ids = sync_server::online_peer_ids(&handle).await;
    for dto in &mut remaining {
        dto.online = online_ids.contains(&dto.peer_device_id);
    }

    let _ = app.emit("sync-status-changed", ());
    Ok(remaining)
}

#[tauri::command]
pub async fn trigger_peer_sync_cmd(app: AppHandle, peer_device_id: String) -> AppResult<()> {
    let state = app.state::<AppState>();
    if !state.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }
    let handle = state.sync_handle();
    sync_server::trigger_peer_sync(&handle, &peer_device_id).await
}

#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> AppResult<UpdateCheckResultDto> {
    run_blocking(move || {
        let checked_at_ms = now_unix_ms();
        let result = updater::check_latest_release(checked_at_ms);

        if result.is_ok() {
            let state = app.state::<AppState>();
            let _io_guard = state.lock_io();
            let snap = state.settings.lock().ok().map(|mut guard| {
                guard.last_update_check_ms = checked_at_ms;
                guard.clone()
            });
            if let Some(s) = snap {
                let _ = save_settings(&state.data_dir, &s);
            }
        }

        result
    })
    .await
}

#[tauri::command]
pub fn open_allowed_url(state: State<'_, AppState>, url: String) -> AppResult<()> {
    updater::open_allowed_url(&url)?;
    if state.is_unlocked().unwrap_or(false) {
        state.touch_activity();
    }
    Ok(())
}

#[tauri::command]
pub fn get_crash_log_status(state: State<'_, AppState>) -> AppResult<CrashLogStatusDto> {
    let path = state.data_dir.join("crash.log");
    match fs::metadata(&path) {
        Ok(meta) if meta.is_file() => Ok(CrashLogStatusDto {
            exists: true,
            size_bytes: meta.len(),
        }),
        _ => Ok(CrashLogStatusDto {
            exists: false,
            size_bytes: 0,
        }),
    }
}

#[tauri::command]
pub fn open_crash_log_dir(state: State<'_, AppState>) -> AppResult<()> {
    require_unlocked(&state)?;
    fs::create_dir_all(&state.data_dir)?;
    let crash_path = state.data_dir.join("crash.log");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let explorer = resolve_system_explorer_path()?;
        let path_str = crash_path.to_string_lossy();
        let spawned = if crash_path.is_file() && !path_str.contains('"') {
            Command::new(explorer)
                .raw_arg(format!("/select,\"{}\"", path_str))
                .spawn()
        } else {
            Command::new(explorer).arg(&state.data_dir).spawn()
        };
        spawned.map_err(|e| AppError::Io(format!("无法打开日志目录: {e}")))?;
    }
    #[cfg(not(windows))]
    {
        let _ = crash_path;
        let _ = Command::new("xdg-open").arg(&state.data_dir).spawn();
    }

    state.touch_activity();
    Ok(())
}

#[tauri::command]
pub fn clear_crash_log(state: State<'_, AppState>) -> AppResult<CrashLogStatusDto> {
    require_unlocked(&state)?;
    let _io_guard = state.lock_io();
    let _crash_guard = match crate::CRASH_LOG_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let path = state.data_dir.join("crash.log");
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    state.touch_activity();
    Ok(CrashLogStatusDto {
        exists: false,
        size_bytes: 0,
    })
}

/// Shows, unminimizes, and focuses the main window (used by tray, single-instance, and hotkey).
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let prevent = app
            .try_state::<AppState>()
            .and_then(|s| s.settings.lock().ok().map(|g| g.prevent_screen_capture))
            .unwrap_or(true);
        crate::apply_window_screen_capture_protection(&window, prevent);
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Toggles visibility of the main window when the global shortcut is triggered.
pub fn toggle_main_window(app: &AppHandle) {
    if app
        .try_state::<AppState>()
        .is_some_and(|s| s.is_shortcut_recording())
    {
        return;
    }
    if let Some(window) = app.get_webview_window("main") {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_minimized = window.is_minimized().unwrap_or(false);
        let is_focused = window.is_focused().unwrap_or(false);
        if is_visible && !is_minimized && is_focused {
            let _ = window.hide();
        } else {
            let prevent = app
                .try_state::<AppState>()
                .and_then(|s| s.settings.lock().ok().map(|g| g.prevent_screen_capture))
                .unwrap_or(true);
            crate::apply_window_screen_capture_protection(&window, prevent);
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use foliokey_core::{OtpInfo, OtpSecret};
    use std::collections::BTreeMap;

    fn make_test_entry(uuid: &str, entry_type: &str, period: Option<u64>, counter: Option<u64>) -> VaultEntry {
        VaultEntry {
            entry_type: entry_type.to_owned(),
            uuid: uuid.to_owned(),
            name: format!("user-{uuid}"),
            issuer: "Issuer".to_owned(),
            note: String::new(),
            favorite: false,
            icon: None,
            icon_mime: None,
            info: OtpInfo {
                secret: OtpSecret::new("JBSWY3DPEHPK3PXP"),
                algo: "SHA1".to_owned(),
                digits: if entry_type == "steam" { 5 } else { 6 },
                period,
                counter,
                pin: None,
                extra: BTreeMap::new(),
            },
            groups: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn generate_desktop_otps_produces_next_code_for_totp_and_steam_not_hotp() -> AppResult<()> {
        let mut db = VaultDb::new_empty();
        let totp_entry = make_test_entry("u-totp", "totp", Some(30), None);
        let steam_entry = make_test_entry("u-steam", "steam", Some(30), None);
        let hotp_entry = make_test_entry("u-hotp", "hotp", None, Some(1));
        db.entries.push(totp_entry.clone());
        db.entries.push(steam_entry.clone());
        db.entries.push(hotp_entry);

        let session = VaultSession::open(db, None, "test-dev", 1_700_000_000);
        let ts = 1_700_000_010u64;
        let snaps = session.generate_all_otps(ts);
        assert_eq!(snaps.len(), 3);

        let expected_totp_next = match generate_otp_for_entry(&totp_entry, ts + 30)? {
            OtpOutput::Totp(t) => t.code,
            OtpOutput::Hotp { .. } => return Err(AppError::InvalidInput("unexpected hotp".to_owned())),
        };
        let expected_steam_next = match generate_otp_for_entry(&steam_entry, ts + 30)? {
            OtpOutput::Totp(t) => t.code,
            OtpOutput::Hotp { .. } => return Err(AppError::InvalidInput("unexpected hotp".to_owned())),
        };

        assert_eq!(snaps[0].uuid, "u-totp");
        assert_eq!(snaps[0].next_code.as_deref(), Some(expected_totp_next.as_str()));
        assert_eq!(snaps[1].uuid, "u-steam");
        assert_eq!(snaps[1].next_code.as_deref(), Some(expected_steam_next.as_str()));
        assert_eq!(snaps[2].uuid, "u-hotp");
        assert_eq!(snaps[2].next_code, None);
        Ok(())
    }

    #[test]
    fn build_qr_matrix_encodes_totp_and_rejects_nonstandard() -> AppResult<()> {
        let totp_entry = make_test_entry("u-qr", "totp", Some(30), None);
        let matrix = build_entry_qr_matrix(&totp_entry)?;
        assert!(matrix.size >= 21);
        assert_eq!(matrix.modules.len(), (matrix.size as usize) * (matrix.size as usize));
        assert!(matrix.modules.iter().all(|&m| m == 0 || m == 1));

        let motp_entry = make_test_entry("u-motp", "motp", Some(30), None);
        assert!(build_entry_qr_matrix(&motp_entry).is_err());
        Ok(())
    }

    #[test]
    fn sort_entries_by_order_is_stable_and_preserves_unlisted() {
        let mut entries = vec![
            make_test_entry("a", "totp", Some(30), None),
            make_test_entry("b", "totp", Some(30), None),
            make_test_entry("c", "totp", Some(30), None),
            make_test_entry("d", "totp", Some(30), None),
        ];
        let order = vec!["c".to_owned(), "missing".to_owned(), "a".to_owned()];
        sort_entries_by_order(&mut entries, &order);
        let uuids: Vec<&str> = entries.iter().map(|e| e.uuid.as_str()).collect();
        assert_eq!(uuids, vec!["c", "a", "b", "d"]);
    }

    #[test]
    fn update_settings_payload_partial_patch_preserves_other_fields_and_orders() -> AppResult<()> {
        let mut prev = AppSettings {
            quick_unlock_enabled: true,
            auto_unlock_with_dpapi: true,
            auto_lock_minutes: 15,
            global_shortcut: "Alt+Shift+F".to_owned(),
            grid_columns: "2".to_owned(),
            theme_mode: "dark".to_owned(),
            entry_order: vec!["e-1".to_owned(), "e-2".to_owned()],
            ..Default::default()
        };
        prev.folder_order
            .insert("".to_owned(), vec!["工作".to_owned(), "个人".to_owned()]);

        let single_patch: UpdateSettingsPayload = serde_json::from_str(r#"{"grid_columns":"3"}"#)?;
        let merged = apply_settings_patch(&prev, &single_patch)?;
        assert_eq!(merged.grid_columns, "3");
        assert!(merged.quick_unlock_enabled);
        assert!(merged.auto_unlock_with_dpapi);
        assert_eq!(merged.auto_lock_minutes, 15);
        assert_eq!(merged.global_shortcut, "Alt+Shift+F");
        assert_eq!(merged.theme_mode, "dark");
        assert_eq!(merged.entry_order, prev.entry_order);
        assert_eq!(merged.folder_order, prev.folder_order);

        // Explicit `Some("")` clears shortcut while `Some(false)` on quick_unlock clears auto_unlock.
        let disable_patch: UpdateSettingsPayload = serde_json::from_str(
            r#"{"global_shortcut":"   ","quick_unlock_enabled":false}"#,
        )?;
        let merged2 = apply_settings_patch(&prev, &disable_patch)?;
        assert_eq!(merged2.global_shortcut, "");
        assert!(!merged2.quick_unlock_enabled);
        assert!(!merged2.auto_unlock_with_dpapi);
        Ok(())
    }

    #[test]
    fn copy_otp_result_dto_omits_plaintext_code() -> AppResult<()> {
        let dto = CopyOtpResultDto {
            clear_after_secs: 15,
        };
        let json = serde_json::to_string(&dto)?;
        assert!(!json.contains("code"));
        assert!(json.contains("clear_after_secs"));
        Ok(())
    }

    #[test]
    fn require_unlocked_rejects_locked_state() {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_lock_gate_{}", uuid::Uuid::new_v4()));
        let state = AppState::new(temp_dir, AppSettings::default());
        assert!(matches!(require_unlocked(&state), Err(AppError::VaultLocked)));
    }

    #[cfg(windows)]
    #[test]
    fn change_vault_password_concurrent_lock_leaves_unlocked_none() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_rekey_lock_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let state = AppState::new(temp_dir.clone(), AppSettings::default());
        let old_pass = Zeroizing::new("OldPass!123".to_owned());
        let new_pass = Zeroizing::new("NewPass!456".to_owned());

        let mut db = VaultDb::new_empty();
        db.entries
            .push(make_test_entry("u-1", "totp", Some(30), None));
        let session = VaultSession::open(db, None, "dev-rekey", 1_700_000_000);
        let _ = init_session_with_io_lock(&state, session, old_pass.clone(), false)?;
        let prev_activity = 100u64;
        state
            .last_activity_unix
            .store(prev_activity, std::sync::atomic::Ordering::SeqCst);

        let status = change_vault_password_with_hook(&state, old_pass, new_pass.clone(), || {
            let _ = state.lock_internal();
        })?;
        assert_eq!(status.status, "locked");
        assert!(!state.is_unlocked()?);
        assert_eq!(
            state
                .last_activity_unix
                .load(std::sync::atomic::Ordering::SeqCst),
            prev_activity
        );

        let unlocked = unlock_with_password_internal(&state, new_pass, None, false)?;
        assert_eq!(unlocked.status, "unlocked");

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn poisoned_unlocked_mutex_still_zeroizes_on_lock_internal() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_poison_lock_{}", uuid::Uuid::new_v4()));
        let state = AppState::new(temp_dir, AppSettings::default());
        let km = create_vault_key_material("PoisonTest!1")?;
        let session = VaultSession::new_empty("dev-poison");
        {
            let mut guard = state.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
            *guard = Some(UnlockedVault {
                session,
                key_material: km,
            });
        }

        let unlocked_arc = Arc::clone(&state.unlocked);
        let handle = std::thread::spawn(move || {
            let _guard = unlocked_arc.lock();
            panic!("intentional test panic to poison mutex");
        });
        assert!(handle.join().is_err());

        assert!(state.lock_internal()?);
        let recovered = state.unlocked.lock().unwrap_or_else(|p| p.into_inner());
        assert!(recovered.is_none());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn unlock_vault_rebuild_sync_meta_wrong_password_preserves_and_right_password_recovers(
    ) -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_rescue_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let state = AppState::new(temp_dir.clone(), AppSettings::default());
        let pass = Zeroizing::new("RescuePass!123".to_owned());

        let mut db = VaultDb::new_empty();
        db.entries
            .push(make_test_entry("u-rescue", "totp", Some(30), None));
        let session = VaultSession::open(db, None, "dev-rescue", 1_700_000_000);
        let _ = init_session_with_io_lock(&state, session, pass.clone(), false)?;
        let _ = state.lock_internal()?;

        let meta_path = storage::sync_meta_file_path(&temp_dir);
        fs::write(&meta_path, b"corrupted-sync-meta-bytes")?;

        let normal_err = unlock_with_password_internal(&state, pass.clone(), None, false);
        assert!(matches!(normal_err, Err(AppError::SyncMetaCorrupted(_))));

        let wrong_res = unlock_vault_rebuild_sync_meta_internal(
            &state,
            Zeroizing::new("WrongPass!".to_owned()),
        );
        assert!(matches!(
            wrong_res,
            Err(AppError::Core(foliokey_core::CoreError::InvalidPassword))
        ));
        assert!(meta_path.is_file());
        assert_eq!(fs::read(&meta_path)?, b"corrupted-sync-meta-bytes");

        let recovered = unlock_vault_rebuild_sync_meta_internal(&state, pass.clone())?;
        assert_eq!(recovered.status, "unlocked");
        let archived_count = fs::read_dir(&temp_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("sync_meta.enc.corrupt.")
            })
            .count();
        assert_eq!(archived_count, 1);

        let new_meta_bytes = fs::read(&meta_path)?;
        assert_eq!(
            foliokey_core::sync_meta_cipher_version(&new_meta_bytes),
            Some(foliokey_core::SYNC_META_CIPHER_VERSION_V2)
        );

        let _ = state.lock_internal()?;
        let relogin = unlock_with_password_internal(&state, pass, None, false)?;
        assert_eq!(relogin.status, "unlocked");

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
