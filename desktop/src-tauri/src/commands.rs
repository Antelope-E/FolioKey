use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use foliokey_core::{
    decrypt_aegis_vault, encrypt_aegis_vault, export_otpauth_uri, generate_otp_for_entry,
    is_encrypted_aegis_vault, parse_otpauth_uri, EntryOtpSnapshot, EntrySummary, FolderTree,
    FolderTreeOptions, ImportConflictPolicy, ImportSummary, OtpOutput, SyncMeta, VaultDb,
    VaultEntry, VaultSession, DEFAULT_TOTP_PERIOD,
};
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut};
use zeroize::Zeroizing;

use crate::dpapi;
use crate::error::{AppError, AppResult};
use crate::state::{now_unix, AppState};
use crate::storage::{
    self, backups_dir_path, clamp_clipboard_clear_secs, clamp_next_otp_threshold, count_backups,
    load_sync_meta_if_present, load_vault_db, normalize_folder_path, sanitize_folder_order,
    sanitize_sync_device_name, save_settings, sync_meta_file_path, validate_card_density,
    validate_grid_columns, validate_next_otp_mode, validate_sort_mode, validate_sync_port,
    validate_theme_mode, vault_exists, write_encrypted_vault, write_sync_meta, AppSettings,
};
use crate::sync_peers::{self, TrustedPeerDto};
use crate::sync_server::{
    self, PairingSessionDto, SyncEventSink, SyncStatusDto, TauriSyncEventSink,
};
use crate::updater::{self, UpdateCheckResultDto};

const MAX_IMPORT_FILE_BYTES: u64 = 50 * 1024 * 1024;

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
    pub code: String,
    pub clear_after_secs: u64,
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

fn read_validated_aegis_file(path: &str) -> AppResult<Vec<u8>> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(
            "请选择有效的 Aegis JSON 文件".to_owned(),
        ));
    }
    let meta = fs::metadata(trimmed)?;
    if !meta.is_file() {
        return Err(AppError::InvalidInput("目标路径不是有效文件".to_owned()));
    }
    if meta.len() > MAX_IMPORT_FILE_BYTES {
        return Err(AppError::InvalidInput(
            "文件体积超过 50 MiB 安全上限，已拒绝读取".to_owned(),
        ));
    }
    Ok(fs::read(trimmed)?)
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

/// Persists dirty vault and/or sync metadata off the `session` lock using a caller-held `io_mutex` guard.
///
/// Lock order: `io_mutex` (held by caller) -> `session` -> `active_password`.
fn mutate_and_persist_with_io_guard<F, R>(
    state: &AppState,
    _io_guard: &std::sync::MutexGuard<'_, ()>,
    f: F,
) -> AppResult<R>
where
    F: FnOnce(&mut VaultSession) -> AppResult<R>,
{

    let (result, vault_snapshot, meta_snapshot) = {
        let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
        let session = sess_guard.as_mut().ok_or(AppError::VaultLocked)?;
        let out = f(session)?;

        let vault_snap = if session.is_vault_dirty() {
            let pass_guard = state
                .active_password
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            let pass = pass_guard.as_ref().ok_or(AppError::VaultLocked)?;
            Some((session.db().clone(), Zeroizing::new(pass.as_str().to_owned())))
        } else {
            None
        };

        let meta_snap = if session.is_meta_dirty() {
            Some(session.sync_meta().clone())
        } else {
            None
        };

        (out, vault_snap, meta_snap)
    };

    let mut wrote_vault = false;
    if let Some((db, pass)) = vault_snapshot {
        let vault_bytes = encrypt_aegis_vault(&db, &*pass)?;
        write_encrypted_vault(&state.data_dir, &vault_bytes)?;
        wrote_vault = true;
    }

    let mut wrote_meta = false;
    if let Some(meta) = meta_snapshot {
        write_sync_meta(&state.data_dir, &meta)?;
        wrote_meta = true;
    }

    if wrote_vault || wrote_meta {
        let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
        if let Some(session) = sess_guard.as_mut() {
            if wrote_vault {
                session.mark_vault_saved();
            }
            if wrote_meta {
                session.mark_meta_saved();
            }
        }
    }

    state.touch_activity();
    Ok(result)
}

fn mutate_and_persist_off_lock<F, R>(state: &AppState, f: F) -> AppResult<R>
where
    F: FnOnce(&mut VaultSession) -> AppResult<R>,
{
    let io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
    mutate_and_persist_with_io_guard(state, &io_guard, f)
}

fn init_session_with_io_lock(
    state: &AppState,
    mut session: VaultSession,
    password: Zeroizing<String>,
    enable_quick_unlock: bool,
) -> AppResult<VaultStatusDto> {
    let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
    if vault_exists(&state.data_dir) {
        return Err(AppError::VaultAlreadyExists);
    }

    let vault_bytes = encrypt_aegis_vault(session.db(), &*password)?;
    let dpapi_cipher = if enable_quick_unlock {
        Some(dpapi::protect_bytes(password.as_bytes())?)
    } else {
        None
    };

    write_encrypted_vault(&state.data_dir, &vault_bytes)?;
    session.mark_vault_saved();

    if let Err(err) = write_sync_meta(&state.data_dir, session.sync_meta()) {
        eprintln!("FolioKey warning: failed to write initial sync_meta.enc: {err}");
    } else {
        session.mark_meta_saved();
    }

    let mut dpapi_enabled = false;
    if let Some(cipher) = dpapi_cipher {
        dpapi::write_quick_unlock_bytes(&state.data_dir, &cipher)?;
        dpapi_enabled = true;
    }

    {
        let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
        *sess_guard = Some(session);
    }
    {
        let mut pass_guard = state
            .active_password
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        *pass_guard = Some(password);
    }
    {
        let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        settings.quick_unlock_enabled = dpapi_enabled;
        save_settings(&state.data_dir, &settings)?;
    }

    state.touch_activity();
    build_vault_status(state)
}

fn unlock_with_password_internal(
    state: &AppState,
    password: Zeroizing<String>,
    enable_quick_unlock: Option<bool>,
) -> AppResult<VaultStatusDto> {
    let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;

    if !vault_exists(&state.data_dir) {
        return Err(AppError::VaultNotInitialized);
    }

    let db = load_vault_db(&state.data_dir, &password)?;
    let existing_meta = load_sync_meta_if_present(&state.data_dir);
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
    if session.sync_meta().entry_order.is_none() && !local_entry_order.is_empty() {
        let _ = session.set_entry_order(local_entry_order, now);
    }
    if session.sync_meta().folder_orders.is_empty() && !local_folder_order.is_empty() {
        for (parent, items) in local_folder_order {
            let _ = session.set_folder_order(parent, items, now);
        }
    }
    if session.is_meta_dirty() {
        match write_sync_meta(&state.data_dir, session.sync_meta()) {
            Ok(()) => session.mark_meta_saved(),
            Err(err) => {
                // Non-fatal: failing to persist bootstrapped sidecar metadata must never lock out the vault.
                eprintln!(
                    "FolioKey warning: failed to persist bootstrapped sync_meta.enc during unlock: {err}"
                );
            }
        }
    }

    if matches!(enable_quick_unlock, Some(true)) {
        dpapi::save_quick_unlock_password(&state.data_dir, &password)?;
        let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        settings.quick_unlock_enabled = true;
        save_settings(&state.data_dir, &settings)?;
    }

    {
        let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
        *sess_guard = Some(session);
    }
    {
        let mut pass_guard = state
            .active_password
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        *pass_guard = Some(password);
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
    let sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
    let session = sess_guard.as_ref().ok_or(AppError::VaultLocked)?;
    let out = f(session)?;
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
        )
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
            return Err(AppError::InvalidInput("未启用 DPAPI 快捷解锁".to_owned()));
        }
        let password = dpapi::load_quick_unlock_password(&state.data_dir)?;
        unlock_with_password_internal(&state, password, None)
    })
    .await
}

#[tauri::command]
pub fn lock_vault(app: AppHandle, state: State<'_, AppState>) -> AppResult<VaultStatusDto> {
    let was_unlocked = state.lock_internal()?;
    if was_unlocked {
        let _ = app.emit("vault-locked", "manual");
    }
    build_vault_status(&state)
}

#[tauri::command]
pub async fn change_vault_password(
    app: AppHandle,
    old_password: String,
    new_password: String,
) -> AppResult<VaultStatusDto> {
    let old_pass = Zeroizing::new(old_password);
    let new_pass = Zeroizing::new(new_password);
    validate_new_password(&new_pass)?;

    run_blocking(move || {
        let state = app.state::<AppState>();
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;

        let (db_clone, meta_to_write, quick_enabled) = {
            let sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            let session = sess_guard.as_ref().ok_or(AppError::VaultLocked)?;

            let active_guard = state
                .active_password
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            let current = active_guard.as_ref().ok_or(AppError::VaultLocked)?;
            if current.as_str() != old_pass.as_str() {
                return Err(AppError::InvalidInput("原主密码不正确".to_owned()));
            }

            let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            let meta_snap: Option<SyncMeta> =
                if session.is_meta_dirty() || !sync_meta_file_path(&state.data_dir).is_file() {
                    Some(session.sync_meta().clone())
                } else {
                    None
                };

            (session.db().clone(), meta_snap, settings.quick_unlock_enabled)
        };

        // Pre-encrypt vault and pre-protect DPAPI ciphertext before writing anything to disk.
        let vault_bytes = encrypt_aegis_vault(&db_clone, &*new_pass)?;
        let dpapi_cipher = if quick_enabled {
            Some(dpapi::protect_bytes(new_pass.as_bytes())?)
        } else {
            None
        };

        // Commit vault.aegis.json atomically and immediately synchronize in-memory active password.
        write_encrypted_vault(&state.data_dir, &vault_bytes)?;
        {
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(session) = sess_guard.as_mut() {
                session.mark_vault_saved();
            }
            let mut active_guard = state
                .active_password
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            *active_guard = Some(new_pass);
        }

        if let Some(meta) = meta_to_write {
            match write_sync_meta(&state.data_dir, &meta) {
                Ok(()) => {
                    let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
                    if let Some(session) = sess_guard.as_mut() {
                        session.mark_meta_saved();
                    }
                }
                Err(err) => {
                    eprintln!(
                        "FolioKey warning: failed to update sync_meta.enc after password change: {err}"
                    );
                }
            }
        }

        // Persist updated DPAPI quick-unlock credential; on failure, disable quick unlock cleanly
        // so stale old-password DPAPI data never remains on disk.
        if let Some(cipher) = dpapi_cipher {
            if let Err(err) = dpapi::write_quick_unlock_bytes(&state.data_dir, &cipher) {
                let _ = dpapi::clear_quick_unlock_password(&state.data_dir);
                if let Ok(mut settings) = state.settings.lock() {
                    settings.quick_unlock_enabled = false;
                    settings.auto_unlock_with_dpapi = false;
                    let _ = save_settings(&state.data_dir, &settings);
                }
                state.touch_activity();
                return Err(AppError::Dpapi(format!(
                    "主密码已更新，但写入新的 DPAPI 快捷凭据失败，已自动禁用快捷解锁: {err}"
                )));
            }
        }

        state.touch_activity();
        build_vault_status(&state)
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

    let code = with_session_ref(&state, true, |session| {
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
        Ok(code)
    })?;

    let clear_secs = {
        let settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        settings.clipboard_clear_secs
    };

    state.clipboard.copy_sensitive_text(&code, clear_secs)?;
    Ok(CopyOtpResultDto {
        code,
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
        let io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let next_entry_order = mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
            let _ = session.delete_entry(&uuid, ts)?;
            Ok(session.get_entry_order())
        })?;

        // Mirror `core` single-source `entry_order` back to `settings.json` while holding `io_mutex`.
        if let Ok(mut settings) = state.settings.lock() {
            if settings.entry_order != next_entry_order {
                settings.entry_order = next_entry_order;
                if let Err(err) = save_settings(&state.data_dir, &settings) {
                    eprintln!(
                        "FolioKey warning: failed to mirror entry_order after delete: {err}"
                    );
                }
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
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;

        let (cleaned_order, meta_snapshot) = {
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            let session = sess_guard.as_mut().ok_or(AppError::VaultLocked)?;
            let existing_uuids: HashSet<String> =
                session.db().entries.iter().map(|e| e.uuid.clone()).collect();

            let mut seen = HashSet::new();
            let cleaned: Vec<String> = order
                .into_iter()
                .filter(|uuid| existing_uuids.contains(uuid) && seen.insert(uuid.clone()))
                .collect();

            let now = now_unix();
            let changed = session.set_entry_order(cleaned.clone(), now);
            let meta_snap = if changed && session.is_meta_dirty() {
                Some(session.sync_meta().clone())
            } else {
                None
            };
            (cleaned, meta_snap)
        };

        let mut wrote_meta = false;
        if let Some(meta) = meta_snapshot {
            write_sync_meta(&state.data_dir, &meta)?;
            wrote_meta = true;
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(session) = sess_guard.as_mut() {
                session.mark_meta_saved();
            }
        }

        {
            let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            settings.entry_order = cleaned_order.clone();
            save_settings(&state.data_dir, &settings)?;
        }

        state.touch_activity();
        Ok((cleaned_order, wrote_meta))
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
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;

        let parent_norm = normalize_folder_path(&parent_path);
        let (canonical_parent, cleaned_children, meta_snapshot) = {
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            let session = sess_guard.as_mut().ok_or(AppError::VaultLocked)?;
            let tree = session.build_folder_tree_with_options(FolderTreeOptions {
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
            let changed = session.set_folder_order(canon.clone(), cleaned.clone(), now);
            let meta_snap = if changed && session.is_meta_dirty() {
                Some(session.sync_meta().clone())
            } else {
                None
            };
            (canon, cleaned, meta_snap)
        };

        let mut wrote_meta = false;
        if let Some(meta) = meta_snapshot {
            write_sync_meta(&state.data_dir, &meta)?;
            wrote_meta = true;
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(session) = sess_guard.as_mut() {
                session.mark_meta_saved();
            }
        }

        let next_folder_order = {
            let mut settings = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
            if cleaned_children.is_empty() {
                settings.folder_order.remove(&canonical_parent);
            } else {
                settings
                    .folder_order
                    .insert(canonical_parent, cleaned_children);
            }
            let _ = sanitize_folder_order(&mut settings.folder_order);
            save_settings(&state.data_dir, &settings)?;
            settings.folder_order.clone()
        };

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
        let io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let (count, mut next_folder_orders) =
            mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
                let renamed = session.rename_folder_prefix(&old_prefix, &new_prefix, ts)?;
                Ok((renamed, session.get_folder_orders()))
            })?;

        if count > 0 {
            let _ = sanitize_folder_order(&mut next_folder_orders);
            if let Ok(mut settings) = state.settings.lock() {
                if settings.folder_order != next_folder_orders {
                    settings.folder_order = next_folder_orders;
                    if let Err(err) = save_settings(&state.data_dir, &settings) {
                        eprintln!(
                            "FolioKey warning: failed to mirror folder_order after rename: {err}"
                        );
                    }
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
        let io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let (count, mut next_folder_orders) =
            mutate_and_persist_with_io_guard(&state, &io_guard, |session| {
                let deleted = session.delete_folder_prefix(&prefix, ts)?;
                Ok((deleted, session.get_folder_orders()))
            })?;

        if count > 0 {
            let _ = sanitize_folder_order(&mut next_folder_orders);
            if let Ok(mut settings) = state.settings.lock() {
                if settings.folder_order != next_folder_orders {
                    settings.folder_order = next_folder_orders;
                    if let Err(err) = save_settings(&state.data_dir, &settings) {
                        eprintln!(
                            "FolioKey warning: failed to mirror folder_order after delete: {err}"
                        );
                    }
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

        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let (summary, vault_snapshot, meta_snapshot) = {
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            let session = sess_guard.as_mut().ok_or(AppError::VaultLocked)?;
            let incoming_bytes = serde_json::to_vec(&foliokey_core::AegisVaultFile {
                version: foliokey_core::AEGIS_VAULT_VERSION,
                header: foliokey_core::VaultHeader {
                    slots: None,
                    params: None,
                    extra: Default::default(),
                },
                db: foliokey_core::VaultDbField::Plaintext(incoming),
                extra: Default::default(),
            })?;
            let summary = session.import_aegis_vault(&incoming_bytes, "", policy, ts)?;

            let vault_snap = if session.is_vault_dirty() {
                let pass_guard = state
                    .active_password
                    .lock()
                    .map_err(|_| AppError::StatePoisoned)?;
                let pass = pass_guard.as_ref().ok_or(AppError::VaultLocked)?;
                Some((session.db().clone(), Zeroizing::new(pass.as_str().to_owned())))
            } else {
                None
            };
            let meta_snap = if session.is_meta_dirty() {
                Some(session.sync_meta().clone())
            } else {
                None
            };
            (summary, vault_snap, meta_snap)
        };

        let mut wrote_vault = false;
        if let Some((db, pass)) = vault_snapshot {
            let vault_bytes = encrypt_aegis_vault(&db, &*pass)?;
            write_encrypted_vault(&state.data_dir, &vault_bytes)?;
            wrote_vault = true;
        }
        let mut wrote_meta = false;
        if let Some(meta) = meta_snapshot {
            write_sync_meta(&state.data_dir, &meta)?;
            wrote_meta = true;
        }
        if wrote_vault || wrote_meta {
            let mut sess_guard = state.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(session) = sess_guard.as_mut() {
                if wrote_vault {
                    session.mark_vault_saved();
                }
                if wrote_meta {
                    session.mark_meta_saved();
                }
            }
        }

        state.touch_activity();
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
    let guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
    Ok(guard.clone())
}

#[tauri::command]
pub async fn update_settings(
    app: AppHandle,
    payload: UpdateSettingsPayload,
) -> AppResult<AppSettings> {
    let state = app.state::<AppState>();
    let _op_guard = state.settings_op_mutex.lock().await;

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
    let prev_quick_unlock = previous.quick_unlock_enabled;
    let explicit_quick_unlock = payload.quick_unlock_enabled;
    let autostart_changed =
        payload.launch_at_startup.is_some() && previous.launch_at_startup != next.launch_at_startup;
    let app_for_io = app.clone();

    // 2) Execute selective Windows autostart + DPAPI updates + order merges + save inside `io_mutex`.
    let saved = run_blocking(move || {
        let state = app_for_io.state::<AppState>();
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;

        if autostart_changed {
            crate::autostart::set_autostart_enabled(next.launch_at_startup)?;
        }

        if next.quick_unlock_enabled
            && (!prev_quick_unlock
                || (explicit_quick_unlock == Some(true)
                    && !dpapi::has_quick_unlock_password(&state.data_dir)))
        {
            let active_pass_copy = {
                let pass_guard = state
                    .active_password
                    .lock()
                    .map_err(|_| AppError::StatePoisoned)?;
                pass_guard
                    .as_ref()
                    .map(|p| Zeroizing::new(p.as_str().to_owned()))
            };
            if let Some(active_pass) = active_pass_copy {
                dpapi::save_quick_unlock_password(&state.data_dir, &active_pass)?;
            } else if !dpapi::has_quick_unlock_password(&state.data_dir) {
                return Err(AppError::VaultLocked);
            }
        } else if !next.quick_unlock_enabled && prev_quick_unlock {
            dpapi::clear_quick_unlock_password(&state.data_dir)?;
        }

        let mut guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        next.entry_order = guard.entry_order.clone();
        next.folder_order = guard.folder_order.clone();
        next.last_update_check_ms = guard.last_update_check_ms;
        save_settings(&state.data_dir, &next)?;
        *guard = next.clone();
        state.touch_activity();
        Ok(next)
    })
    .await?;

    if theme_changed {
        if let Some(window) = app.get_webview_window("main") {
            crate::apply_windows_titlebar_theme(&window, &saved.theme_mode);
        }
    }

    Ok(saved)
}

#[tauri::command]
pub fn disable_quick_unlock(state: State<'_, AppState>) -> AppResult<VaultStatusDto> {
    let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
    dpapi::clear_quick_unlock_password(&state.data_dir)?;
    {
        let mut guard = state.settings.lock().map_err(|_| AppError::StatePoisoned)?;
        guard.quick_unlock_enabled = false;
        guard.auto_unlock_with_dpapi = false;
        save_settings(&state.data_dir, &guard)?;
    }
    state.touch_activity();
    build_vault_status(&state)
}

#[tauri::command]
pub fn open_backup_dir(state: State<'_, AppState>) -> AppResult<String> {
    let dir = backups_dir_path(&state.data_dir);
    fs::create_dir_all(&dir)?;

    #[cfg(windows)]
    {
        Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| AppError::Io(format!("无法打开备份目录: {e}")))?;
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(&dir).spawn();
    }

    state.touch_activity();
    Ok(dir.to_string_lossy().into_owned())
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
        if !state.is_unlocked()? {
            return Err(AppError::VaultLocked);
        }
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let peers = sync_peers::load_peers(&state.data_dir)?;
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
        if !state.is_unlocked()? {
            return Err(AppError::VaultLocked);
        }
        let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
        let (_removed, peers) = sync_peers::remove_peer(&state.data_dir, &peer_id_for_task)?;
        state.touch_activity();
        Ok(peers.iter().map(TrustedPeerDto::from).collect())
    })
    .await?;

    let handle = app.state::<AppState>().sync_handle();
    let sink = TauriSyncEventSink::new(app.clone());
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
            if let Ok(_io_guard) = state.io_mutex.lock() {
                if let Ok(mut guard) = state.settings.lock() {
                    guard.last_update_check_ms = checked_at_ms;
                    let _ = save_settings(&state.data_dir, &guard);
                }
            };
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
pub fn open_crash_log_dir(state: State<'_, AppState>) -> AppResult<String> {
    fs::create_dir_all(&state.data_dir)?;
    let crash_path = state.data_dir.join("crash.log");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let path_str = crash_path.to_string_lossy();
        let spawned = if crash_path.is_file() && !path_str.contains('"') {
            Command::new("explorer.exe")
                .raw_arg(format!("/select,\"{}\"", path_str))
                .spawn()
        } else {
            Command::new("explorer.exe").arg(&state.data_dir).spawn()
        };
        spawned.map_err(|e| AppError::Io(format!("无法打开日志目录: {e}")))?;
    }
    #[cfg(not(windows))]
    {
        let _ = crash_path;
        let _ = Command::new("xdg-open").arg(&state.data_dir).spawn();
    }

    if state.is_unlocked().unwrap_or(false) {
        state.touch_activity();
    }
    Ok(state.data_dir.to_string_lossy().into_owned())
}

#[tauri::command]
pub fn clear_crash_log(state: State<'_, AppState>) -> AppResult<CrashLogStatusDto> {
    let _io_guard = state.io_mutex.lock().map_err(|_| AppError::StatePoisoned)?;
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
    if state.is_unlocked().unwrap_or(false) {
        state.touch_activity();
    }
    Ok(CrashLogStatusDto {
        exists: false,
        size_bytes: 0,
    })
}

/// Shows, unminimizes, and focuses the main window (used by tray, single-instance, and hotkey).
pub fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Toggles visibility of the main window when the global shortcut is triggered.
pub fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_minimized = window.is_minimized().unwrap_or(false);
        let is_focused = window.is_focused().unwrap_or(false);
        if is_visible && !is_minimized && is_focused {
            let _ = window.hide();
        } else {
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
        let mut prev = AppSettings::default();
        prev.quick_unlock_enabled = true;
        prev.auto_unlock_with_dpapi = true;
        prev.auto_lock_minutes = 15;
        prev.global_shortcut = "Alt+Shift+F".to_owned();
        prev.grid_columns = "2".to_owned();
        prev.theme_mode = "dark".to_owned();
        prev.entry_order = vec!["e-1".to_owned(), "e-2".to_owned()];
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
}
