use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};

use chrono::Utc;
use foliokey_core::{
    decrypt_encrypted_aegis_vault_with_key, decrypt_sync_meta, encrypt_sync_meta,
    normalize_group_path_lossless, sync_meta_cipher_version, MasterKey, ScryptPolicy, SyncMeta,
    VaultDb, VaultKeyMaterial, MAX_SYNC_META_BYTES, MAX_VAULT_JSON_BYTES,
    SYNC_META_CIPHER_VERSION_V2,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::dpapi;
use crate::error::{AppError, AppResult};

pub const VAULT_FILE_NAME: &str = "vault.aegis.json";
pub const SYNC_META_FILE_NAME: &str = "sync_meta.enc";
pub const SETTINGS_FILE_NAME: &str = "settings.json";
pub const BACKUPS_DIR_NAME: &str = "backups";
pub const MAX_VAULT_BACKUPS: usize = 30;

const RENAME_BACKOFF_MS: [u64; 6] = [10, 20, 40, 80, 160, 320];
const STALE_TMP_MAX_AGE: Duration = Duration::from_secs(60);

pub(crate) enum BoundedReadError {
    NotFound,
    NotAFile,
    TooLarge,
    Io(std::io::Error),
}

/// Reads up to `max_bytes` from a regular file without pre-trusting metadata alone.
pub(crate) fn read_file_bounded_io(path: &Path, max_bytes: u64) -> Result<Vec<u8>, BoundedReadError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(BoundedReadError::NotFound),
        Err(err) => return Err(BoundedReadError::Io(err)),
    };
    let meta = file.metadata().map_err(BoundedReadError::Io)?;
    if !meta.is_file() {
        return Err(BoundedReadError::NotAFile);
    }
    if meta.len() > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(BoundedReadError::Io)?;
    if buf.len() as u64 > max_bytes {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(buf)
}

pub(crate) fn read_file_bounded(path: &Path, max_bytes: u64) -> AppResult<Vec<u8>> {
    match read_file_bounded_io(path, max_bytes) {
        Ok(bytes) => Ok(bytes),
        Err(BoundedReadError::NotFound) => Err(AppError::Io("目标文件不存在".to_owned())),
        Err(BoundedReadError::NotAFile) => Err(AppError::InvalidInput("目标路径不是有效文件".to_owned())),
        Err(BoundedReadError::TooLarge) => Err(AppError::InvalidInput("文件体积超过安全上限，已拒绝读取".to_owned())),
        Err(BoundedReadError::Io(err)) => Err(err.into()),
    }
}

fn default_device_id() -> String {
    format!("win-{}", Uuid::new_v4())
}

fn default_auto_lock_minutes() -> u32 {
    5
}

fn default_global_shortcut() -> String {
    "Alt+Shift+K".to_owned()
}

fn default_minimize_to_tray_on_close() -> bool {
    true
}

fn default_grid_columns() -> String {
    "auto".to_owned()
}

fn default_card_density() -> String {
    "standard".to_owned()
}

fn default_sort_mode() -> String {
    "custom".to_owned()
}

fn default_next_otp_mode() -> String {
    "threshold".to_owned()
}

fn default_next_otp_threshold_secs() -> u64 {
    8
}

fn default_clipboard_clear_secs() -> u64 {
    15
}

fn default_true() -> bool {
    true
}

fn default_theme_mode() -> String {
    "system".to_owned()
}

pub fn sanitize_sync_device_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "FolioKey Desktop".to_owned()
    } else {
        cleaned
    }
}

fn default_sync_device_name() -> String {
    "FolioKey Desktop".to_owned()
}

pub fn validate_sync_port(port: u16) -> AppResult<u16> {
    if port == 0 || port >= 1024 {
        Ok(port)
    } else {
        Err(AppError::InvalidInput(format!(
            "无效的同步端口 {port}（允许 0 表示自动分配，或 1024–65535）"
        )))
    }
}

pub fn validate_theme_mode(value: &str) -> AppResult<String> {
    let trimmed = value.trim();
    match trimmed {
        "system" | "dark" | "light" => Ok(trimmed.to_owned()),
        _ => Err(AppError::InvalidInput(format!(
            "无效的主题模式设置: {value}（允许值: system, dark, light）"
        ))),
    }
}

pub fn validate_grid_columns(value: &str) -> AppResult<String> {
    let trimmed = value.trim();
    match trimmed {
        "auto" | "1" | "2" | "3" | "4" => Ok(trimmed.to_owned()),
        _ => Err(AppError::InvalidInput(format!(
            "无效的网格列数设置: {value}（允许值: auto, 1, 2, 3, 4）"
        ))),
    }
}

pub fn validate_card_density(value: &str) -> AppResult<String> {
    let trimmed = value.trim();
    match trimmed {
        "standard" | "compact" => Ok(trimmed.to_owned()),
        _ => Err(AppError::InvalidInput(format!(
            "无效的卡片密度设置: {value}（允许值: standard, compact）"
        ))),
    }
}

pub fn validate_sort_mode(value: &str) -> AppResult<String> {
    let trimmed = value.trim();
    match trimmed {
        "custom" | "name_asc" | "favorite_first" => Ok(trimmed.to_owned()),
        _ => Err(AppError::InvalidInput(format!(
            "无效的排序模式设置: {value}（允许值: custom, name_asc, favorite_first）"
        ))),
    }
}

pub fn validate_next_otp_mode(value: &str) -> AppResult<String> {
    let trimmed = value.trim();
    match trimmed {
        "off" | "threshold" | "always" => Ok(trimmed.to_owned()),
        _ => Err(AppError::InvalidInput(format!(
            "无效的下一周期码显示模式: {value}（允许值: off, threshold, always）"
        ))),
    }
}

pub fn clamp_next_otp_threshold(secs: u64) -> u64 {
    secs.clamp(3, 15)
}

pub fn clamp_clipboard_clear_secs(secs: u64) -> u64 {
    if secs == 0 {
        0
    } else {
        secs.clamp(5, 120)
    }
}

/// Normalizes a slash-separated folder path using core lossless segment trimming; returns `""` for root.
pub fn normalize_folder_path(raw: &str) -> String {
    normalize_group_path_lossless(raw)
}

/// Normalizes bucket keys and child paths in `folder_order`, deduplicates items in order,
/// drops blank entries, and removes empty buckets. Returns `true` if modified.
pub fn sanitize_folder_order(folder_order: &mut BTreeMap<String, Vec<String>>) -> bool {
    let mut normalized: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut seen_by_bucket: BTreeMap<String, HashSet<String>> = BTreeMap::new();

    for (raw_parent, raw_children) in folder_order.iter() {
        let parent_key = normalize_folder_path(raw_parent);
        let bucket = normalized.entry(parent_key.clone()).or_default();
        let seen = seen_by_bucket.entry(parent_key).or_default();

        for raw_child in raw_children {
            let child = normalize_folder_path(raw_child);
            if !child.is_empty() && seen.insert(child.clone()) {
                bucket.push(child);
            }
        }
    }

    normalized.retain(|_, children| !children.is_empty());
    if &normalized != folder_order {
        *folder_order = normalized;
        true
    } else {
        false
    }
}

/// Persistent desktop application settings stored in `settings.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    #[serde(default = "default_device_id")]
    pub device_id: String,
    #[serde(default)]
    pub quick_unlock_enabled: bool,
    #[serde(default)]
    pub auto_unlock_with_dpapi: bool,
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
    #[serde(default = "default_global_shortcut")]
    pub global_shortcut: String,
    #[serde(default = "default_minimize_to_tray_on_close")]
    pub minimize_to_tray_on_close: bool,
    #[serde(default = "default_grid_columns")]
    pub grid_columns: String,
    #[serde(default = "default_card_density")]
    pub card_density: String,
    #[serde(default = "default_sort_mode")]
    pub sort_mode: String,
    #[serde(default)]
    pub hide_codes_by_default: bool,
    #[serde(default = "default_next_otp_mode")]
    pub next_otp_mode: String,
    #[serde(default = "default_next_otp_threshold_secs")]
    pub next_otp_threshold_secs: u64,
    #[serde(default = "default_clipboard_clear_secs")]
    pub clipboard_clear_secs: u64,
    #[serde(default)]
    pub minimize_to_tray_after_copy: bool,
    #[serde(default)]
    pub launch_at_startup: bool,
    #[serde(default)]
    pub silent_start: bool,
    #[serde(default = "default_theme_mode")]
    pub theme_mode: String,
    #[serde(default = "default_sync_device_name")]
    pub sync_device_name: String,
    #[serde(default)]
    pub sync_port: u16,
    #[serde(default)]
    pub sync_auto_start: bool,
    #[serde(default)]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub last_update_check_ms: u64,
    #[serde(default = "default_true")]
    pub prevent_screen_capture: bool,
    #[serde(default = "default_true")]
    pub lock_on_system_lock: bool,
    #[serde(default)]
    pub entry_order: Vec<String>,
    #[serde(default)]
    pub folder_order: BTreeMap<String, Vec<String>>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            device_id: default_device_id(),
            quick_unlock_enabled: false,
            auto_unlock_with_dpapi: false,
            auto_lock_minutes: default_auto_lock_minutes(),
            global_shortcut: default_global_shortcut(),
            minimize_to_tray_on_close: default_minimize_to_tray_on_close(),
            grid_columns: default_grid_columns(),
            card_density: default_card_density(),
            sort_mode: default_sort_mode(),
            hide_codes_by_default: false,
            next_otp_mode: default_next_otp_mode(),
            next_otp_threshold_secs: default_next_otp_threshold_secs(),
            clipboard_clear_secs: default_clipboard_clear_secs(),
            minimize_to_tray_after_copy: false,
            launch_at_startup: false,
            silent_start: false,
            theme_mode: default_theme_mode(),
            sync_device_name: default_sync_device_name(),
            sync_port: 0,
            sync_auto_start: false,
            auto_check_updates: false,
            last_update_check_ms: 0,
            prevent_screen_capture: true,
            lock_on_system_lock: true,
            entry_order: Vec::new(),
            folder_order: BTreeMap::new(),
        }
    }
}

impl AppSettings {
    /// Normalizes loaded fields so hand-edited or legacy values stay within safe bounds.
    pub fn sanitize(&mut self) -> bool {
        let mut changed = false;
        if self.device_id.trim().is_empty() {
            self.device_id = default_device_id();
            changed = true;
        }
        if validate_grid_columns(&self.grid_columns).is_err() {
            self.grid_columns = default_grid_columns();
            changed = true;
        }
        if validate_card_density(&self.card_density).is_err() {
            self.card_density = default_card_density();
            changed = true;
        }
        if validate_sort_mode(&self.sort_mode).is_err() {
            self.sort_mode = default_sort_mode();
            changed = true;
        }
        if validate_next_otp_mode(&self.next_otp_mode).is_err() {
            self.next_otp_mode = default_next_otp_mode();
            changed = true;
        }
        if validate_theme_mode(&self.theme_mode).is_err() {
            self.theme_mode = default_theme_mode();
            changed = true;
        }
        let cleaned_sync_name = sanitize_sync_device_name(&self.sync_device_name);
        if cleaned_sync_name != self.sync_device_name {
            self.sync_device_name = cleaned_sync_name;
            changed = true;
        }
        if validate_sync_port(self.sync_port).is_err() {
            self.sync_port = 0;
            changed = true;
        }
        let clamped_threshold = clamp_next_otp_threshold(self.next_otp_threshold_secs);
        if clamped_threshold != self.next_otp_threshold_secs {
            self.next_otp_threshold_secs = clamped_threshold;
            changed = true;
        }
        let clamped_clear = clamp_clipboard_clear_secs(self.clipboard_clear_secs);
        if clamped_clear != self.clipboard_clear_secs {
            self.clipboard_clear_secs = clamped_clear;
            changed = true;
        }
        if sanitize_folder_order(&mut self.folder_order) {
            changed = true;
        }
        changed
    }
}

pub fn vault_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

pub fn sync_meta_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SYNC_META_FILE_NAME)
}

pub fn settings_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SETTINGS_FILE_NAME)
}

pub fn backups_dir_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUPS_DIR_NAME)
}

pub fn vault_exists(data_dir: &Path) -> bool {
    vault_file_path(data_dir).is_file()
}

fn create_staged_tmp_file(target: &Path, data: &[u8]) -> AppResult<PathBuf> {
    let parent = target
        .parent()
        .ok_or_else(|| AppError::Io("目标路径无效，无法保存文件".to_owned()))?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> AppResult<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(tmp_path)
}

fn rename_with_backoff(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = match fs::rename(from, to) {
        Ok(()) => return Ok(()),
        Err(err) => err,
    };
    for &delay_ms in &RENAME_BACKOFF_MS {
        thread::sleep(Duration::from_millis(delay_ms));
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Atomically writes `data` to `target` using a same-directory temporary file, `sync_all`,
/// and exponential-backoff `fs::rename` retries (never deleting `target` beforehand).
pub fn atomic_write(target: &Path, data: &[u8]) -> AppResult<()> {
    let tmp_path = create_staged_tmp_file(target, data)?;
    if let Err(err) = rename_with_backoff(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        eprintln!(
            "FolioKey warning: atomic rename failed after retries: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
        return Err(AppError::Io(
            "文件保存失败（可能正被安全软件占用，请稍后重试）".to_owned(),
        ));
    }
    Ok(())
}

/// Commits updated `vault.aegis.json` and/or `sync_meta.enc` together using staged `.tmp`
/// files and a same-directory hardlink/copy rollback snapshot so a second-step failure rolls
/// back `vault.aegis.json` cleanly instead of leaving split state.
pub fn commit_vault_and_meta_atomically(
    data_dir: &Path,
    vault_bytes: Option<&[u8]>,
    meta_bytes: Option<&[u8]>,
    rotate_backup: bool,
) -> AppResult<()> {
    if let Some(mb) = meta_bytes {
        if mb.len() > MAX_SYNC_META_BYTES {
            return Err(AppError::Io("同步元数据体积超过安全上限，已取消写入".to_owned()));
        }
    }
    if rotate_backup && vault_bytes.is_some() {
        backup_existing_vault(data_dir)?;
    }

    match (vault_bytes, meta_bytes) {
        (None, None) => Ok(()),
        (Some(vb), None) => atomic_write(&vault_file_path(data_dir), vb),
        (None, Some(mb)) => atomic_write(&sync_meta_file_path(data_dir), mb),
        (Some(vb), Some(mb)) => {
            fs::create_dir_all(data_dir)?;
            let vault_path = vault_file_path(data_dir);
            let meta_path = sync_meta_file_path(data_dir);

            let vault_tmp = create_staged_tmp_file(&vault_path, vb)?;
            let meta_tmp = match create_staged_tmp_file(&meta_path, mb) {
                Ok(p) => p,
                Err(err) => {
                    let _ = fs::remove_file(&vault_tmp);
                    return Err(err);
                }
            };

            let had_prev_vault = vault_path.is_file();
            let rollback_path = data_dir.join(format!(".vault.rollback.{}", Uuid::new_v4()));
            if had_prev_vault {
                if let Err(link_err) = fs::hard_link(&vault_path, &rollback_path) {
                    if let Err(copy_err) = fs::copy(&vault_path, &rollback_path) {
                        let _ = fs::remove_file(&vault_tmp);
                        let _ = fs::remove_file(&meta_tmp);
                        let _ = fs::remove_file(&rollback_path);
                        eprintln!(
                            "FolioKey warning: failed to create vault rollback snapshot ({}; {})",
                            crate::sanitize_crash_text(&link_err.to_string()),
                            crate::sanitize_crash_text(&copy_err.to_string())
                        );
                        return Err(AppError::Io(
                            "无法创建写入前安全快照，已取消保存".to_owned(),
                        ));
                    }
                }
            }

            if let Err(err) = rename_with_backoff(&vault_tmp, &vault_path) {
                let _ = fs::remove_file(&vault_tmp);
                let _ = fs::remove_file(&meta_tmp);
                if had_prev_vault {
                    let _ = fs::remove_file(&rollback_path);
                }
                eprintln!(
                    "FolioKey warning: vault rename failed during atomic commit: {}",
                    crate::sanitize_crash_text(&err.to_string())
                );
                return Err(AppError::Io(
                    "保存保险库失败（可能正被安全软件占用，请稍后重试）".to_owned(),
                ));
            }

            if let Err(meta_err) = rename_with_backoff(&meta_tmp, &meta_path) {
                let _ = fs::remove_file(&meta_tmp);
                eprintln!(
                    "FolioKey warning: sync_meta rename failed during atomic commit: {}",
                    crate::sanitize_crash_text(&meta_err.to_string())
                );
                if had_prev_vault {
                    if let Err(rb_err) = rename_with_backoff(&rollback_path, &vault_path) {
                        eprintln!(
                            "FolioKey error: vault rollback failed after sync_meta error: {}",
                            crate::sanitize_crash_text(&rb_err.to_string())
                        );
                        return Err(AppError::Io(
                            "同步元数据保存失败且主库自动回滚失败，请立即检查备份目录".to_owned(),
                        ));
                    }
                } else if let Err(rm_err) = fs::remove_file(&vault_path) {
                    eprintln!(
                        "FolioKey error: failed to remove new vault after sync_meta error: {}",
                        crate::sanitize_crash_text(&rm_err.to_string())
                    );
                    return Err(AppError::Io(
                        "同步元数据保存失败且清理新主库失败，请检查数据目录".to_owned(),
                    ));
                }
                return Err(AppError::Io(
                    "同步元数据保存失败，已回滚本次修改".to_owned(),
                ));
            }

            if had_prev_vault {
                if let Err(rm_err) = fs::remove_file(&rollback_path) {
                    eprintln!(
                        "FolioKey warning: failed to remove rollback snapshot: {}",
                        crate::sanitize_crash_text(&rm_err.to_string())
                    );
                }
            }
            Ok(())
        }
    }
}

fn sweep_dir_stale_tmp_files(dir: &Path, max_age: Duration) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let is_managed_tmp =
            name.starts_with('.') && (name.ends_with(".tmp") || name.starts_with(".vault.rollback."));
        if !is_managed_tmp {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Cleans up orphaned temporary/rollback files older than 60 seconds left behind by crashes.
pub fn sweep_stale_tmp_files(data_dir: &Path) {
    sweep_dir_stale_tmp_files(data_dir, STALE_TMP_MAX_AGE);
    sweep_dir_stale_tmp_files(&backups_dir_path(data_dir), STALE_TMP_MAX_AGE);
}

fn backup_corrupt_settings(path: &Path) {
    let corrupt_path = path.with_extension("json.corrupt");
    if corrupt_path.exists() {
        let _ = fs::remove_file(&corrupt_path);
    }
    if let Err(err) = fs::rename(path, &corrupt_path) {
        eprintln!(
            "FolioKey warning: failed to move corrupt settings.json: {}",
            crate::sanitize_crash_text(&err.to_string())
        );
        let _ = fs::remove_file(path);
    }
}

/// Loads `settings.json` or initializes defaults on first launch.
///
/// - If `settings.json` is absent (`NotFound`), initializes and saves defaults.
/// - Transient filesystem I/O errors are returned directly without overwriting `settings.json`
///   (preserving `device_id` and user preferences).
/// - Only invalid JSON triggers backup to `settings.json.corrupt` and reset to defaults.
pub fn load_or_init_settings(data_dir: &Path) -> AppResult<AppSettings> {
    fs::create_dir_all(data_dir)?;
    let path = settings_file_path(data_dir);
    let raw = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let settings = AppSettings::default();
            save_settings(data_dir, &settings)?;
            return Ok(settings);
        }
        Err(err) => {
            eprintln!(
                "FolioKey warning: failed to read settings.json ({}); preserving existing file",
                crate::sanitize_crash_text(&err.to_string())
            );
            return Err(err.into());
        }
    };

    let mut settings: AppSettings = match serde_json::from_slice(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!(
                "FolioKey warning: corrupted settings.json ({}); resetting defaults",
                crate::sanitize_crash_text(&err.to_string())
            );
            backup_corrupt_settings(&path);
            let settings = AppSettings::default();
            save_settings(data_dir, &settings)?;
            return Ok(settings);
        }
    };

    if settings.sanitize() {
        save_settings(data_dir, &settings)?;
    }
    Ok(settings)
}

/// Saves desktop settings atomically to `settings.json`.
pub fn save_settings(data_dir: &Path, settings: &AppSettings) -> AppResult<()> {
    let bytes = serde_json::to_vec_pretty(settings)?;
    atomic_write(&settings_file_path(data_dir), &bytes)
}

fn is_ascii_digits_len(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit())
}

/// Strictly matches only FolioKey-managed snapshot filenames:
/// `backup_YYYYMMDD_HHMMSS[_fff][_NN].aegis.json`.
fn is_backup_filename(name: &str) -> bool {
    let Some(core) = name
        .strip_prefix("backup_")
        .and_then(|s| s.strip_suffix(".aegis.json"))
    else {
        return false;
    };
    let parts: Vec<&str> = core.split('_').collect();
    match parts.as_slice() {
        [date, time] => is_ascii_digits_len(date, 8) && is_ascii_digits_len(time, 6),
        [date, time, ms] => {
            is_ascii_digits_len(date, 8)
                && is_ascii_digits_len(time, 6)
                && is_ascii_digits_len(ms, 3)
        }
        [date, time, ms, seq] => {
            is_ascii_digits_len(date, 8)
                && is_ascii_digits_len(time, 6)
                && is_ascii_digits_len(ms, 3)
                && is_ascii_digits_len(seq, 2)
        }
        _ => false,
    }
}

fn list_sorted_backup_paths(backups_dir: &Path) -> AppResult<Vec<PathBuf>> {
    if !backups_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for item in fs::read_dir(backups_dir)? {
        let entry = item?;
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if is_backup_filename(name) {
                    entries.push((name.to_owned(), path));
                }
            }
        }
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries.into_iter().map(|(_, p)| p).collect())
}

/// Backs up the existing `vault.aegis.json` using UTC millisecond timestamps before overwriting,
/// retaining the newest 30 snapshots.
pub fn backup_existing_vault(data_dir: &Path) -> AppResult<()> {
    let vault_path = vault_file_path(data_dir);
    if !vault_path.is_file() {
        return Ok(());
    }

    let backups_dir = backups_dir_path(data_dir);
    fs::create_dir_all(&backups_dir)?;

    let existing_bytes = fs::read(&vault_path)?;
    let stamp = Utc::now().format("%Y%m%d_%H%M%S_%3f").to_string();
    let mut backup_path = backups_dir.join(format!("backup_{stamp}.aegis.json"));
    if backup_path.exists() {
        for suffix in 1..=99u32 {
            let candidate = backups_dir.join(format!("backup_{stamp}_{suffix:02}.aegis.json"));
            if !candidate.exists() {
                backup_path = candidate;
                break;
            }
        }
    }

    atomic_write(&backup_path, &existing_bytes)?;
    prune_old_backups(&backups_dir, MAX_VAULT_BACKUPS)?;
    Ok(())
}

fn prune_old_backups(backups_dir: &Path, keep: usize) -> AppResult<()> {
    let paths = list_sorted_backup_paths(backups_dir)?;
    if paths.len() <= keep {
        return Ok(());
    }
    let remove_count = paths.len() - keep;
    for path in paths.into_iter().take(remove_count) {
        let _ = fs::remove_file(path);
    }
    Ok(())
}

/// Counts existing rolling snapshots inside `backups/`.
pub fn count_backups(data_dir: &Path) -> usize {
    list_sorted_backup_paths(&backups_dir_path(data_dir))
        .map(|v| v.len())
        .unwrap_or(0)
}

/// Reads and decrypts the local encrypted `vault.aegis.json` using [`ScryptPolicy::LocalVault`].
/// Rejects plaintext vaults and oversized files.
pub fn load_encrypted_vault_with_key(
    data_dir: &Path,
    password: &str,
) -> AppResult<(VaultDb, VaultKeyMaterial)> {
    let path = vault_file_path(data_dir);
    let raw = match read_file_bounded_io(&path, MAX_VAULT_JSON_BYTES as u64) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(BoundedReadError::NotFound | BoundedReadError::NotAFile) => {
            return Err(AppError::VaultNotInitialized);
        }
        Err(BoundedReadError::TooLarge) => {
            return Err(AppError::InvalidInput("保险库文件体积超过安全上限".to_owned()));
        }
        Err(BoundedReadError::Io(err)) => return Err(err.into()),
    };
    Ok(decrypt_encrypted_aegis_vault_with_key(
        &raw,
        password,
        ScryptPolicy::LocalVault,
    )?)
}

/// Loads and decrypts `sync_meta.enc` using `master_key` (`FKSM\x02`).
///
/// - If `sync_meta.enc` is absent (`NotFound`), returns `Ok(None)`.
/// - Transient filesystem I/O errors propagate as `AppError::Io`.
/// - If decryption with `master_key` fails and a legacy `local_meta.dpapi` exists, executes a
///   one-time migration decrypting with the legacy DPAPI key, re-encrypting atomically to `FKSM\x02`
///   under `master_key`, and removing `local_meta.dpapi`.
/// - If `sync_meta.enc` is corrupted, oversized, or cannot be decrypted, returns
///   [`AppError::SyncMetaCorrupted`] so the UI can offer explicit archival recovery.
pub fn load_or_migrate_sync_meta(
    data_dir: &Path,
    master_key: &MasterKey,
) -> AppResult<Option<SyncMeta>> {
    let meta_path = sync_meta_file_path(data_dir);
    let cipher = match read_file_bounded_io(&meta_path, MAX_SYNC_META_BYTES as u64) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::NotFound) => {
            dpapi::remove_legacy_local_meta_key_if_present(data_dir);
            return Ok(None);
        }
        Err(BoundedReadError::NotAFile) => {
            return Err(AppError::SyncMetaCorrupted(
                "同步元数据路径不是有效文件".to_owned(),
            ));
        }
        Err(BoundedReadError::TooLarge) => {
            return Err(AppError::SyncMetaCorrupted(
                "同步元数据体积超过安全上限".to_owned(),
            ));
        }
        Err(BoundedReadError::Io(err)) => return Err(err.into()),
    };

    if let Ok(decoded) = decrypt_sync_meta(&cipher, master_key) {
        if sync_meta_cipher_version(&cipher) != Some(SYNC_META_CIPHER_VERSION_V2) {
            write_sync_meta(data_dir, &decoded, master_key)?;
        }
        dpapi::remove_legacy_local_meta_key_if_present(data_dir);
        return Ok(Some(decoded));
    }

    if dpapi::has_legacy_local_meta_key(data_dir) {
        let legacy_key = match dpapi::load_legacy_local_meta_key(data_dir) {
            Ok(key) => key,
            Err(AppError::Io(msg)) => return Err(AppError::Io(msg)),
            Err(_) => {
                return Err(AppError::SyncMetaCorrupted(
                    "旧版元数据密钥无法解密（可能因跨设备迁移或文件损坏）".to_owned(),
                ));
            }
        };
        let decoded = decrypt_sync_meta(&cipher, &legacy_key).map_err(|_| {
            AppError::SyncMetaCorrupted("无法解密或校验本地同步元数据".to_owned())
        })?;
        write_sync_meta(data_dir, &decoded, master_key)?;
        dpapi::remove_legacy_local_meta_key_if_present(data_dir);
        return Ok(Some(decoded));
    }

    Err(AppError::SyncMetaCorrupted(
        "无法解密或校验本地同步元数据".to_owned(),
    ))
}

fn archive_file_with_ms_suffix(path: &Path, ts_ms: i64) -> AppResult<()> {
    if !path.exists() {
        return Ok(());
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return Ok(());
    };
    let Some(parent) = path.parent() else {
        return Ok(());
    };
    let mut target = parent.join(format!("{name}.corrupt.{ts_ms}"));
    if target.exists() {
        for seq in 1u32..=99 {
            let candidate = parent.join(format!("{name}.corrupt.{ts_ms}.{seq}"));
            if !candidate.exists() {
                target = candidate;
                break;
            }
        }
    }
    fs::rename(path, &target)?;
    Ok(())
}

/// Archives unreadable `sync_meta.enc` (and legacy `local_meta.dpapi` if present) with a UTC
/// millisecond suffix prior to explicit sync metadata reconstruction.
pub fn archive_corrupt_sync_meta_files(data_dir: &Path) -> AppResult<()> {
    let ts_ms = Utc::now().timestamp_millis();
    archive_file_with_ms_suffix(&sync_meta_file_path(data_dir), ts_ms)?;
    archive_file_with_ms_suffix(&data_dir.join("local_meta.dpapi"), ts_ms)?;
    Ok(())
}

/// Encrypts and atomically writes `sync_meta.enc` using `master_key` (`FKSM\x02`).
pub fn write_sync_meta(
    data_dir: &Path,
    meta: &SyncMeta,
    master_key: &MasterKey,
) -> AppResult<()> {
    let encrypted = encrypt_sync_meta(meta, master_key)?;
    if encrypted.len() > MAX_SYNC_META_BYTES {
        return Err(AppError::Io(
            "同步元数据体积超过安全上限，已取消写入".to_owned(),
        ));
    }
    atomic_write(&sync_meta_file_path(data_dir), &encrypted)
}

/// Writes the new-password baseline snapshot FIRST, then removes previously existing managed
/// snapshots encrypted under the old password (leaving any user-placed files untouched).
pub fn clear_vault_backups_and_write_baseline(
    data_dir: &Path,
    new_vault_bytes: &[u8],
) -> AppResult<()> {
    let backups_dir = backups_dir_path(data_dir);
    fs::create_dir_all(&backups_dir)?;
    let old_backups = list_sorted_backup_paths(&backups_dir)?;

    let stamp = Utc::now().format("%Y%m%d_%H%M%S_%3f").to_string();
    let mut baseline = backups_dir.join(format!("backup_{stamp}.aegis.json"));
    if baseline.exists() {
        for suffix in 1..=99u32 {
            let candidate = backups_dir.join(format!("backup_{stamp}_{suffix:02}.aegis.json"));
            if !candidate.exists() {
                baseline = candidate;
                break;
            }
        }
    }
    atomic_write(&baseline, new_vault_bytes)?;

    for path in old_backups {
        if path == baseline {
            continue;
        }
        if let Err(err) = fs::remove_file(&path) {
            eprintln!(
                "FolioKey warning: failed to remove old managed backup: {}",
                crate::sanitize_crash_text(&err.to_string())
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use foliokey_core::{OtpInfo, OtpSecret, VaultEntry, VaultSession};
    use std::collections::BTreeMap;

    /// Persists only dirty parts of [`VaultSession`], rotating snapshots when `vault.aegis.json` updates.
    #[cfg(windows)]
    fn persist_session_if_dirty(
        data_dir: &Path,
        session: &mut VaultSession,
        key_material: &VaultKeyMaterial,
    ) -> AppResult<()> {
        let vault_bytes = if session.is_vault_dirty() {
            Some(foliokey_core::encrypt_aegis_vault_with_key_material(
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
        Ok(())
    }

    fn sample_entry(uuid: &str) -> VaultEntry {
        VaultEntry {
            entry_type: "totp".to_owned(),
            uuid: uuid.to_owned(),
            name: "user@example.com".to_owned(),
            issuer: "Example".to_owned(),
            note: String::new(),
            favorite: false,
            icon: None,
            icon_mime: None,
            info: OtpInfo {
                secret: OtpSecret::new("JBSWY3DPEHPK3PXP"),
                algo: "SHA1".to_owned(),
                digits: 6,
                period: Some(30),
                counter: None,
                pin: None,
                extra: BTreeMap::new(),
            },
            groups: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn legacy_settings_json_upgrades_with_new_defaults() -> AppResult<()> {
        let legacy_json = r#"{
            "device_id": "win-legacy-123",
            "quick_unlock_enabled": true,
            "auto_unlock_with_dpapi": false,
            "auto_lock_minutes": 10,
            "global_shortcut": "Alt+Shift+L",
            "minimize_to_tray_on_close": false
        }"#;
        let mut parsed: AppSettings = serde_json::from_str(legacy_json)?;
        assert!(!parsed.sanitize());
        assert_eq!(parsed.device_id, "win-legacy-123");
        assert!(parsed.quick_unlock_enabled);
        assert_eq!(parsed.auto_lock_minutes, 10);
        assert_eq!(parsed.global_shortcut, "Alt+Shift+L");
        assert!(!parsed.minimize_to_tray_on_close);
        assert_eq!(parsed.grid_columns, "auto");
        assert_eq!(parsed.card_density, "standard");
        assert_eq!(parsed.sort_mode, "custom");
        assert!(!parsed.hide_codes_by_default);
        assert_eq!(parsed.next_otp_mode, "threshold");
        assert_eq!(parsed.next_otp_threshold_secs, 8);
        assert_eq!(parsed.clipboard_clear_secs, 15);
        assert!(!parsed.minimize_to_tray_after_copy);
        assert!(!parsed.launch_at_startup);
        assert!(!parsed.silent_start);
        assert_eq!(parsed.theme_mode, "system");
        assert!(!parsed.sync_device_name.trim().is_empty());
        assert!(parsed.sync_device_name.chars().count() <= 48);
        assert_eq!(parsed.sync_port, 0);
        assert!(!parsed.sync_auto_start);
        assert!(!parsed.auto_check_updates);
        assert_eq!(parsed.last_update_check_ms, 0);
        assert!(parsed.prevent_screen_capture);
        assert!(parsed.lock_on_system_lock);
        assert_eq!(parsed.sync_device_name, "FolioKey Desktop");
        assert!(parsed.entry_order.is_empty());
        assert!(parsed.folder_order.is_empty());

        parsed.theme_mode = "invalid-mode".to_owned();
        parsed.sync_device_name = "  ".to_owned();
        parsed.sync_port = 80;
        parsed.folder_order.insert(
            " /工作/ ".to_owned(),
            vec![
                "工作/A".to_owned(),
                "  ".to_owned(),
                "工作/A".to_owned(),
                "工作/B".to_owned(),
            ],
        );
        parsed.folder_order.insert("空桶".to_owned(), vec!["  /  ".to_owned()]);
        assert!(parsed.sanitize());
        assert_eq!(parsed.theme_mode, "system");
        assert_eq!(parsed.sync_device_name, "FolioKey Desktop");
        assert_eq!(parsed.sync_port, 0);
        assert_eq!(
            parsed.folder_order.get("工作").map(Vec::as_slice),
            Some(["工作/A".to_owned(), "工作/B".to_owned()].as_slice())
        );
        assert!(!parsed.folder_order.contains_key("空桶"));
        Ok(())
    }

    #[test]
    fn backup_rotation_caps_at_30_files() -> AppResult<()> {
        let temp_dir = std::env::temp_dir().join(format!("foliokey_backup_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let backups_dir = backups_dir_path(&temp_dir);
        fs::create_dir_all(&backups_dir)?;

        for i in 1..=35u32 {
            let p = backups_dir.join(format!("backup_20260101_{i:06}_000.aegis.json"));
            atomic_write(&p, b"{}")?;
        }

        prune_old_backups(&backups_dir, MAX_VAULT_BACKUPS)?;
        let remaining = list_sorted_backup_paths(&backups_dir)?;
        assert_eq!(remaining.len(), 30);
        assert!(remaining
            .first()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("000006")));

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn atomic_write_repeated_overwrite_preserves_integrity() -> AppResult<()> {
        let temp_dir = std::env::temp_dir().join(format!("foliokey_atomic_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let target = temp_dir.join("target.json");

        for round in 1..=10u32 {
            let payload = format!("{{\"round\":{round}}}");
            atomic_write(&target, payload.as_bytes())?;
            let read_back = fs::read_to_string(&target)?;
            assert_eq!(read_back, payload);
        }

        let leftovers: Vec<_> = fs::read_dir(&temp_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.ends_with(".tmp"))
            })
            .collect();
        assert!(leftovers.is_empty());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn settings_corrupt_json_falls_back_to_default() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_settings_corrupt_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let settings_path = settings_file_path(&temp_dir);
        fs::write(&settings_path, b"{broken-json!!!")?;

        let recovered = load_or_init_settings(&temp_dir)?;
        assert_eq!(recovered.auto_lock_minutes, 5);
        assert_eq!(recovered.global_shortcut, "Alt+Shift+K");
        assert!(temp_dir.join("settings.json.corrupt").is_file());

        let reloaded = load_or_init_settings(&temp_dir)?;
        assert_eq!(reloaded.device_id, recovered.device_id);

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn selective_dirty_persistence_only_writes_dirty_targets() -> AppResult<()> {
        let temp_dir = std::env::temp_dir().join(format!("foliokey_dirty_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;

        let mut session = VaultSession::new_empty("test-dev");
        let pass = "TestPass!123";
        let key_material = foliokey_core::create_vault_key_material(pass)?;
        let init_bytes =
            foliokey_core::encrypt_aegis_vault_with_key_material(session.db(), &key_material)?;
        commit_vault_and_meta_atomically(&temp_dir, Some(&init_bytes), None, true)?;
        session.mark_vault_saved();
        write_sync_meta(&temp_dir, session.sync_meta(), key_material.master_key())?;
        session.mark_meta_saved();
        assert!(!session.is_dirty());
        assert_eq!(count_backups(&temp_dir), 0);

        // Mutate entry -> both vault and meta become dirty -> backup is created.
        session.upsert_entry(sample_entry(&Uuid::new_v4().to_string()), 1_700_000_000)?;
        persist_session_if_dirty(&temp_dir, &mut session, &key_material)?;
        assert!(!session.is_dirty());
        assert_eq!(count_backups(&temp_dir), 1);

        // Calling persist again with clean session must not create another backup.
        persist_session_if_dirty(&temp_dir, &mut session, &key_material)?;
        assert_eq!(count_backups(&temp_dir), 1);

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn sync_meta_migrates_legacy_dpapi_and_rejects_tampered_sidecar() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_meta_migrate_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;

        let legacy_key = dpapi::random_master_key_for_test();
        let new_master = dpapi::random_master_key_for_test();
        let meta = SyncMeta::new("win-migrate");
        write_sync_meta(&temp_dir, &meta, &legacy_key)?;
        let legacy_blob = dpapi::protect_bytes(legacy_key.as_bytes())?;
        atomic_write(&temp_dir.join("local_meta.dpapi"), &legacy_blob)?;

        let migrated = load_or_migrate_sync_meta(&temp_dir, &new_master)?
            .ok_or_else(|| AppError::Io("expected migrated meta".to_owned()))?;
        assert_eq!(migrated.device_id, "win-migrate");
        assert!(!dpapi::has_legacy_local_meta_key(&temp_dir));

        let cipher = fs::read(sync_meta_file_path(&temp_dir))?;
        assert_eq!(
            sync_meta_cipher_version(&cipher),
            Some(SYNC_META_CIPHER_VERSION_V2)
        );
        assert!(decrypt_sync_meta(&cipher, &new_master).is_ok());

        // Corrupting sync_meta.enc must fail closed with SyncMetaCorrupted instead of dropping tombstones.
        fs::write(sync_meta_file_path(&temp_dir), b"FKSM\x02corrupted")?;
        assert!(matches!(
            load_or_migrate_sync_meta(&temp_dir, &new_master),
            Err(AppError::SyncMetaCorrupted(_))
        ));

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn load_or_init_settings_preserves_file_on_transient_io_error() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_settings_io_{}", Uuid::new_v4()));
        let settings_path = settings_file_path(&temp_dir);
        // Creating a directory at settings.json forces a non-NotFound I/O error on fs::read.
        fs::create_dir_all(&settings_path)?;

        assert!(matches!(load_or_init_settings(&temp_dir), Err(AppError::Io(_))));
        assert!(settings_path.is_dir());
        assert!(!temp_dir.join("settings.json.corrupt").exists());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn atomic_write_backoff_sleeps_full_schedule() {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_backoff_{}", Uuid::new_v4()));
        let target_dir = temp_dir.join("occupied");
        let _ = fs::create_dir_all(target_dir.join("child"));

        let start = std::time::Instant::now();
        let res = atomic_write(&target_dir, b"payload");
        let elapsed = start.elapsed();

        assert!(res.is_err());
        // Full schedule: 10+20+40+80+160+320 = 630ms (allow minor timer slack).
        assert!(
            elapsed >= Duration::from_millis(550),
            "expected >= 550ms backoff, got {elapsed:?}"
        );
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn sweep_stale_tmp_files_removes_only_old_tmp_files() -> AppResult<()> {
        let temp_dir = std::env::temp_dir().join(format!("foliokey_sweep_{}", Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let fresh_tmp = temp_dir.join(".vault.aegis.json.fresh.tmp");
        let regular = temp_dir.join("vault.aegis.json");
        fs::write(&fresh_tmp, b"tmp")?;
        fs::write(&regular, b"vault")?;

        // With 60s threshold, freshly created .tmp must stay intact.
        sweep_stale_tmp_files(&temp_dir);
        assert!(fresh_tmp.exists());
        assert!(regular.exists());

        // With zero threshold, managed .tmp/.vault.rollback.* are cleaned while regular stays.
        let rollback = temp_dir.join(".vault.rollback.abc");
        fs::write(&rollback, b"rb")?;
        sweep_dir_stale_tmp_files(&temp_dir, Duration::ZERO);
        assert!(!fresh_tmp.exists());
        assert!(!rollback.exists());
        assert!(regular.exists());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn managed_backup_filename_rejects_user_manual_files_and_writes_baseline_first() -> AppResult<()>
    {
        assert!(is_backup_filename("backup_20261223_120000_123.aegis.json"));
        assert!(is_backup_filename("backup_20261223_120000_123_01.aegis.json"));
        assert!(is_backup_filename("backup_20261223_120000.aegis.json"));
        assert!(!is_backup_filename("backup_manual.aegis.json"));
        assert!(!is_backup_filename("backup_2026_12_23.aegis.json"));

        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_baseline_{}", Uuid::new_v4()));
        let backups_dir = backups_dir_path(&temp_dir);
        fs::create_dir_all(&backups_dir)?;
        let old_managed = backups_dir.join("backup_20250101_000000_000.aegis.json");
        let user_manual = backups_dir.join("backup_manual.aegis.json");
        fs::write(&old_managed, b"old")?;
        fs::write(&user_manual, b"manual")?;

        clear_vault_backups_and_write_baseline(&temp_dir, b"new-baseline")?;
        assert!(!old_managed.exists());
        assert!(user_manual.exists());
        let managed = list_sorted_backup_paths(&backups_dir)?;
        assert_eq!(managed.len(), 1);
        assert_eq!(fs::read(&managed[0])?, b"new-baseline");

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn default_sync_device_name_is_generic() {
        assert_eq!(default_sync_device_name(), "FolioKey Desktop");
    }
}
