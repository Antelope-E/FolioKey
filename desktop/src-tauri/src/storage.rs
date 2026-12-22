use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use foliokey_core::{
    decrypt_aegis_vault, decrypt_sync_meta, encrypt_sync_meta, parse_group_path, SyncMeta, VaultDb,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::dpapi;
use crate::error::{AppError, AppResult};

pub const VAULT_FILE_NAME: &str = "vault.aegis.json";
pub const SYNC_META_FILE_NAME: &str = "sync_meta.enc";
pub const SETTINGS_FILE_NAME: &str = "settings.json";
pub const BACKUPS_DIR_NAME: &str = "backups";
pub const MAX_VAULT_BACKUPS: usize = 30;

const RENAME_BACKOFF_MS: [u64; 6] = [10, 20, 40, 80, 160, 320];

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
    #[cfg(windows)]
    let raw = std::env::var("COMPUTERNAME").unwrap_or_default();
    #[cfg(not(windows))]
    let raw = std::env::var("HOSTNAME").unwrap_or_default();
    sanitize_sync_device_name(&raw)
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

/// Normalizes a slash-separated folder path using core segment trimming; returns `""` for root.
pub fn normalize_folder_path(raw: &str) -> String {
    parse_group_path(raw).join("/")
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

/// Atomically writes `data` to `target` using a same-directory temporary file, `sync_all`,
/// and exponential-backoff `fs::rename` retries (never deleting `target` beforehand).
pub fn atomic_write(target: &Path, data: &[u8]) -> AppResult<()> {
    let parent = target.parent().ok_or_else(|| {
        AppError::Io("target path has no parent directory for atomic write".to_owned())
    })?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> AppResult<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);

        let mut last_err: Option<std::io::Error> = None;
        for (idx, delay_ms) in RENAME_BACKOFF_MS.iter().enumerate() {
            match fs::rename(&tmp_path, target) {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_err = Some(err);
                    if idx + 1 < RENAME_BACKOFF_MS.len() {
                        thread::sleep(Duration::from_millis(*delay_ms));
                    }
                }
            }
        }

        // One final attempt after the last backoff interval.
        match fs::rename(&tmp_path, target) {
            Ok(()) => Ok(()),
            Err(err) => Err(AppError::Io(format!(
                "atomic rename failed after retries ({err}); previous error: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "none".to_owned())
            ))),
        }
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_result
}

fn backup_corrupt_settings(path: &Path) {
    let corrupt_path = path.with_extension("json.corrupt");
    if corrupt_path.exists() {
        let _ = fs::remove_file(&corrupt_path);
    }
    if let Err(err) = fs::rename(path, &corrupt_path) {
        eprintln!(
            "FolioKey warning: failed to move corrupt settings.json to {}: {err}",
            corrupt_path.display()
        );
        let _ = fs::remove_file(path);
    }
}

/// Loads `settings.json` or initializes defaults on first launch.
///
/// If `settings.json` cannot be read or contains invalid JSON, it is renamed to
/// `settings.json.corrupt` and reset to [`AppSettings::default()`].
pub fn load_or_init_settings(data_dir: &Path) -> AppResult<AppSettings> {
    fs::create_dir_all(data_dir)?;
    let path = settings_file_path(data_dir);
    if !path.is_file() {
        let settings = AppSettings::default();
        save_settings(data_dir, &settings)?;
        return Ok(settings);
    }

    let raw = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(err) => {
            eprintln!("FolioKey warning: failed to read settings.json ({err}); resetting defaults");
            backup_corrupt_settings(&path);
            let settings = AppSettings::default();
            save_settings(data_dir, &settings)?;
            return Ok(settings);
        }
    };

    let mut settings: AppSettings = match serde_json::from_slice(&raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("FolioKey warning: corrupted settings.json ({err}); resetting defaults");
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

fn is_backup_filename(name: &str) -> bool {
    name.starts_with("backup_") && name.ends_with(".aegis.json")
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

/// Reads and decrypts `vault.aegis.json` from `app_data_dir`.
pub fn load_vault_db(data_dir: &Path, password: &str) -> AppResult<VaultDb> {
    let path = vault_file_path(data_dir);
    if !path.is_file() {
        return Err(AppError::VaultNotInitialized);
    }
    let raw = fs::read(&path)?;
    Ok(decrypt_aegis_vault(&raw, password)?)
}

/// Attempts to load and decrypt `sync_meta.enc` using the DPAPI-protected local master key.
/// Returns `None` if the sidecar is absent or cannot be decrypted so vault unlock still succeeds.
pub fn load_sync_meta_if_present(data_dir: &Path) -> Option<SyncMeta> {
    let meta_path = sync_meta_file_path(data_dir);
    if !meta_path.is_file() {
        return None;
    }
    let cipher = fs::read(&meta_path).ok()?;
    let key = dpapi::load_or_create_local_meta_key(data_dir).ok()?;
    decrypt_sync_meta(&cipher, &key).ok()
}

/// Backs up any existing `vault.aegis.json` and atomically writes `vault_bytes`.
pub fn write_encrypted_vault(data_dir: &Path, vault_bytes: &[u8]) -> AppResult<()> {
    backup_existing_vault(data_dir)?;
    atomic_write(&vault_file_path(data_dir), vault_bytes)
}

/// Encrypts and atomically writes `sync_meta.enc`.
pub fn write_sync_meta(data_dir: &Path, meta: &SyncMeta) -> AppResult<()> {
    let key = dpapi::load_or_create_local_meta_key(data_dir)?;
    let encrypted = encrypt_sync_meta(meta, &key)?;
    atomic_write(&sync_meta_file_path(data_dir), &encrypted)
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
        password: &str,
    ) -> AppResult<()> {
        if session.is_vault_dirty() {
            let vault_bytes = session.export_aegis_encrypted(password)?;
            write_encrypted_vault(data_dir, &vault_bytes)?;
            session.mark_vault_saved();
        }
        if session.is_meta_dirty() {
            write_sync_meta(data_dir, session.sync_meta())?;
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
        let init_bytes = session.export_aegis_encrypted(pass)?;
        write_encrypted_vault(&temp_dir, &init_bytes)?;
        session.mark_vault_saved();
        write_sync_meta(&temp_dir, session.sync_meta())?;
        session.mark_meta_saved();
        assert!(!session.is_dirty());
        assert_eq!(count_backups(&temp_dir), 0);

        // Mutate entry -> both vault and meta become dirty -> backup is created.
        session.upsert_entry(sample_entry(&Uuid::new_v4().to_string()), 1_700_000_000)?;
        persist_session_if_dirty(&temp_dir, &mut session, pass)?;
        assert!(!session.is_dirty());
        assert_eq!(count_backups(&temp_dir), 1);

        // Calling persist again with clean session must not create another backup.
        persist_session_if_dirty(&temp_dir, &mut session, pass)?;
        assert_eq!(count_backups(&temp_dir), 1);

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
