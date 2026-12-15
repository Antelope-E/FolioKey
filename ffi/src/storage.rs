use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use foliokey_core::{
    decrypt_aegis_vault, decrypt_sync_meta, encrypt_sync_meta, hkdf_sha256_expand,
    hkdf_sha256_extract, MasterKey, SyncMeta, VaultDb, VaultSession, SYNC_KEY_LEN,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::FfiError;

pub const VAULT_FILE_NAME: &str = "vault.aegis.json";
pub const SYNC_META_FILE_NAME: &str = "sync_meta.enc";
pub const BACKUPS_DIR_NAME: &str = "backups";
pub const MAX_VAULT_BACKUPS: usize = 15;

const RENAME_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 200];
const SYNC_META_SALT: &[u8] = b"foliokey:ffi:sync_meta:salt:v1";
const SYNC_META_INFO: &[u8] = b"foliokey:ffi:sync_meta:key:v1";

pub fn vault_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(VAULT_FILE_NAME)
}

pub fn sync_meta_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SYNC_META_FILE_NAME)
}

pub fn backups_dir_path(data_dir: &Path) -> PathBuf {
    data_dir.join(BACKUPS_DIR_NAME)
}

pub fn vault_exists_in_dir(data_dir: &Path) -> bool {
    vault_file_path(data_dir).is_file()
}

/// Atomically writes `data` to `target` using a same-directory temporary file, `sync_all`,
/// and exponential-backoff `fs::rename` retries without deleting `target` beforehand.
pub fn atomic_write(target: &Path, data: &[u8]) -> Result<(), FfiError> {
    let parent = target.parent().ok_or_else(|| FfiError::IoError {
        detail: "target path has no parent directory for atomic write".to_owned(),
    })?;
    fs::create_dir_all(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_result = (|| -> Result<(), FfiError> {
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

        match fs::rename(&tmp_path, target) {
            Ok(()) => Ok(()),
            Err(err) => Err(FfiError::IoError {
                detail: format!(
                    "atomic rename failed after retries ({err}); previous error: {}",
                    last_err
                        .map(|e| e.to_string())
                        .unwrap_or_else(|| "none".to_owned())
                ),
            }),
        }
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_result
}

fn is_backup_filename(name: &str) -> bool {
    name.starts_with("backup_") && name.ends_with(".aegis.json")
}

fn list_sorted_backup_paths(backups_dir: &Path) -> Result<Vec<PathBuf>, FfiError> {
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

fn current_epoch_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Backs up the existing `vault.aegis.json` before overwriting, keeping at most [`MAX_VAULT_BACKUPS`].
pub fn backup_existing_vault(data_dir: &Path) -> Result<(), FfiError> {
    let vault_path = vault_file_path(data_dir);
    if !vault_path.is_file() {
        return Ok(());
    }

    let backups_dir = backups_dir_path(data_dir);
    fs::create_dir_all(&backups_dir)?;

    let existing_bytes = Zeroizing::new(fs::read(&vault_path)?);
    let stamp = current_epoch_millis();
    let mut backup_path = backups_dir.join(format!("backup_{stamp:016}.aegis.json"));
    if backup_path.exists() {
        for suffix in 1..=99u32 {
            let candidate = backups_dir.join(format!("backup_{stamp:016}_{suffix:02}.aegis.json"));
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

fn prune_old_backups(backups_dir: &Path, keep: usize) -> Result<(), FfiError> {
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

fn derive_sync_meta_key(password: &str) -> Result<MasterKey, FfiError> {
    let prk = hkdf_sha256_extract(SYNC_META_SALT, password.as_bytes());
    let okm = hkdf_sha256_expand(&prk, SYNC_META_INFO, SYNC_KEY_LEN)?;
    let mut key_bytes = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    if okm.len() != SYNC_KEY_LEN {
        return Err(FfiError::InternalError {
            detail: "unexpected derived sync metadata key length".to_owned(),
        });
    }
    key_bytes.copy_from_slice(&okm);
    Ok(MasterKey::from_bytes(*key_bytes))
}

/// Reads and decrypts `vault.aegis.json` from `data_dir`.
pub fn load_vault_db(data_dir: &Path, password: &str) -> Result<VaultDb, FfiError> {
    let path = vault_file_path(data_dir);
    if !path.is_file() {
        return Err(FfiError::VaultNotFound);
    }
    let raw = Zeroizing::new(fs::read(&path)?);
    Ok(decrypt_aegis_vault(&raw, password)?)
}

/// Attempts to load and decrypt `sync_meta.enc` if present; returns `None` if missing or unreadable.
pub fn load_sync_meta_if_present(data_dir: &Path, password: &str) -> Option<SyncMeta> {
    let meta_path = sync_meta_file_path(data_dir);
    if !meta_path.is_file() {
        return None;
    }
    let cipher = fs::read(&meta_path).ok()?;
    let key = derive_sync_meta_key(password).ok()?;
    decrypt_sync_meta(&cipher, &key).ok()
}

/// Rotates a backup of any existing `vault.aegis.json` and atomically writes `vault_bytes`.
pub fn write_encrypted_vault(data_dir: &Path, vault_bytes: &[u8]) -> Result<(), FfiError> {
    backup_existing_vault(data_dir)?;
    atomic_write(&vault_file_path(data_dir), vault_bytes)
}

/// Encrypts and atomically writes `sync_meta.enc`.
pub fn write_sync_meta(data_dir: &Path, meta: &SyncMeta, password: &str) -> Result<(), FfiError> {
    let key = derive_sync_meta_key(password)?;
    let encrypted = Zeroizing::new(encrypt_sync_meta(meta, &key)?);
    atomic_write(&sync_meta_file_path(data_dir), &encrypted)
}

/// Persists dirty vault and/or sync metadata parts atomically, clearing dirty flags on success.
pub fn persist_session_if_dirty(
    data_dir: &Path,
    session: &mut VaultSession,
    password: &str,
) -> Result<(), FfiError> {
    if session.is_vault_dirty() {
        let vault_bytes = Zeroizing::new(session.export_aegis_encrypted(password)?);
        write_encrypted_vault(data_dir, &vault_bytes)?;
        session.mark_vault_saved();
    }
    if session.is_meta_dirty() {
        write_sync_meta(data_dir, session.sync_meta(), password)?;
        session.mark_meta_saved();
    }
    Ok(())
}

/// Forces full encryption and persistence of both `vault.aegis.json` and `sync_meta.enc`.
pub fn force_save_session(
    data_dir: &Path,
    session: &mut VaultSession,
    password: &str,
) -> Result<(), FfiError> {
    fs::create_dir_all(data_dir)?;
    let vault_bytes = Zeroizing::new(session.export_aegis_encrypted(password)?);
    write_encrypted_vault(data_dir, &vault_bytes)?;
    write_sync_meta(data_dir, session.sync_meta(), password)?;
    session.mark_saved();
    Ok(())
}
