use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use foliokey_core::{
    decrypt_encrypted_aegis_vault_with_key, decrypt_sync_meta,
    encrypt_aegis_vault_with_key_material, encrypt_sync_meta, hkdf_sha256_expand,
    hkdf_sha256_extract, sync_meta_cipher_version, MasterKey, ScryptPolicy, SyncMeta, VaultDb,
    VaultKeyMaterial, VaultSession, MAX_SYNC_META_BYTES, MAX_VAULT_JSON_BYTES,
    SYNC_KEY_LEN, SYNC_META_CIPHER_VERSION_V1,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::FfiError;

pub const VAULT_FILE_NAME: &str = "vault.aegis.json";
pub const SYNC_META_FILE_NAME: &str = "sync_meta.enc";
pub const BACKUPS_DIR_NAME: &str = "backups";
pub const MAX_VAULT_BACKUPS: usize = 15;

const RENAME_BACKOFF_MS: [u64; 5] = [10, 25, 50, 100, 200];
const STALE_TMP_AGE: Duration = Duration::from_secs(60);
// Historical v1 migration constants used strictly for one-time read-only upgrade of legacy
// FKSM\x01 files created before FKSM\x02 MasterKey derivation; never used for writing.
const LEGACY_V1_SYNC_META_SALT: &[u8] = b"foliokey:ffi:sync_meta:salt:v1";
const LEGACY_V1_SYNC_META_INFO: &[u8] = b"foliokey:ffi:sync_meta:key:v1";

static BACKUP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Distinguishes recoverable persistence errors from fatal rollback failures where on-disk
/// vault state could not be restored and the in-memory session must be force-locked.
#[derive(Debug)]
pub enum PersistError {
    Recoverable(FfiError),
    CriticalRollbackFailed(FfiError),
}

impl From<FfiError> for PersistError {
    fn from(err: FfiError) -> Self {
        Self::Recoverable(err)
    }
}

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

/// Ensures `dir` exists and restricts its permissions to `0o700` on Unix platforms.
pub fn ensure_private_dir(dir: &Path) -> Result<(), FfiError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Reads a file into a [`Zeroizing<Vec<u8>>`] while enforcing `max_bytes` both before
/// allocation (`metadata().len()`) and during streaming (`Read::take(max + 1)` against TOCTOU).
pub fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, FfiError> {
    let file = File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > max_bytes as u64 {
        return Err(FfiError::InvalidInput {
            detail: format!("file exceeds maximum allowed size of {max_bytes} bytes"),
        });
    }

    let limit = (max_bytes as u64).saturating_add(1);
    let mut buf = Zeroizing::new(Vec::with_capacity(
        usize::try_from(meta_len).unwrap_or(0).min(64 * 1024),
    ));
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(FfiError::InvalidInput {
            detail: format!("file grew beyond maximum allowed size of {max_bytes} bytes"),
        });
    }
    Ok(buf)
}

fn write_staged_temp(parent: &Path, stem: &str, data: &[u8]) -> Result<PathBuf, FfiError> {
    ensure_private_dir(parent)?;
    let tmp_path = parent.join(format!(".{stem}.{}.tmp", Uuid::new_v4()));
    let res = (|| -> Result<(), FfiError> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(tmp_path)
}

fn rename_with_backoff(from: &Path, to: &Path) -> Result<(), FfiError> {
    let mut last_err: Option<std::io::Error> = None;
    for &delay_ms in &RENAME_BACKOFF_MS {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last_err = Some(err);
                thread::sleep(Duration::from_millis(delay_ms));
            }
        }
    }

    match fs::rename(from, to) {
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
}

#[cfg(unix)]
fn sync_parent_dir(parent: &Path) -> Result<(), FfiError> {
    let dir_file = File::open(parent)?;
    dir_file.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_parent: &Path) -> Result<(), FfiError> {
    Ok(())
}

/// Atomically writes `data` to `target` using an exclusive same-directory temporary file
/// (`O_EXCL` / `0o600` on Unix), `sync_all`, full exponential-backoff `fs::rename` retries,
/// and parent directory `fsync` on Unix platforms.
pub fn atomic_write(target: &Path, data: &[u8]) -> Result<(), FfiError> {
    let parent = target.parent().ok_or_else(|| FfiError::IoError {
        detail: "target path has no parent directory for atomic write".to_owned(),
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = write_staged_temp(parent, file_name, data)?;

    if let Err(err) = rename_with_backoff(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    sync_parent_dir(parent)
}

fn sweep_dir_stale_tmp_files(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for item in entries.flatten() {
        let path = item.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !(name.starts_with('.') && name.ends_with(".tmp")) {
            continue;
        }
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let is_stale = now
            .duration_since(modified)
            .is_ok_and(|age| age > STALE_TMP_AGE);
        if is_stale && fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Removes stale crash-leftover `.*.tmp` files older than 60 seconds in `data_dir` and `backups/`.
pub fn sweep_stale_tmp_files(data_dir: &Path) -> usize {
    sweep_dir_stale_tmp_files(data_dir) + sweep_dir_stale_tmp_files(&backups_dir_path(data_dir))
}

fn is_managed_backup_filename(name: &str) -> bool {
    let Some(stem) = name
        .strip_prefix("backup_")
        .and_then(|s| s.strip_suffix(".aegis.json"))
    else {
        return false;
    };
    let parts: Vec<&str> = stem.split('_').collect();
    match parts.as_slice() {
        [stamp] => stamp.len() >= 13 && stamp.bytes().all(|b| b.is_ascii_digit()),
        [stamp, suffix] => {
            stamp.len() >= 13
                && stamp.bytes().all(|b| b.is_ascii_digit())
                && suffix.len() == 2
                && suffix.bytes().all(|b| b.is_ascii_digit())
        }
        [stamp, seq, rand_hex] => {
            stamp.len() >= 13
                && stamp.bytes().all(|b| b.is_ascii_digit())
                && seq.len() >= 6
                && seq.bytes().all(|b| b.is_ascii_digit())
                && rand_hex.len() == 32
                && rand_hex.bytes().all(|b| b.is_ascii_hexdigit())
        }
        _ => false,
    }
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
                if is_managed_backup_filename(name) {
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

fn next_backup_path(backups_dir: &Path) -> PathBuf {
    let stamp = current_epoch_millis();
    let seq = BACKUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_tag = Uuid::new_v4().simple();
    backups_dir.join(format!("backup_{stamp:016}_{seq:06}_{rand_tag}.aegis.json"))
}

fn write_backup_bytes(data_dir: &Path, bytes: &[u8]) -> Result<(), FfiError> {
    let backups_dir = backups_dir_path(data_dir);
    ensure_private_dir(&backups_dir)?;
    let backup_path = next_backup_path(&backups_dir);
    atomic_write(&backup_path, bytes)?;
    prune_old_backups(&backups_dir, MAX_VAULT_BACKUPS)?;
    Ok(())
}

/// Backs up the existing `vault.aegis.json` before overwriting, keeping at most [`MAX_VAULT_BACKUPS`].
pub fn backup_existing_vault(data_dir: &Path) -> Result<(), FfiError> {
    let vault_path = vault_file_path(data_dir);
    if !vault_path.is_file() {
        return Ok(());
    }

    let existing_bytes = read_file_bounded(&vault_path, MAX_VAULT_JSON_BYTES)?;
    write_backup_bytes(data_dir, &existing_bytes)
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

fn try_decrypt_legacy_v1_sync_meta(cipher: &[u8], open_password: &str) -> Option<SyncMeta> {
    if sync_meta_cipher_version(cipher) != Some(SYNC_META_CIPHER_VERSION_V1) {
        return None;
    }
    let prk = hkdf_sha256_extract(LEGACY_V1_SYNC_META_SALT, open_password.as_bytes());
    let okm = hkdf_sha256_expand(&prk, LEGACY_V1_SYNC_META_INFO, SYNC_KEY_LEN).ok()?;
    if okm.len() != SYNC_KEY_LEN {
        return None;
    }
    let mut key_bytes = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    key_bytes.copy_from_slice(&okm);
    let legacy_key = MasterKey::from_bytes(*key_bytes);
    decrypt_sync_meta(cipher, &legacy_key).ok()
}

/// Reads and decrypts `vault.aegis.json` from `data_dir`, enforcing an encrypted vault under
/// [`ScryptPolicy::LocalVault`] and returning both the database and [`VaultKeyMaterial`].
pub fn load_vault_db_with_key(
    data_dir: &Path,
    password: &str,
) -> Result<(VaultDb, VaultKeyMaterial), FfiError> {
    let path = vault_file_path(data_dir);
    if !path.is_file() {
        return Err(FfiError::VaultNotFound);
    }
    let raw = read_file_bounded(&path, MAX_VAULT_JSON_BYTES)?;
    Ok(decrypt_encrypted_aegis_vault_with_key(
        &raw,
        password,
        ScryptPolicy::LocalVault,
    )?)
}

/// Loads `sync_meta.enc` during `open_vault`, permitting a one-time read-only compatibility
/// fallback for legacy `FKSM\x01` password-derived sidecars before `open_password` is wiped.
///
/// Returns `Ok((None, false))` only when `sync_meta.enc` does not exist. System I/O failures
/// map to [`FfiError::IoError`]; oversized, truncated, wrong-version, or tampered sidecars map
/// to [`FfiError::SyncMetaCorrupted`].
pub fn load_sync_meta_for_open(
    data_dir: &Path,
    master_key: &MasterKey,
    open_password: &str,
) -> Result<(Option<SyncMeta>, bool), FfiError> {
    let meta_path = sync_meta_file_path(data_dir);
    let cipher = match File::open(&meta_path) {
        Ok(file) => {
            let meta_len = file.metadata()?.len();
            if meta_len > MAX_SYNC_META_BYTES as u64 {
                return Err(FfiError::SyncMetaCorrupted {
                    detail: format!(
                        "sync_meta.enc exceeds maximum allowed size of {MAX_SYNC_META_BYTES} bytes"
                    ),
                });
            }
            let limit = (MAX_SYNC_META_BYTES as u64).saturating_add(1);
            let mut buf = Zeroizing::new(Vec::with_capacity(
                usize::try_from(meta_len).unwrap_or(0).min(64 * 1024),
            ));
            file.take(limit).read_to_end(&mut buf)?;
            if buf.len() > MAX_SYNC_META_BYTES {
                return Err(FfiError::SyncMetaCorrupted {
                    detail: format!(
                        "sync_meta.enc grew beyond maximum allowed size of {MAX_SYNC_META_BYTES} bytes"
                    ),
                });
            }
            buf
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => return Ok((None, false)),
        Err(io_err) => return Err(FfiError::from(io_err)),
    };

    let version = sync_meta_cipher_version(&cipher);
    match decrypt_sync_meta(&cipher, master_key) {
        Ok(meta) => Ok((Some(meta), version == Some(SYNC_META_CIPHER_VERSION_V1))),
        Err(primary_err) => {
            if version == Some(SYNC_META_CIPHER_VERSION_V1) {
                if let Some(migrated) = try_decrypt_legacy_v1_sync_meta(&cipher, open_password) {
                    return Ok((Some(migrated), true));
                }
            }
            Err(FfiError::SyncMetaCorrupted {
                detail: primary_err.to_string(),
            })
        }
    }
}

/// Atomically renames a corrupt `sync_meta.enc` to `sync_meta.enc.corrupt.<unix_ms>` (appending
/// a UUID on name collision) so recovery never silently deletes forensic evidence.
pub fn archive_corrupt_sync_meta(data_dir: &Path) -> Result<Option<PathBuf>, FfiError> {
    let meta_path = sync_meta_file_path(data_dir);
    if !meta_path.exists() {
        return Ok(None);
    }
    let stamp = current_epoch_millis();
    let mut archive_path = data_dir.join(format!("{SYNC_META_FILE_NAME}.corrupt.{stamp}"));
    if archive_path.exists() {
        archive_path = data_dir.join(format!(
            "{SYNC_META_FILE_NAME}.corrupt.{stamp}.{}",
            Uuid::new_v4()
        ));
    }
    rename_with_backoff(&meta_path, &archive_path)?;
    sync_parent_dir(data_dir)?;
    Ok(Some(archive_path))
}

/// Encrypts `meta` as `FKSM\x02` under `master_key` and atomically writes `sync_meta.enc`.
pub fn write_sync_meta(
    data_dir: &Path,
    meta: &SyncMeta,
    master_key: &MasterKey,
) -> Result<(), FfiError> {
    let encrypted = Zeroizing::new(encrypt_sync_meta(meta, master_key)?);
    atomic_write(&sync_meta_file_path(data_dir), &encrypted)
}

fn create_vault_rollback_snapshot(
    data_dir: &Path,
    vault_path: &Path,
) -> Result<Option<PathBuf>, FfiError> {
    if !vault_path.is_file() {
        return Ok(None);
    }
    let rollback_path = data_dir.join(format!(".vault.rollback.{}.tmp", Uuid::new_v4()));
    if fs::hard_link(vault_path, &rollback_path).is_ok() {
        return Ok(Some(rollback_path));
    }
    let existing = read_file_bounded(vault_path, MAX_VAULT_JSON_BYTES)?;
    let staged = write_staged_temp(data_dir, "vault.rollback", &existing)?;
    Ok(Some(staged))
}

/// Pre-stages both new files on disk (verifying disk space upfront with `sync_all`), creates a
/// zero-extra-space hardlink rollback snapshot of `vault.aegis.json`, and commits both renames.
///
/// If renaming `sync_meta.enc` fails and rollback fails, returns
/// [`PersistError::CriticalRollbackFailed`] without swallowing the error.
fn commit_two_files_atomically(
    data_dir: &Path,
    new_vault_bytes: &[u8],
    new_meta_bytes: &[u8],
) -> Result<(), PersistError> {
    ensure_private_dir(data_dir)?;
    let vault_path = vault_file_path(data_dir);
    let meta_path = sync_meta_file_path(data_dir);

    let vault_tmp = write_staged_temp(data_dir, VAULT_FILE_NAME, new_vault_bytes)?;
    let meta_tmp = match write_staged_temp(data_dir, SYNC_META_FILE_NAME, new_meta_bytes) {
        Ok(path) => path,
        Err(err) => {
            let _ = fs::remove_file(&vault_tmp);
            return Err(PersistError::Recoverable(err));
        }
    };

    let rollback_path = match create_vault_rollback_snapshot(data_dir, &vault_path) {
        Ok(path) => path,
        Err(err) => {
            let _ = fs::remove_file(&vault_tmp);
            let _ = fs::remove_file(&meta_tmp);
            return Err(PersistError::Recoverable(err));
        }
    };

    if let Err(err) = rename_with_backoff(&vault_tmp, &vault_path) {
        let _ = fs::remove_file(&vault_tmp);
        let _ = fs::remove_file(&meta_tmp);
        if let Some(rb) = &rollback_path {
            let _ = fs::remove_file(rb);
        }
        return Err(PersistError::Recoverable(err));
    }

    if let Err(meta_err) = rename_with_backoff(&meta_tmp, &meta_path) {
        let _ = fs::remove_file(&meta_tmp);
        let rollback_res = match &rollback_path {
            Some(rb) => rename_with_backoff(rb, &vault_path),
            None => match fs::remove_file(&vault_path) {
                Ok(()) => Ok(()),
                Err(io_err) if io_err.kind() == ErrorKind::NotFound => Ok(()),
                Err(io_err) => Err(FfiError::from(io_err)),
            },
        };
        if let Err(rb_err) = rollback_res {
            return Err(PersistError::CriticalRollbackFailed(FfiError::InternalError {
                detail: format!(
                    "sync_meta commit failed ({meta_err}) and vault rollback failed ({rb_err}); session force-locked"
                ),
            }));
        }
        let _ = sync_parent_dir(data_dir);
        return Err(PersistError::Recoverable(meta_err));
    }

    if let Some(rb) = &rollback_path {
        let _ = fs::remove_file(rb);
    }
    let _ = sync_parent_dir(data_dir);
    Ok(())
}

/// Persists dirty vault and/or sync metadata parts atomically using the active
/// [`VaultKeyMaterial`] (no `scrypt` re-execution on routine saves).
pub fn persist_session_if_dirty(
    data_dir: &Path,
    session: &mut VaultSession,
    key_material: &VaultKeyMaterial,
) -> Result<(), PersistError> {
    match (session.is_vault_dirty(), session.is_meta_dirty()) {
        (true, true) => {
            backup_existing_vault(data_dir)?;
            let vault_bytes = encrypt_aegis_vault_with_key_material(session.db(), key_material)
                .map_err(FfiError::from)?;
            let meta_bytes = Zeroizing::new(
                encrypt_sync_meta(session.sync_meta(), key_material.master_key())
                    .map_err(FfiError::from)?,
            );
            commit_two_files_atomically(data_dir, &vault_bytes, &meta_bytes)?;
            session.mark_saved();
        }
        (true, false) => {
            backup_existing_vault(data_dir)?;
            let vault_bytes = encrypt_aegis_vault_with_key_material(session.db(), key_material)
                .map_err(FfiError::from)?;
            atomic_write(&vault_file_path(data_dir), &vault_bytes)?;
            session.mark_vault_saved();
        }
        (false, true) => {
            write_sync_meta(data_dir, session.sync_meta(), key_material.master_key())?;
            session.mark_meta_saved();
        }
        (false, false) => {}
    }
    Ok(())
}

/// Encrypts both `vault.aegis.json` and `sync_meta.enc` under `new_key_material` and commits
/// both files atomically via pre-staged temps and hardlink rollback.
///
/// Returns the encrypted vault bytes so callers can commit in-memory credentials **immediately**
/// before rotating managed backups.
pub fn commit_rotated_credentials(
    data_dir: &Path,
    session: &mut VaultSession,
    new_key_material: &VaultKeyMaterial,
) -> Result<Zeroizing<Vec<u8>>, PersistError> {
    let new_vault_bytes = encrypt_aegis_vault_with_key_material(session.db(), new_key_material)
        .map_err(FfiError::from)?;
    let new_meta_bytes = Zeroizing::new(
        encrypt_sync_meta(session.sync_meta(), new_key_material.master_key())
            .map_err(FfiError::from)?,
    );
    commit_two_files_atomically(data_dir, &new_vault_bytes, &new_meta_bytes)?;
    session.mark_saved();
    Ok(new_vault_bytes)
}

/// Replaces managed old-password backups **after** writing a fresh baseline backup under the
/// new password (eliminating the zero-backup window while never deleting user-named files).
pub fn rotate_backups_after_password_change(
    data_dir: &Path,
    new_vault_bytes: &[u8],
) -> Result<(), FfiError> {
    let backups_dir = backups_dir_path(data_dir);
    let old_backups = list_sorted_backup_paths(&backups_dir)?;
    ensure_private_dir(&backups_dir)?;
    let baseline_path = next_backup_path(&backups_dir);
    atomic_write(&baseline_path, new_vault_bytes)?;
    for path in old_backups {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(FfiError::from(err)),
        }
    }
    Ok(())
}

/// Persists a newly created vault and its initial `FKSM\x02` `sync_meta.enc` atomically.
pub fn force_save_new_session(
    data_dir: &Path,
    session: &mut VaultSession,
    key_material: &VaultKeyMaterial,
) -> Result<(), PersistError> {
    let _ = commit_rotated_credentials(data_dir, session, key_material)?;
    Ok(())
}
