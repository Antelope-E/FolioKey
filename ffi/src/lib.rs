#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]

uniffi::setup_scaffolding!();

pub mod storage;
pub mod sync_client;
pub mod types;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use foliokey_core::{
    create_vault_key_material, export_otpauth_uri, group_path_depth, is_encrypted_aegis_vault,
    normalize_group_path_lossless, parse_otpauth_uri, verify_password_against_key_material,
    FolderNode, ImportConflictPolicy, OtpInfo, OtpOutput, OtpSecret, PairingPayload, SyncMeta,
    VaultDb, VaultEntry, VaultKeyMaterial, VaultSession, DEFAULT_TOTP_PERIOD, MAX_FOLDER_DEPTH,
    MAX_VAULT_JSON_BYTES, STEAM_DIGITS, SYNC_KEY_LEN,
};
use qrcode::{Color, QrCode};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{
    archive_corrupt_sync_meta, backup_existing_vault, commit_rotated_credentials,
    force_save_new_session, load_sync_meta_for_open, load_vault_db_with_key,
    persist_session_if_dirty, rotate_backups_after_password_change, sweep_stale_tmp_files,
    vault_exists_in_dir, write_sync_meta, PersistError,
};
use crate::sync_client::{execute_pairing, execute_sync_exchange, SignalConnection};
pub use crate::types::{
    FfiDeleteFolderMode, FfiEntryInput, FfiError, FfiFolderNode, FfiFolderOrderBucket,
    FfiFolderTree, FfiImportSummary, FfiOtpSnapshot, FfiOtpType, FfiPairedPeerResult,
    FfiPairingInfo, FfiQrMatrix, FfiSignalEvent, FfiSyncReport, FfiVaultEntry,
};

struct UnlockedState {
    session: VaultSession,
    data_dir: PathBuf,
    key_material: VaultKeyMaterial,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        self.key_material.zeroize();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn entry_to_ffi(entry: &VaultEntry, db: &VaultDb, meta: &SyncMeta) -> FfiVaultEntry {
    let group_names: HashMap<&str, &str> = db
        .groups
        .iter()
        .map(|g| (g.uuid.as_str(), g.name.as_str()))
        .collect();

    let mut groups: Vec<String> = Vec::new();
    for group_uuid in &entry.groups {
        if let Some(&name) = group_names.get(group_uuid.as_str()) {
            let owned = name.to_owned();
            if !groups.contains(&owned) {
                groups.push(owned);
            }
        }
    }

    let otp_type = FfiOtpType::from_core_str(&entry.entry_type);
    let default_digits = match otp_type {
        FfiOtpType::Steam => STEAM_DIGITS,
        FfiOtpType::Totp | FfiOtpType::Hotp => 6,
        FfiOtpType::Other => 0,
    };
    let digits = if entry.info.digits > 0 {
        entry.info.digits
    } else {
        default_digits
    };
    let period = entry
        .info
        .period
        .unwrap_or(DEFAULT_TOTP_PERIOD)
        .min(u64::from(u32::MAX)) as u32;
    let counter = entry.info.counter.unwrap_or(0);
    let algorithm = if entry.info.algo.trim().is_empty() {
        "SHA1".to_owned()
    } else {
        entry.info.algo.trim().to_ascii_uppercase()
    };
    let updated_at = meta
        .entries
        .get(&entry.uuid)
        .map(|s| s.updated_at)
        .unwrap_or(0);

    FfiVaultEntry {
        uuid: entry.uuid.clone(),
        otp_type,
        name: entry.name.clone(),
        issuer: entry.issuer.clone(),
        note: entry.note.clone(),
        favorite: entry.favorite,
        groups,
        digits,
        period,
        counter,
        algorithm,
        updated_at,
    }
}

fn snapshot_to_ffi(
    snap: &foliokey_core::EntryOtpSnapshot,
    entry: &VaultEntry,
) -> FfiOtpSnapshot {
    let default_digits = if entry.entry_type.eq_ignore_ascii_case("steam") {
        STEAM_DIGITS
    } else {
        6
    };
    let digits = if entry.info.digits > 0 {
        entry.info.digits
    } else {
        default_digits
    };

    match &snap.result {
        Ok(OtpOutput::Totp(totp)) => FfiOtpSnapshot {
            uuid: snap.uuid.clone(),
            code: Some(totp.code.clone()),
            next_code: snap.next_code.clone(),
            remaining_secs: totp.remaining_seconds,
            period: totp.period.min(u64::from(u32::MAX)) as u32,
            digits,
            error: None,
        },
        Ok(OtpOutput::Hotp { code, .. }) => FfiOtpSnapshot {
            uuid: snap.uuid.clone(),
            code: Some(code.clone()),
            next_code: None,
            remaining_secs: 0,
            period: 0,
            digits,
            error: None,
        },
        Err(err_msg) => FfiOtpSnapshot {
            uuid: snap.uuid.clone(),
            code: None,
            next_code: None,
            remaining_secs: 0,
            period: entry
                .info
                .period
                .unwrap_or(0)
                .min(u64::from(u32::MAX)) as u32,
            digits,
            error: Some(err_msg.clone()),
        },
    }
}

fn folder_node_to_ffi(root: &FolderNode) -> FfiFolderNode {
    enum ConvertFrame<'a> {
        Enter(&'a FolderNode),
        Assemble {
            name: String,
            full_path: String,
            direct_count: u32,
            total_count: u32,
            child_count: usize,
        },
    }

    let mut stack: Vec<ConvertFrame<'_>> = vec![ConvertFrame::Enter(root)];
    let mut results: Vec<FfiFolderNode> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            ConvertFrame::Enter(node) => {
                stack.push(ConvertFrame::Assemble {
                    name: node.name.clone(),
                    full_path: node.full_path.clone(),
                    direct_count: node.entry_uuids.len() as u32,
                    total_count: node.unique_entry_count() as u32,
                    child_count: node.children.len(),
                });
                for child in node.children.iter().rev() {
                    stack.push(ConvertFrame::Enter(child));
                }
            }
            ConvertFrame::Assemble {
                name,
                full_path,
                direct_count,
                total_count,
                child_count,
            } => {
                let start = results.len().saturating_sub(child_count);
                let children = results.split_off(start);
                results.push(FfiFolderNode {
                    name,
                    full_path,
                    direct_count,
                    total_count,
                    children,
                });
            }
        }
    }

    results.pop().unwrap_or_else(|| FfiFolderNode {
        name: root.name.clone(),
        full_path: root.full_path.clone(),
        direct_count: root.entry_uuids.len() as u32,
        total_count: root.unique_entry_count() as u32,
        children: Vec::new(),
    })
}

fn persist_err_to_ffi(err: PersistError) -> FfiError {
    match err {
        PersistError::Recoverable(inner) | PersistError::CriticalRollbackFailed(inner) => inner,
    }
}

fn resolve_group_uuids(
    session: &mut VaultSession,
    group_paths: &[String],
    now: u64,
) -> Result<Vec<String>, FfiError> {
    let mut group_uuids = Vec::new();
    for raw_path in group_paths {
        let lossless = normalize_group_path_lossless(raw_path);
        if lossless.is_empty() {
            continue;
        }
        // Preserve references to pre-existing historical groups (even deeper than MAX_FOLDER_DEPTH).
        let group_uuid = if let Some(existing) = session
            .db()
            .groups
            .iter()
            .find(|g| normalize_group_path_lossless(&g.name) == lossless)
        {
            existing.uuid.clone()
        } else {
            session.ensure_group_path(raw_path, now)?
        };
        if !group_uuids.contains(&group_uuid) {
            group_uuids.push(group_uuid);
        }
    }
    Ok(group_uuids)
}

fn build_vault_entry_from_input(
    uuid: String,
    input: &FfiEntryInput,
    existing: Option<&VaultEntry>,
    group_uuids: Vec<String>,
) -> Result<VaultEntry, FfiError> {
    // Non-standard OTP types (e.g. yandex, motp): preserve entry_type, info, icon, and extra verbatim.
    if let Some(prev) = existing {
        if FfiOtpType::from_core_str(&prev.entry_type) == FfiOtpType::Other {
            return Ok(VaultEntry {
                entry_type: prev.entry_type.clone(),
                uuid,
                name: input.name.clone(),
                issuer: input.issuer.clone(),
                note: input.note.clone(),
                favorite: input.favorite,
                icon: prev.icon.clone(),
                icon_mime: prev.icon_mime.clone(),
                info: prev.info.clone(),
                groups: group_uuids,
                extra: prev.extra.clone(),
            });
        }
    }

    let core_type = input.otp_type.as_core_str().ok_or_else(|| FfiError::InvalidInput {
        detail: "cannot create or convert a standard entry using FfiOtpType::Other".to_owned(),
    })?;

    let secret = match input.secret.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                if let Some(prev) = existing {
                    prev.info.secret.clone()
                } else {
                    return Err(FfiError::InvalidInput {
                        detail: "secret is required when creating a new entry".to_owned(),
                    });
                }
            } else {
                OtpSecret::new(trimmed)
            }
        }
        None => {
            if let Some(prev) = existing {
                prev.info.secret.clone()
            } else {
                return Err(FfiError::InvalidInput {
                    detail: "secret is required when creating a new entry".to_owned(),
                });
            }
        }
    };

    let algo = input
        .algorithm
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SHA1")
        .to_ascii_uppercase();

    let (digits, period, counter) = match input.otp_type {
        FfiOtpType::Totp => {
            let d = input.digits.unwrap_or(6);
            let p = input.period.unwrap_or(DEFAULT_TOTP_PERIOD as u32);
            (d, Some(u64::from(p)), None)
        }
        FfiOtpType::Hotp => {
            let d = input.digits.unwrap_or(6);
            let c = input
                .counter
                .unwrap_or_else(|| existing.and_then(|prev| prev.info.counter).unwrap_or(0));
            (d, None, Some(c))
        }
        FfiOtpType::Steam => {
            let d = input.digits.unwrap_or(STEAM_DIGITS);
            let p = input.period.unwrap_or(DEFAULT_TOTP_PERIOD as u32);
            (d, Some(u64::from(p)), None)
        }
        FfiOtpType::Other => {
            return Err(FfiError::InvalidInput {
                detail: "cannot create or convert a standard entry using FfiOtpType::Other"
                    .to_owned(),
            });
        }
    };

    Ok(VaultEntry {
        entry_type: core_type.to_owned(),
        uuid,
        name: input.name.clone(),
        issuer: input.issuer.clone(),
        note: input.note.clone(),
        favorite: input.favorite,
        icon: existing.and_then(|prev| prev.icon.clone()),
        icon_mime: existing.and_then(|prev| prev.icon_mime.clone()),
        info: OtpInfo {
            secret,
            algo,
            digits,
            period,
            counter,
            pin: existing.and_then(|prev| prev.info.pin.clone()),
            extra: existing
                .map(|prev| prev.info.extra.clone())
                .unwrap_or_default(),
        },
        groups: group_uuids,
        extra: existing
            .map(|prev| prev.extra.clone())
            .unwrap_or_default(),
    })
}

/// Thread-safe unlocked vault handle exposed to Android via UniFFI.
#[derive(uniffi::Object)]
pub struct FolioKeySession {
    state: Mutex<Option<UnlockedState>>,
}

impl FolioKeySession {
    /// Executes a transactional copy-on-write mutation against a cloned [`VaultSession`].
    ///
    /// On recoverable write failure, the clone is dropped and zeroized while the live session
    /// stays clean. On fatal rollback failure, the live session is force-locked and zeroized.
    fn with_unlocked_tx<F, R>(&self, f: F) -> Result<R, FfiError>
    where
        F: FnOnce(&mut VaultSession) -> Result<R, FfiError>,
    {
        let mut guard = self.state.lock().map_err(|_| FfiError::InternalError {
            detail: "session lock poisoned".to_owned(),
        })?;
        let unlocked = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        let mut tx_session = unlocked.session.clone_for_tx();
        let outcome = f(&mut tx_session)?;

        match persist_session_if_dirty(&unlocked.data_dir, &mut tx_session, &unlocked.key_material)
        {
            Ok(()) => {
                unlocked.session = tx_session;
                Ok(outcome)
            }
            Err(PersistError::Recoverable(err)) => Err(err),
            Err(PersistError::CriticalRollbackFailed(err)) => {
                let _ = guard.take();
                Err(err)
            }
        }
    }

    fn with_unlocked_read<F, R>(&self, f: F) -> Result<R, FfiError>
    where
        F: FnOnce(&UnlockedState) -> Result<R, FfiError>,
    {
        let guard = self.state.lock().map_err(|_| FfiError::InternalError {
            detail: "session lock poisoned".to_owned(),
        })?;
        let unlocked = guard.as_ref().ok_or(FfiError::VaultLocked)?;
        f(unlocked)
    }
}

#[uniffi::export]
impl FolioKeySession {
    /// Creates and initializes a new encrypted vault in `data_dir`.
    #[uniffi::constructor]
    pub fn create_new_vault(
        data_dir: String,
        password: String,
        device_id: String,
    ) -> Result<Arc<Self>, FfiError> {
        let password = Zeroizing::new(password);
        if data_dir.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "data_dir must not be empty".to_owned(),
            });
        }
        if password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "password must not be empty".to_owned(),
            });
        }
        if device_id.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "device_id must not be empty".to_owned(),
            });
        }

        let dir_path = PathBuf::from(&data_dir);
        if vault_exists_in_dir(&dir_path) {
            return Err(FfiError::InvalidInput {
                detail: "vault already exists in data_dir".to_owned(),
            });
        }

        fs::create_dir_all(&dir_path)?;
        let key_material = create_vault_key_material(&*password)?;
        drop(password);

        let mut session = VaultSession::new_empty(device_id);
        force_save_new_session(&dir_path, &mut session, &key_material)
            .map_err(persist_err_to_ffi)?;

        Ok(Arc::new(Self {
            state: Mutex::new(Some(UnlockedState {
                session,
                data_dir: dir_path,
                key_material,
            })),
        }))
    }

    /// Decrypts and opens an existing encrypted vault in `data_dir`.
    #[uniffi::constructor]
    pub fn open_vault(
        data_dir: String,
        password: String,
        device_id: String,
    ) -> Result<Arc<Self>, FfiError> {
        let password = Zeroizing::new(password);
        if data_dir.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "data_dir must not be empty".to_owned(),
            });
        }
        if password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "password must not be empty".to_owned(),
            });
        }
        if device_id.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "device_id must not be empty".to_owned(),
            });
        }

        let dir_path = PathBuf::from(&data_dir);
        let (db, key_material) = load_vault_db_with_key(&dir_path, &password)?;
        let _ = sweep_stale_tmp_files(&dir_path);
        let (existing_meta, needs_v2_upgrade) =
            load_sync_meta_for_open(&dir_path, key_material.master_key(), &password)?;
        // Immediately wipe the input password now that MasterKey and any legacy v1 migration are done.
        drop(password);

        let mut session = VaultSession::open(db, existing_meta, device_id, now_unix_secs());
        let meta_already_dirty = session.is_meta_dirty();
        persist_session_if_dirty(&dir_path, &mut session, &key_material)
            .map_err(persist_err_to_ffi)?;
        if needs_v2_upgrade && !meta_already_dirty {
            write_sync_meta(&dir_path, session.sync_meta(), key_material.master_key())?;
        }

        Ok(Arc::new(Self {
            state: Mutex::new(Some(UnlockedState {
                session,
                data_dir: dir_path,
                key_material,
            })),
        }))
    }

    /// Opens an encrypted vault after verifying the master password, archives a corrupted
    /// `sync_meta.enc` to `sync_meta.enc.corrupt.<unix_ms>`, and rebuilds a fresh `FKSM\x02`
    /// sidecar. If the password is wrong, no file on disk is touched.
    #[uniffi::constructor]
    pub fn open_vault_rebuild_sync_meta(
        data_dir: String,
        password: String,
        device_id: String,
    ) -> Result<Arc<Self>, FfiError> {
        let password = Zeroizing::new(password);
        if data_dir.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "data_dir must not be empty".to_owned(),
            });
        }
        if password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "password must not be empty".to_owned(),
            });
        }
        if device_id.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "device_id must not be empty".to_owned(),
            });
        }

        let dir_path = PathBuf::from(&data_dir);
        let (db, key_material) = load_vault_db_with_key(&dir_path, &password)?;
        drop(password);

        let _ = sweep_stale_tmp_files(&dir_path);
        let _ = archive_corrupt_sync_meta(&dir_path)?;

        let mut session = VaultSession::open(db, None, device_id, now_unix_secs());
        if session.is_vault_dirty() {
            backup_existing_vault(&dir_path)?;
            let _ = commit_rotated_credentials(&dir_path, &mut session, &key_material)
                .map_err(persist_err_to_ffi)?;
        } else {
            write_sync_meta(&dir_path, session.sync_meta(), key_material.master_key())?;
            session.mark_meta_saved();
        }

        Ok(Arc::new(Self {
            state: Mutex::new(Some(UnlockedState {
                session,
                data_dir: dir_path,
                key_material,
            })),
        }))
    }

    /// Locks the vault and immediately zeroizes all in-memory secrets, entries, and key material,
    /// even if the internal mutex was previously poisoned.
    pub fn lock(&self) {
        let mut guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let _ = guard.take();
    }

    /// Returns `true` if the vault session has been locked.
    pub fn is_locked(&self) -> bool {
        let guard = match self.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.is_none()
    }

    /// Changes the vault master password and atomically re-encrypts `vault.aegis.json` and
    /// `sync_meta.enc` with rollback safety, committing in-memory credentials before rotating
    /// managed backups.
    pub fn change_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), FfiError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        if current_password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "current_password must not be empty".to_owned(),
            });
        }
        if new_password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "new_password must not be empty".to_owned(),
            });
        }

        let mut guard = self.state.lock().map_err(|_| FfiError::InternalError {
            detail: "session lock poisoned".to_owned(),
        })?;
        let unlocked = guard.as_mut().ok_or(FfiError::VaultLocked)?;

        verify_password_against_key_material(&unlocked.key_material, &*current_password)?;
        drop(current_password);

        let new_key_material = create_vault_key_material(&*new_password)?;
        drop(new_password);

        let mut tx_session = unlocked.session.clone_for_tx();
        match commit_rotated_credentials(&unlocked.data_dir, &mut tx_session, &new_key_material) {
            Ok(new_vault_bytes) => {
                // Commit in memory immediately once both live files are atomically switched.
                unlocked.key_material = new_key_material;
                unlocked.session = tx_session;
                let _ = rotate_backups_after_password_change(&unlocked.data_dir, &new_vault_bytes);
                Ok(())
            }
            Err(PersistError::Recoverable(err)) => Err(err),
            Err(PersistError::CriticalRollbackFailed(err)) => {
                let _ = guard.take();
                Err(err)
            }
        }
    }

    /// Lists all entries in the vault without exposing plaintext `secret` material.
    pub fn list_entries(&self) -> Result<Vec<FfiVaultEntry>, FfiError> {
        self.with_unlocked_read(|unlocked| {
            let db = unlocked.session.db();
            let meta = unlocked.session.sync_meta();
            Ok(db
                .entries
                .iter()
                .map(|entry| entry_to_ffi(entry, db, meta))
                .collect())
        })
    }

    /// Generates current (and next-period for TOTP/Steam) OTP snapshots for all entries at `unix_ts`.
    pub fn get_all_otps(&self, unix_ts: u64) -> Result<Vec<FfiOtpSnapshot>, FfiError> {
        self.with_unlocked_read(|unlocked| {
            let db = unlocked.session.db();
            let snapshots = unlocked.session.generate_all_otps(unix_ts);
            let mut out = Vec::with_capacity(snapshots.len());
            for (snap, entry) in snapshots.iter().zip(db.entries.iter()) {
                out.push(snapshot_to_ffi(snap, entry));
            }
            Ok(out)
        })
    }

    /// Generates an OTP snapshot (including `next_code` for TOTP/Steam) for a single entry UUID.
    pub fn get_entry_otp(&self, uuid: String, unix_ts: u64) -> Result<FfiOtpSnapshot, FfiError> {
        self.with_unlocked_read(|unlocked| {
            let entry = unlocked
                .session
                .db()
                .entries
                .iter()
                .find(|e| e.uuid == uuid)
                .ok_or_else(|| FfiError::InvalidInput {
                    detail: format!("entry not found: {uuid}"),
                })?;
            let snap = unlocked.session.generate_entry_otp(&uuid, unix_ts)?;
            Ok(snapshot_to_ffi(&snap, entry))
        })
    }

    /// Builds the virtual nested folder tree with counts and favorites statistics.
    pub fn get_folder_tree(&self) -> Result<FfiFolderTree, FfiError> {
        self.with_unlocked_read(|unlocked| {
            let db = unlocked.session.db();
            let tree = unlocked.session.build_folder_tree();
            let favorite_count = db.entries.iter().filter(|e| e.favorite).count() as u32;
            Ok(FfiFolderTree {
                total_entries: db.entries.len() as u32,
                favorite_count,
                unfiled_count: tree.ungrouped_entry_uuids.len() as u32,
                roots: tree.roots.iter().map(folder_node_to_ffi).collect(),
            })
        })
    }

    /// Returns the synchronized entry UUID ordering list.
    pub fn get_entry_order(&self) -> Result<Vec<String>, FfiError> {
        self.with_unlocked_read(|unlocked| Ok(unlocked.session.get_entry_order()))
    }

    /// Returns all synchronized folder ordering buckets keyed by normalized `parent_path`.
    pub fn get_folder_orders(&self) -> Result<Vec<FfiFolderOrderBucket>, FfiError> {
        self.with_unlocked_read(|unlocked| {
            Ok(unlocked
                .session
                .get_folder_orders()
                .into_iter()
                .map(|(parent_path, items)| FfiFolderOrderBucket { parent_path, items })
                .collect())
        })
    }

    /// Updates the synchronized entry UUID ordering list and persists only `sync_meta.enc`.
    pub fn set_entry_order(&self, items: Vec<String>, now_unix: u64) -> Result<(), FfiError> {
        self.with_unlocked_tx(|session| {
            let _ = session.set_entry_order(items, now_unix);
            Ok(())
        })
    }

    /// Updates the synchronized folder child ordering bucket and persists only `sync_meta.enc`.
    pub fn set_folder_order(
        &self,
        parent_path: String,
        items: Vec<String>,
        now_unix: u64,
    ) -> Result<(), FfiError> {
        self.with_unlocked_tx(|session| {
            let _ = session.set_folder_order(parent_path, items, now_unix);
            Ok(())
        })
    }

    /// Adds a new OTP entry, persists atomically, and returns the redacted [`FfiVaultEntry`].
    pub fn add_entry(&self, input: FfiEntryInput) -> Result<FfiVaultEntry, FfiError> {
        let input = Zeroizing::new(input);
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let new_uuid = Uuid::new_v4().to_string();
            let group_uuids = resolve_group_uuids(session, &input.groups, now)?;
            let entry = build_vault_entry_from_input(new_uuid, &input, None, group_uuids)?;
            let saved_uuid = session.upsert_entry(entry, now)?;

            let db = session.db();
            let meta = session.sync_meta();
            let stored = db
                .entries
                .iter()
                .find(|e| e.uuid == saved_uuid)
                .ok_or_else(|| FfiError::InternalError {
                    detail: "added entry missing after upsert".to_owned(),
                })?;
            Ok(entry_to_ffi(stored, db, meta))
        })
    }

    /// Updates an existing OTP entry by UUID, preserving existing secret if `input.secret` is empty
    /// and preserving non-standard OTP payloads verbatim.
    pub fn update_entry(&self, uuid: String, input: FfiEntryInput) -> Result<FfiVaultEntry, FfiError> {
        let input = Zeroizing::new(input);
        self.with_unlocked_tx(|session| {
            let existing = session.get_entry_detail(&uuid)?;
            let now = now_unix_secs();
            let group_uuids = resolve_group_uuids(session, &input.groups, now)?;
            let entry = build_vault_entry_from_input(uuid, &input, Some(&existing), group_uuids)?;
            let saved_uuid = session.upsert_entry(entry, now)?;

            let db = session.db();
            let meta = session.sync_meta();
            let stored = db
                .entries
                .iter()
                .find(|e| e.uuid == saved_uuid)
                .ok_or_else(|| FfiError::InternalError {
                    detail: "updated entry missing after upsert".to_owned(),
                })?;
            Ok(entry_to_ffi(stored, db, meta))
        })
    }

    /// Deletes an entry by UUID, records a sync tombstone, and persists atomically.
    pub fn delete_entry(&self, uuid: String) -> Result<(), FfiError> {
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let _ = session.delete_entry(&uuid, now)?;
            Ok(())
        })
    }

    /// Toggles the `favorite` flag on an entry and persists atomically.
    pub fn toggle_favorite(&self, uuid: String) -> Result<bool, FfiError> {
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let mut entry = session.get_entry_detail(&uuid)?;
            entry.favorite = !entry.favorite;
            let next_fav = entry.favorite;
            let _ = session.upsert_entry(entry, now)?;
            Ok(next_fav)
        })
    }

    /// Advances an HOTP entry's counter by 1, persists atomically, and returns the new counter.
    pub fn increment_hotp(&self, uuid: String) -> Result<u64, FfiError> {
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            Ok(session.advance_hotp_counter(&uuid, now)?)
        })
    }

    /// Parses an `otpauth://` URI, assigns optional `groups`, inserts the entry, and persists.
    pub fn add_entry_from_otpauth_uri(
        &self,
        uri: String,
        groups: Vec<String>,
    ) -> Result<FfiVaultEntry, FfiError> {
        let uri = Zeroizing::new(uri);
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let mut entry = parse_otpauth_uri(&uri)?;
            if FfiOtpType::from_core_str(&entry.entry_type) == FfiOtpType::Other {
                return Err(FfiError::InvalidInput {
                    detail: "unsupported otp type in otpauth uri".to_owned(),
                });
            }
            let group_uuids = resolve_group_uuids(session, &groups, now)?;
            entry.groups = group_uuids;

            let saved_uuid = session.upsert_entry(entry, now)?;
            let db = session.db();
            let meta = session.sync_meta();
            let stored = db
                .entries
                .iter()
                .find(|e| e.uuid == saved_uuid)
                .ok_or_else(|| FfiError::InternalError {
                    detail: "parsed otpauth entry missing after upsert".to_owned(),
                })?;
            Ok(entry_to_ffi(stored, db, meta))
        })
    }

    /// Cascade-renames a virtual folder prefix along `/` segment boundaries and persists atomically.
    pub fn rename_folder(&self, old_prefix: String, new_prefix: String) -> Result<u32, FfiError> {
        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let renamed = session.rename_folder_prefix(&old_prefix, &new_prefix, now)?;
            Ok(renamed as u32)
        })
    }

    /// Deletes a virtual folder prefix, either unfiling entries or deleting entries within it.
    pub fn delete_folder(
        &self,
        prefix: String,
        mode: FfiDeleteFolderMode,
    ) -> Result<u32, FfiError> {
        if group_path_depth(&prefix) > MAX_FOLDER_DEPTH {
            return Err(FfiError::InvalidInput {
                detail: format!("folder path exceeds maximum depth of {MAX_FOLDER_DEPTH}"),
            });
        }
        let norm_prefix = normalize_group_path_lossless(&prefix);
        if norm_prefix.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "folder path must not be empty".to_owned(),
            });
        }

        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            if mode == FfiDeleteFolderMode::DeleteEntries {
                let child_prefix = format!("{norm_prefix}/");
                let matched_group_uuids: HashSet<String> = session
                    .db()
                    .groups
                    .iter()
                    .filter_map(|group| {
                        let g_norm = normalize_group_path_lossless(&group.name);
                        if g_norm == norm_prefix || g_norm.starts_with(&child_prefix) {
                            Some(group.uuid.clone())
                        } else {
                            None
                        }
                    })
                    .collect();

                if matched_group_uuids.is_empty() {
                    return Err(FfiError::InvalidInput {
                        detail: format!("group not found: {norm_prefix}"),
                    });
                }

                let entry_uuids: Vec<String> = session
                    .db()
                    .entries
                    .iter()
                    .filter(|entry| {
                        entry
                            .groups
                            .iter()
                            .any(|group_uuid| matched_group_uuids.contains(group_uuid))
                    })
                    .map(|entry| entry.uuid.clone())
                    .collect();

                for entry_uuid in entry_uuids {
                    let _ = session.delete_entry(&entry_uuid, now)?;
                }
            }

            let deleted_groups = session.delete_folder_prefix(&norm_prefix, now)?;
            Ok(deleted_groups as u32)
        })
    }

    /// Exports an entry's `otpauth://` URI as a QR code binary matrix (`1` = dark, `0` = light).
    pub fn export_entry_qr_matrix(&self, uuid: String) -> Result<FfiQrMatrix, FfiError> {
        self.with_unlocked_read(|unlocked| {
            let entry = unlocked.session.get_entry_detail(&uuid)?;
            let uri = export_otpauth_uri(&entry)?;
            let code = QrCode::new(uri.as_bytes()).map_err(|err| FfiError::InvalidInput {
                detail: format!("failed to encode qr matrix: {err}"),
            })?;
            let width = u32::try_from(code.width()).map_err(|_| FfiError::InternalError {
                detail: "qr matrix width overflow".to_owned(),
            })?;
            let modules = code
                .into_colors()
                .into_iter()
                .map(|c| match c {
                    Color::Dark => 1u8,
                    Color::Light => 0u8,
                })
                .collect();
            Ok(FfiQrMatrix { width, modules })
        })
    }

    /// Imports an Aegis JSON vault (encrypted with `import_password`, or plaintext when `None`).
    pub fn import_aegis_json(
        &self,
        raw_json_bytes: Vec<u8>,
        import_password: Option<String>,
        overwrite_existing: bool,
    ) -> Result<FfiImportSummary, FfiError> {
        let raw_json_bytes = Zeroizing::new(raw_json_bytes);
        let import_password = import_password.map(Zeroizing::new);
        if raw_json_bytes.len() > MAX_VAULT_JSON_BYTES {
            return Err(FfiError::InvalidInput {
                detail: format!(
                    "import vault file exceeds maximum allowed size of {MAX_VAULT_JSON_BYTES} bytes"
                ),
            });
        }

        let is_encrypted = is_encrypted_aegis_vault(&raw_json_bytes)?;
        let import_pw = if is_encrypted {
            match import_password {
                Some(pw) if !pw.is_empty() => pw,
                _ => {
                    return Err(FfiError::InvalidInput {
                        detail: "password is required to import an encrypted Aegis vault"
                            .to_owned(),
                    });
                }
            }
        } else {
            if import_password.as_ref().is_some_and(|pw| !pw.is_empty()) {
                return Err(FfiError::InvalidInput {
                    detail: "plaintext Aegis vault does not accept an import password".to_owned(),
                });
            }
            Zeroizing::new(String::new())
        };

        let policy = if overwrite_existing {
            ImportConflictPolicy::OverwriteExisting
        } else {
            ImportConflictPolicy::SkipExisting
        };

        self.with_unlocked_tx(|session| {
            let now = now_unix_secs();
            let summary = session.import_aegis_vault(&raw_json_bytes, &*import_pw, policy, now)?;
            Ok(FfiImportSummary {
                imported: summary.added as u32,
                updated: summary.updated as u32,
                skipped: summary.skipped as u32,
            })
        })
    }

    /// Exports the current vault as a standard Aegis Vault v1 encrypted JSON byte buffer.
    pub fn export_aegis_encrypted_json(&self, export_password: String) -> Result<Vec<u8>, FfiError> {
        let export_password = Zeroizing::new(export_password);
        if export_password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "export_password must not be empty".to_owned(),
            });
        }
        self.with_unlocked_read(|unlocked| {
            Ok(unlocked.session.export_aegis_encrypted(&*export_password)?)
        })
    }

    /// Executes an authenticated bidirectional LAN sync exchange against a desktop host.
    pub fn sync_with_desktop(
        &self,
        hosts: Vec<String>,
        port: u16,
        local_device_id: String,
        expected_server_device_id: String,
        mut link_key: Vec<u8>,
        now_unix: u64,
    ) -> Result<FfiSyncReport, FfiError> {
        if link_key.len() != SYNC_KEY_LEN {
            link_key.zeroize();
            return Err(FfiError::InvalidInput {
                detail: format!("link_key must be exactly {SYNC_KEY_LEN} bytes"),
            });
        }
        let mut key_arr = Zeroizing::new([0u8; SYNC_KEY_LEN]);
        key_arr.copy_from_slice(&link_key);
        link_key.zeroize();

        let local_envelope_bytes = self.with_unlocked_read(|unlocked| {
            let envelope = unlocked
                .session
                .export_sync_envelope(&local_device_id, now_unix)?;
            Ok(envelope.encode_zeroizing()?)
        })?;

        let (remote_env, conn) = execute_sync_exchange(
            &hosts,
            port,
            &local_device_id,
            &expected_server_device_id,
            &key_arr,
            &local_envelope_bytes,
            now_unix,
        )?;
        drop(local_envelope_bytes);

        let report = self.with_unlocked_tx(|session| {
            Ok(session.apply_remote_sync(remote_env.db(), remote_env.meta(), now_unix))
        })?;

        conn.send_ack()?;

        let local_changed = !report.entries_added.is_empty()
            || !report.entries_updated.is_empty()
            || !report.entries_deleted.is_empty()
            || !report.groups_added.is_empty()
            || !report.groups_updated.is_empty()
            || !report.groups_deleted.is_empty()
            || !report.conflict_copy_uuids.is_empty()
            || report.order_changed;

        Ok(FfiSyncReport {
            peer_device_id: expected_server_device_id,
            local_changed,
            entries_added: (report.entries_added.len() + report.conflict_copy_uuids.len()) as u32,
            entries_updated: report.entries_updated.len() as u32,
            entries_deleted: report.entries_deleted.len() as u32,
            synced_at_unix: now_unix,
        })
    }
}

/// Persistent reverse LAN signaling client with zeroized link key and fast cross-thread shutdown.
#[derive(uniffi::Object)]
pub struct FfiSignalClient {
    conn: SignalConnection,
}

#[uniffi::export]
impl FfiSignalClient {
    /// Connects to the first reachable desktop host, authenticates via `MSG_SIGNAL_INIT/ACCEPT`,
    /// and zeros the caller's `link_key` buffer immediately.
    #[uniffi::constructor]
    pub fn connect(
        hosts: Vec<String>,
        port: u16,
        local_device_id: String,
        expected_server_device_id: String,
        mut link_key: Vec<u8>,
        now_unix: u64,
    ) -> Result<Arc<Self>, FfiError> {
        if link_key.len() != SYNC_KEY_LEN {
            link_key.zeroize();
            return Err(FfiError::InvalidInput {
                detail: format!("link_key must be exactly {SYNC_KEY_LEN} bytes"),
            });
        }
        let mut key_arr = Zeroizing::new([0u8; SYNC_KEY_LEN]);
        key_arr.copy_from_slice(&link_key);
        link_key.zeroize();

        let conn = SignalConnection::connect(
            &hosts,
            port,
            &local_device_id,
            &expected_server_device_id,
            &key_arr,
            now_unix,
        )?;
        Ok(Arc::new(Self { conn }))
    }

    /// Blocks until a signal trigger, heartbeat ack, closed event, or error occurs.
    pub fn next_event(&self, heartbeat_interval_ms: u32) -> Result<FfiSignalEvent, FfiError> {
        self.conn.next_event(heartbeat_interval_ms)
    }

    /// Interrupts any blocked `next_event()` call and closes the signaling channel immediately.
    pub fn disconnect(&self) {
        self.conn.disconnect();
    }
}

/// Returns `true` if `vault.aegis.json` exists inside `data_dir`.
#[uniffi::export]
pub fn vault_exists(data_dir: String) -> bool {
    let trimmed = data_dir.trim();
    if trimmed.is_empty() {
        return false;
    }
    vault_exists_in_dir(&PathBuf::from(trimmed))
}

/// Parses and validates a `foliokey-pair://` QR URI without exposing the raw `pair_token`.
#[uniffi::export]
pub fn parse_pairing_uri(uri: String, now_unix: u64) -> Result<FfiPairingInfo, FfiError> {
    let uri = Zeroizing::new(uri);
    let payload = PairingPayload::from_uri(&uri)?;
    if payload.is_expired(now_unix) {
        return Err(FfiError::PairingExpired);
    }
    Ok(FfiPairingInfo {
        protocol_version: payload.protocol_version,
        server_device_id: payload.device_id.clone(),
        server_device_name: payload.device_name.clone(),
        hosts: payload.hosts.clone(),
        port: payload.port,
        expires_at_unix: payload.expires_at_unix,
    })
}

/// Completes desktop pairing from a scanned `foliokey-pair://` URI without needing vault unlock.
#[uniffi::export]
pub fn pair_with_desktop(
    uri: String,
    client_device_id: String,
    client_device_name: String,
    now_unix: u64,
) -> Result<FfiPairedPeerResult, FfiError> {
    let uri = Zeroizing::new(uri);
    execute_pairing(&uri, &client_device_id, &client_device_name, now_unix)
}

/// Parses an `otpauth://` URI into an [`FfiEntryInput`] preview for Android confirmation UI.
#[uniffi::export]
pub fn parse_otpauth_uri_preview(uri: String) -> Result<FfiEntryInput, FfiError> {
    let uri = Zeroizing::new(uri);
    let entry = parse_otpauth_uri(&uri)?;
    let otp_type = FfiOtpType::from_core_str(&entry.entry_type);
    if otp_type == FfiOtpType::Other {
        return Err(FfiError::InvalidInput {
            detail: "unsupported otp type in otpauth uri".to_owned(),
        });
    }
    let algo = if entry.info.algo.trim().is_empty() {
        "SHA1".to_owned()
    } else {
        entry.info.algo.trim().to_ascii_uppercase()
    };

    Ok(FfiEntryInput {
        otp_type,
        name: entry.name.clone(),
        issuer: entry.issuer.clone(),
        secret: Some(entry.info.secret.expose_secret().to_owned()),
        note: entry.note.clone(),
        favorite: entry.favorite,
        groups: Vec::new(),
        digits: (entry.info.digits > 0).then_some(entry.info.digits),
        period: entry
            .info
            .period
            .and_then(|p| u32::try_from(p).ok()),
        counter: entry.info.counter,
        algorithm: Some(algo),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_clears_unlocked_state_even_when_mutex_is_poisoned() {
        let key_material = match create_vault_key_material("PoisonTest!1") {
            Ok(km) => km,
            Err(_) => return,
        };
        let session = Arc::new(FolioKeySession {
            state: Mutex::new(Some(UnlockedState {
                session: VaultSession::new_empty("poison-dev"),
                data_dir: PathBuf::from("."),
                key_material,
            })),
        });

        let cloned = Arc::clone(&session);
        let handle = std::thread::spawn(move || {
            if let Ok(_guard) = cloned.state.lock() {
                std::panic::resume_unwind(Box::new("simulated mutex poison"));
            }
        });
        assert!(handle.join().is_err());
        assert!(session.state.is_poisoned());
        assert!(!session.is_locked());

        session.lock();
        assert!(session.is_locked());
        let cleared = match session.state.lock() {
            Ok(g) => g.is_none(),
            Err(p) => p.into_inner().is_none(),
        };
        assert!(cleared);
    }
}
