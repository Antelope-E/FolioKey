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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use foliokey_core::{
    export_otpauth_uri, parse_group_path, parse_otpauth_uri, FolderNode, ImportConflictPolicy,
    OtpInfo, OtpOutput, OtpSecret, PairingPayload, SyncMeta, VaultDb, VaultEntry, VaultSession,
    DEFAULT_TOTP_PERIOD, STEAM_DIGITS, SYNC_KEY_LEN,
};
use qrcode::{Color, QrCode};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::storage::{
    force_save_session, load_sync_meta_if_present, load_vault_db, persist_session_if_dirty,
    vault_exists_in_dir,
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
    password: Zeroizing<String>,
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: u8 = if a.len() == b.len() { 0 } else { 1 };
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= ab ^ bb;
    }
    diff == 0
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

    let otp_type = FfiOtpType::from_core_str(&entry.entry_type).unwrap_or(FfiOtpType::Totp);
    let default_digits = match otp_type {
        FfiOtpType::Steam => STEAM_DIGITS,
        FfiOtpType::Totp | FfiOtpType::Hotp => 6,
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
    snap: foliokey_core::EntryOtpSnapshot,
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

    match snap.result {
        Ok(OtpOutput::Totp(totp)) => FfiOtpSnapshot {
            uuid: snap.uuid,
            code: Some(totp.code),
            next_code: snap.next_code,
            remaining_secs: totp.remaining_seconds,
            period: totp.period.min(u64::from(u32::MAX)) as u32,
            digits,
            error: None,
        },
        Ok(OtpOutput::Hotp { code, .. }) => FfiOtpSnapshot {
            uuid: snap.uuid,
            code: Some(code),
            next_code: None,
            remaining_secs: 0,
            period: 0,
            digits,
            error: None,
        },
        Err(err_msg) => FfiOtpSnapshot {
            uuid: snap.uuid,
            code: None,
            next_code: None,
            remaining_secs: 0,
            period: entry
                .info
                .period
                .unwrap_or(0)
                .min(u64::from(u32::MAX)) as u32,
            digits,
            error: Some(err_msg),
        },
    }
}

fn folder_node_to_ffi(node: &FolderNode) -> FfiFolderNode {
    FfiFolderNode {
        name: node.name.clone(),
        full_path: node.full_path.clone(),
        direct_count: node.entry_uuids.len() as u32,
        total_count: node.unique_entry_count() as u32,
        children: node.children.iter().map(folder_node_to_ffi).collect(),
    }
}

fn resolve_group_uuids(
    session: &mut VaultSession,
    group_paths: &[String],
    now: u64,
) -> Result<Vec<String>, FfiError> {
    let mut group_uuids = Vec::new();
    for raw_path in group_paths {
        if parse_group_path(raw_path).is_empty() {
            continue;
        }
        let group_uuid = session.ensure_group_path(raw_path, now)?;
        if !group_uuids.contains(&group_uuid) {
            group_uuids.push(group_uuid);
        }
    }
    Ok(group_uuids)
}

fn build_vault_entry_from_input(
    uuid: String,
    input: FfiEntryInput,
    existing: Option<&VaultEntry>,
    group_uuids: Vec<String>,
) -> Result<VaultEntry, FfiError> {
    let secret = match input.secret {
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
            let p = input
                .period
                .unwrap_or(DEFAULT_TOTP_PERIOD as u32);
            (d, Some(u64::from(p)), None)
        }
        FfiOtpType::Hotp => {
            let d = input.digits.unwrap_or(6);
            let c = input.counter.unwrap_or_else(|| {
                existing.and_then(|prev| prev.info.counter).unwrap_or(0)
            });
            (d, None, Some(c))
        }
        FfiOtpType::Steam => {
            let d = input.digits.unwrap_or(STEAM_DIGITS);
            let p = input
                .period
                .unwrap_or(DEFAULT_TOTP_PERIOD as u32);
            (d, Some(u64::from(p)), None)
        }
    };

    Ok(VaultEntry {
        entry_type: input.otp_type.as_core_str().to_owned(),
        uuid,
        name: input.name,
        issuer: input.issuer,
        note: input.note,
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
                .unwrap_or_else(BTreeMap::new),
        },
        groups: group_uuids,
        extra: existing
            .map(|prev| prev.extra.clone())
            .unwrap_or_else(BTreeMap::new),
    })
}

/// Thread-safe unlocked vault handle exposed to Android via UniFFI.
#[derive(uniffi::Object)]
pub struct FolioKeySession {
    state: Mutex<Option<UnlockedState>>,
}

impl FolioKeySession {
    fn with_unlocked<F, R>(&self, f: F) -> Result<R, FfiError>
    where
        F: FnOnce(&mut UnlockedState) -> Result<R, FfiError>,
    {
        let mut guard = self.state.lock().map_err(|_| FfiError::InternalError {
            detail: "session lock poisoned".to_owned(),
        })?;
        let unlocked = guard.as_mut().ok_or(FfiError::VaultLocked)?;
        f(unlocked)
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
        let mut session = VaultSession::new_empty(device_id);
        force_save_session(&dir_path, &mut session, &password)?;

        Ok(Arc::new(Self {
            state: Mutex::new(Some(UnlockedState {
                session,
                data_dir: dir_path,
                password,
            })),
        }))
    }

    /// Decrypts and opens an existing vault in `data_dir`.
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
        if device_id.trim().is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "device_id must not be empty".to_owned(),
            });
        }

        let dir_path = PathBuf::from(&data_dir);
        let db = load_vault_db(&dir_path, &password)?;
        let existing_meta = load_sync_meta_if_present(&dir_path, &password);
        let mut session = VaultSession::open(db, existing_meta, device_id, now_unix_secs());
        persist_session_if_dirty(&dir_path, &mut session, &password)?;

        Ok(Arc::new(Self {
            state: Mutex::new(Some(UnlockedState {
                session,
                data_dir: dir_path,
                password,
            })),
        }))
    }

    /// Locks the vault and immediately zeroizes all in-memory secrets, entries, and passwords.
    pub fn lock(&self) {
        if let Ok(mut guard) = self.state.lock() {
            let _ = guard.take();
        }
    }

    /// Returns `true` if the vault session has been locked.
    pub fn is_locked(&self) -> bool {
        self.state
            .lock()
            .map(|guard| guard.is_none())
            .unwrap_or(true)
    }

    /// Changes the vault master password and atomically re-encrypts `vault.aegis.json` and `sync_meta.enc`.
    pub fn change_password(
        &self,
        current_password: String,
        new_password: String,
    ) -> Result<(), FfiError> {
        let current_password = Zeroizing::new(current_password);
        let new_password = Zeroizing::new(new_password);
        if new_password.is_empty() {
            return Err(FfiError::InvalidInput {
                detail: "new_password must not be empty".to_owned(),
            });
        }

        self.with_unlocked(|unlocked| {
            if !constant_time_eq_bytes(current_password.as_bytes(), unlocked.password.as_bytes()) {
                return Err(FfiError::InvalidPassword);
            }
            force_save_session(&unlocked.data_dir, &mut unlocked.session, &new_password)?;
            unlocked.password = new_password;
            Ok(())
        })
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
            for (snap, entry) in snapshots.into_iter().zip(db.entries.iter()) {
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
            Ok(snapshot_to_ffi(snap, entry))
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
        self.with_unlocked(|unlocked| {
            if unlocked.session.set_entry_order(items, now_unix) {
                persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            }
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
        self.with_unlocked(|unlocked| {
            if unlocked
                .session
                .set_folder_order(parent_path, items, now_unix)
            {
                persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            }
            Ok(())
        })
    }

    /// Adds a new OTP entry, persists atomically, and returns the redacted [`FfiVaultEntry`].
    pub fn add_entry(&self, input: FfiEntryInput) -> Result<FfiVaultEntry, FfiError> {
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let new_uuid = Uuid::new_v4().to_string();
            let group_uuids = resolve_group_uuids(&mut unlocked.session, &input.groups, now)?;
            let entry = build_vault_entry_from_input(new_uuid, input, None, group_uuids)?;
            let saved_uuid = unlocked.session.upsert_entry(entry, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;

            let db = unlocked.session.db();
            let meta = unlocked.session.sync_meta();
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

    /// Updates an existing OTP entry by UUID, preserving existing secret if `input.secret` is empty.
    pub fn update_entry(&self, uuid: String, input: FfiEntryInput) -> Result<FfiVaultEntry, FfiError> {
        self.with_unlocked(|unlocked| {
            let existing = unlocked.session.get_entry_detail(&uuid)?;
            let now = now_unix_secs();
            let group_uuids = resolve_group_uuids(&mut unlocked.session, &input.groups, now)?;
            let entry = build_vault_entry_from_input(uuid, input, Some(&existing), group_uuids)?;
            let saved_uuid = unlocked.session.upsert_entry(entry, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;

            let db = unlocked.session.db();
            let meta = unlocked.session.sync_meta();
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
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let _ = unlocked.session.delete_entry(&uuid, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            Ok(())
        })
    }

    /// Toggles the `favorite` flag on an entry and persists atomically.
    pub fn toggle_favorite(&self, uuid: String) -> Result<bool, FfiError> {
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let mut entry = unlocked.session.get_entry_detail(&uuid)?;
            entry.favorite = !entry.favorite;
            let next_fav = entry.favorite;
            let _ = unlocked.session.upsert_entry(entry, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            Ok(next_fav)
        })
    }

    /// Advances an HOTP entry's counter by 1, persists atomically, and returns the new counter.
    pub fn increment_hotp(&self, uuid: String) -> Result<u64, FfiError> {
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let next = unlocked.session.advance_hotp_counter(&uuid, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            Ok(next)
        })
    }

    /// Parses an `otpauth://` URI, assigns optional `groups`, inserts the entry, and persists.
    pub fn add_entry_from_otpauth_uri(
        &self,
        uri: String,
        groups: Vec<String>,
    ) -> Result<FfiVaultEntry, FfiError> {
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let mut entry = parse_otpauth_uri(&uri)?;
            let _ = FfiOtpType::from_core_str(&entry.entry_type)?;
            let group_uuids = resolve_group_uuids(&mut unlocked.session, &groups, now)?;
            entry.groups = group_uuids;

            let saved_uuid = unlocked.session.upsert_entry(entry, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;

            let db = unlocked.session.db();
            let meta = unlocked.session.sync_meta();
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
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let renamed = unlocked
                .session
                .rename_folder_prefix(&old_prefix, &new_prefix, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            Ok(renamed as u32)
        })
    }

    /// Deletes a virtual folder prefix, either unfiling entries or deleting entries within it.
    pub fn delete_folder(
        &self,
        prefix: String,
        mode: FfiDeleteFolderMode,
    ) -> Result<u32, FfiError> {
        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let segments = parse_group_path(&prefix);
            if segments.is_empty() {
                return Err(FfiError::InvalidInput {
                    detail: "folder path must not be empty".to_owned(),
                });
            }
            let norm_prefix = segments.join("/");

            if mode == FfiDeleteFolderMode::DeleteEntries {
                let child_prefix = format!("{norm_prefix}/");
                let matched_group_uuids: HashSet<String> = unlocked
                    .session
                    .db()
                    .groups
                    .iter()
                    .filter_map(|group| {
                        let g_norm = parse_group_path(&group.name).join("/");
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

                let entry_uuids: Vec<String> = unlocked
                    .session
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
                    let _ = unlocked.session.delete_entry(&entry_uuid, now)?;
                }
            }

            let deleted_groups = unlocked.session.delete_folder_prefix(&norm_prefix, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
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
        let import_pw = Zeroizing::new(import_password.unwrap_or_default());
        let policy = if overwrite_existing {
            ImportConflictPolicy::OverwriteExisting
        } else {
            ImportConflictPolicy::SkipExisting
        };

        self.with_unlocked(|unlocked| {
            let now = now_unix_secs();
            let summary =
                unlocked
                    .session
                    .import_aegis_vault(&raw_json_bytes, &*import_pw, policy, now)?;
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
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

        let report = self.with_unlocked(|unlocked| {
            let merge_report = unlocked.session.apply_remote_sync(
                remote_env.db(),
                remote_env.meta(),
                now_unix,
            );
            persist_session_if_dirty(&unlocked.data_dir, &mut unlocked.session, &unlocked.password)?;
            Ok(merge_report)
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
    execute_pairing(&uri, &client_device_id, &client_device_name, now_unix)
}

/// Parses an `otpauth://` URI into an [`FfiEntryInput`] preview for Android confirmation UI.
#[uniffi::export]
pub fn parse_otpauth_uri_preview(uri: String) -> Result<FfiEntryInput, FfiError> {
    let entry = parse_otpauth_uri(&uri)?;
    let otp_type = FfiOtpType::from_core_str(&entry.entry_type)?;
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
