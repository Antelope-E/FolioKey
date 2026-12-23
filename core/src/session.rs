use std::collections::{BTreeMap, HashSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{
    decrypt_aegis_vault, deduplicate_entry_uuids, deduplicate_group_uuids, encrypt_aegis_vault,
    normalize_vault_db,
};
use crate::error::{CoreError, Result};
use crate::folder::{
    build_folder_tree, build_folder_tree_with_options, FolderTree, FolderTreeOptions,
};
use crate::model::{VaultDb, VaultEntry, AEGIS_DB_VERSION};
use crate::ops::{
    advance_hotp_counter, delete_entry, delete_folder_prefix, ensure_group_path, merge_vault_db,
    rename_folder_prefix, upsert_entry, ImportConflictPolicy, ImportSummary,
};
use crate::otp::{generate_otp_for_entry, OtpOutput};
use crate::sync::{
    bootstrap_sync_meta, derive_valid_folder_children, merge_sync_state, monotonic_local_ts,
    normalize_parent_path, prune_tombstones, record_entry_delete, record_entry_upsert,
    record_group_upsert, sanitize_folder_bucket_items, sanitize_order_items,
    sync_meta_after_bulk_change, OrderedListSyncState, SyncMergeReport, SyncMeta,
    DEFAULT_TOMBSTONE_RETENTION_SECS, MAX_FOLDER_ORDER_BUCKETS,
};
use crate::sync_protocol::{SyncSnapshotEnvelope, SYNC_PROTOCOL_VERSION};

/// Redacted entry summary DTO safe for list rendering and IPC transfer.
///
/// Never contains `secret`, `pin`, or `note` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySummary {
    pub uuid: String,
    pub entry_type: String,
    pub name: String,
    pub issuer: String,
    pub favorite: bool,
    pub has_note: bool,
    pub icon: Option<String>,
    pub icon_mime: Option<String>,
    pub groups: Vec<String>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
    pub counter: Option<u64>,
}

impl From<&VaultEntry> for EntrySummary {
    fn from(entry: &VaultEntry) -> Self {
        Self {
            uuid: entry.uuid.clone(),
            entry_type: entry.entry_type.clone(),
            name: entry.name.clone(),
            issuer: entry.issuer.clone(),
            favorite: entry.favorite,
            has_note: !entry.note.is_empty(),
            icon: entry.icon.clone(),
            icon_mime: entry.icon_mime.clone(),
            groups: entry.groups.clone(),
            digits: (entry.info.digits > 0).then_some(entry.info.digits),
            period: entry.info.period,
            counter: entry.info.counter,
        }
    }
}

/// Per-entry OTP generation snapshot allowing single-entry degradation without failing the vault.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryOtpSnapshot {
    pub uuid: String,
    pub result: std::result::Result<OtpOutput, String>,
    #[serde(default)]
    pub next_code: Option<String>,
}

impl fmt::Debug for EntryOtpSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryOtpSnapshot")
            .field("uuid", &self.uuid)
            .field("result", &self.result)
            .field("next_code", &self.next_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Zeroize for EntryOtpSnapshot {
    fn zeroize(&mut self) {
        self.uuid.zeroize();
        match &mut self.result {
            Ok(otp) => otp.zeroize(),
            Err(err) => err.zeroize(),
        }
        self.next_code.zeroize();
    }
}

impl Drop for EntryOtpSnapshot {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for EntryOtpSnapshot {}

fn build_otp_snapshot(entry: &VaultEntry, unix_ts: u64) -> EntryOtpSnapshot {
    let current = generate_otp_for_entry(entry, unix_ts);
    let next_code = match &current {
        Ok(OtpOutput::Totp(totp)) => {
            let next_ts = unix_ts.saturating_add(totp.period);
            match generate_otp_for_entry(entry, next_ts) {
                Ok(OtpOutput::Totp(next_totp)) => Some(next_totp.code.clone()),
                _ => None,
            }
        }
        _ => None,
    };
    EntryOtpSnapshot {
        uuid: entry.uuid.clone(),
        result: current.map_err(|e| e.to_string()),
        next_code,
    }
}

/// Stateful in-memory vault session coordinating [`VaultDb`], [`SyncMeta`], and dirty state.
pub struct VaultSession {
    db: VaultDb,
    meta: SyncMeta,
    vault_dirty: bool,
    meta_dirty: bool,
    device_id: String,
}

impl fmt::Debug for VaultSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultSession")
            .field("device_id", &self.device_id)
            .field("vault_dirty", &self.vault_dirty)
            .field("meta_dirty", &self.meta_dirty)
            .field("entry_count", &self.db.entries.len())
            .field("group_count", &self.db.groups.len())
            .finish()
    }
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        self.clear_sensitive_state();
    }
}

impl VaultSession {
    fn clear_sensitive_state(&mut self) {
        self.db.zeroize();
        self.meta.zeroize();
        self.device_id.zeroize();
        self.vault_dirty = false;
        self.meta_dirty = false;
    }

    /// Creates an empty vault session for `device_id`.
    pub fn new_empty(device_id: impl Into<String>) -> Self {
        let device_id = device_id.into();
        let db = VaultDb::new_empty();
        let meta = SyncMeta::new(device_id.clone());
        Self {
            db,
            meta,
            vault_dirty: false,
            meta_dirty: false,
            device_id,
        }
    }

    /// Opens a session from an already decrypted [`VaultDb`] and optional [`SyncMeta`].
    ///
    /// When `meta` is `None`, sync metadata is bootstrapped from `db` at `now_unix`. If
    /// bootstrapping or reconciliation initializes/updates metadata for existing items,
    /// `is_meta_dirty()` returns `true` while `is_vault_dirty()` remains `false`.
    pub fn open(
        mut db: VaultDb,
        meta: Option<SyncMeta>,
        device_id: impl Into<String>,
        now_unix: u64,
    ) -> Self {
        let device_id = device_id.into();
        let groups_reassigned = deduplicate_group_uuids(&mut db);
        let uuids_reassigned = deduplicate_entry_uuids(&mut db);
        let (mut sync_meta, mut meta_dirty) = match meta {
            Some(mut existing) => {
                existing.device_id = device_id.clone();
                let changed = sync_meta_after_bulk_change(&db, &mut existing, now_unix);
                (existing, changed)
            }
            None => {
                let bootstrapped = bootstrap_sync_meta(&db, &device_id, now_unix);
                let has_items = !db.entries.is_empty() || !db.groups.is_empty();
                (bootstrapped, has_items)
            }
        };
        if prune_tombstones(&mut sync_meta, now_unix, DEFAULT_TOMBSTONE_RETENTION_SECS) > 0 {
            meta_dirty = true;
        }
        Self {
            db,
            meta: sync_meta,
            vault_dirty: groups_reassigned || uuids_reassigned,
            meta_dirty,
            device_id,
        }
    }

    /// Creates an isolated copy-on-write snapshot for transactional mutations.
    ///
    /// Dropping the returned clone without committing automatically zeroizes all cloned secrets.
    pub fn clone_for_tx(&self) -> Self {
        Self {
            db: self.db.clone(),
            meta: self.meta.clone(),
            vault_dirty: self.vault_dirty,
            meta_dirty: self.meta_dirty,
            device_id: self.device_id.clone(),
        }
    }

    /// Returns the local device identifier associated with this session.
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Returns `true` if either the vault database or sync metadata has unsaved modifications.
    pub fn is_dirty(&self) -> bool {
        self.vault_dirty || self.meta_dirty
    }

    /// Returns `true` if the vault database itself has unsaved modifications.
    pub fn is_vault_dirty(&self) -> bool {
        self.vault_dirty
    }

    /// Returns `true` if the sync metadata sidecar has unsaved modifications.
    pub fn is_meta_dirty(&self) -> bool {
        self.meta_dirty
    }

    /// Clears both vault and sync metadata dirty flags.
    pub fn mark_saved(&mut self) {
        self.vault_dirty = false;
        self.meta_dirty = false;
    }

    /// Clears only the vault database dirty flag.
    pub fn mark_vault_saved(&mut self) {
        self.vault_dirty = false;
    }

    /// Clears only the sync metadata dirty flag.
    pub fn mark_meta_saved(&mut self) {
        self.meta_dirty = false;
    }

    /// Returns a read-only reference to the underlying [`VaultDb`].
    pub fn db(&self) -> &VaultDb {
        &self.db
    }

    /// Returns a read-only reference to the current [`SyncMeta`].
    pub fn sync_meta(&self) -> &SyncMeta {
        &self.meta
    }

    /// Explicitly locks, zeroizes, and clears all in-memory vault and metadata state.
    pub fn lock(mut self) {
        self.clear_sensitive_state();
    }

    /// Lists redacted summaries for all entries in the vault.
    pub fn list_summaries(&self) -> Vec<EntrySummary> {
        self.db.entries.iter().map(EntrySummary::from).collect()
    }

    /// Retrieves a full [`VaultEntry`] (including secret material) by UUID for explicit viewing/editing.
    pub fn get_entry_detail(&self, entry_uuid: &str) -> Result<VaultEntry> {
        self.db
            .entries
            .iter()
            .find(|e| e.uuid == entry_uuid)
            .cloned()
            .ok_or_else(|| CoreError::EntryNotFound(entry_uuid.to_owned()))
    }

    /// Searches entries case-insensitively by `name` or `issuer`, returning redacted summaries.
    pub fn search_summaries(&self, query: &str) -> Vec<EntrySummary> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return self.list_summaries();
        }
        let needle = trimmed.to_lowercase();
        self.db
            .entries
            .iter()
            .filter(|entry| {
                entry.name.to_lowercase().contains(&needle)
                    || entry.issuer.to_lowercase().contains(&needle)
            })
            .map(EntrySummary::from)
            .collect()
    }

    /// Builds the virtual nested folder tree using default options.
    pub fn build_folder_tree(&self) -> FolderTree {
        build_folder_tree(&self.db)
    }

    /// Builds the virtual nested folder tree with explicit [`FolderTreeOptions`].
    pub fn build_folder_tree_with_options(&self, options: FolderTreeOptions) -> FolderTree {
        build_folder_tree_with_options(&self.db, options)
    }

    /// Generates an OTP snapshot (including `next_code` for TOTP/Steam) for a single entry.
    pub fn generate_entry_otp(&self, entry_uuid: &str, unix_ts: u64) -> Result<EntryOtpSnapshot> {
        let entry = self
            .db
            .entries
            .iter()
            .find(|e| e.uuid == entry_uuid)
            .ok_or_else(|| CoreError::EntryNotFound(entry_uuid.to_owned()))?;
        Ok(build_otp_snapshot(entry, unix_ts))
    }

    /// Generates OTP codes for every entry in the vault at `unix_ts`.
    ///
    /// For valid `TOTP` and `Steam` entries, `next_code` is populated for `unix_ts + period`.
    /// For `HOTP`, unsupported, or invalid entries, `next_code` is `None` and errors degrade
    /// to `Err(message)` on that single snapshot without interrupting the rest of the vault.
    pub fn generate_all_otps(&self, unix_ts: u64) -> Vec<EntryOtpSnapshot> {
        self.db
            .entries
            .iter()
            .map(|entry| build_otp_snapshot(entry, unix_ts))
            .collect()
    }

    /// Validates and inserts/updates an entry, refreshing [`SyncMeta`] and dirty flags only on change.
    pub fn upsert_entry(&mut self, entry: VaultEntry, now_unix: u64) -> Result<String> {
        let prev = self.db.entries.iter().find(|e| e.uuid == entry.uuid).cloned();
        let uuid = upsert_entry(&mut self.db, entry)?;
        if let Some(stored) = self.db.entries.iter().find(|e| e.uuid == uuid) {
            let entry_changed = prev.as_ref().is_none_or(|p| p != stored);
            if entry_changed {
                self.vault_dirty = true;
            }
            if record_entry_upsert(&mut self.meta, stored, now_unix) {
                self.meta_dirty = true;
            }
        }
        Ok(uuid)
    }

    /// Returns the synchronized entry UUID ordering list (if configured).
    pub fn get_entry_order(&self) -> Vec<String> {
        self.meta
            .entry_order
            .as_ref()
            .map(|state| state.items.clone())
            .unwrap_or_default()
    }

    /// Returns a map from normalized `parent_path` (`""` for root) to ordered direct child folder paths.
    pub fn get_folder_orders(&self) -> BTreeMap<String, Vec<String>> {
        self.meta
            .folder_orders
            .iter()
            .map(|(k, v)| (k.clone(), v.items.clone()))
            .collect()
    }

    /// Sets the synchronized entry ordering list.
    ///
    /// Only marks `meta_dirty = true` (never `vault_dirty`) so dragging never triggers full vault
    /// `scrypt` re-encryption or backup rotation. Returns `true` if metadata changed.
    pub fn set_entry_order(&mut self, items: Vec<String>, now_unix: u64) -> bool {
        let valid_ids: HashSet<&str> = self.db.entries.iter().map(|e| e.uuid.as_str()).collect();
        let cleaned = sanitize_order_items(&items, &valid_ids);

        let prev_ts = self.meta.entry_order.as_ref().map(|s| s.updated_at);
        match &self.meta.entry_order {
            Some(existing) if existing.items == cleaned => return false,
            None if cleaned.is_empty() => return false,
            _ => {}
        }

        self.meta.entry_order = Some(OrderedListSyncState {
            items: cleaned,
            updated_at: monotonic_local_ts(now_unix, prev_ts),
            updated_by: self.device_id.clone(),
        });
        self.meta_dirty = true;
        true
    }

    /// Sets the synchronized child folder ordering for a normalized `parent_path` bucket (`""` for root).
    ///
    /// Only marks `meta_dirty = true` (never `vault_dirty`). Removes the bucket when empty. Returns
    /// `true` if metadata changed.
    pub fn set_folder_order(
        &mut self,
        parent_path: String,
        items: Vec<String>,
        now_unix: u64,
    ) -> bool {
        let norm_parent = normalize_parent_path(&parent_path);
        let valid_children = derive_valid_folder_children(&self.db);
        let cleaned = valid_children
            .get(&norm_parent)
            .map(|valid_set| sanitize_folder_bucket_items(&items, valid_set))
            .unwrap_or_default();

        if cleaned.is_empty() {
            if self.meta.folder_orders.remove(&norm_parent).is_some() {
                self.meta_dirty = true;
                return true;
            }
            return false;
        }

        if self
            .meta
            .folder_orders
            .get(&norm_parent)
            .is_some_and(|existing| existing.items == cleaned)
        {
            return false;
        }

        if !self.meta.folder_orders.contains_key(&norm_parent)
            && self.meta.folder_orders.len() >= MAX_FOLDER_ORDER_BUCKETS
        {
            return false;
        }

        let prev_ts = self
            .meta
            .folder_orders
            .get(&norm_parent)
            .map(|s| s.updated_at);
        self.meta.folder_orders.insert(
            norm_parent,
            OrderedListSyncState {
                items: cleaned,
                updated_at: monotonic_local_ts(now_unix, prev_ts),
                updated_by: self.device_id.clone(),
            },
        );
        self.meta_dirty = true;
        true
    }

    /// Deletes an entry by UUID, records a deletion tombstone in [`SyncMeta`], prunes `entry_order`,
    /// and marks dirty.
    pub fn delete_entry(&mut self, entry_uuid: &str, now_unix: u64) -> Result<VaultEntry> {
        let removed = delete_entry(&mut self.db, entry_uuid)?;
        record_entry_delete(&mut self.meta, entry_uuid, now_unix);
        if let Some(ref mut order) = self.meta.entry_order {
            let before = order.items.len();
            order.items.retain(|id| id != entry_uuid);
            if order.items.len() != before {
                order.updated_at = monotonic_local_ts(now_unix, Some(order.updated_at));
                order.updated_by = self.device_id.clone();
            }
        }
        self.vault_dirty = true;
        self.meta_dirty = true;
        Ok(removed)
    }

    /// Increments an HOTP entry's counter, refreshes [`SyncMeta`], and marks the session dirty.
    pub fn advance_hotp_counter(&mut self, entry_uuid: &str, now_unix: u64) -> Result<u64> {
        let next = advance_hotp_counter(&mut self.db, entry_uuid)?;
        self.vault_dirty = true;
        if let Some(stored) = self.db.entries.iter().find(|e| e.uuid == entry_uuid) {
            if record_entry_upsert(&mut self.meta, stored, now_unix) {
                self.meta_dirty = true;
            }
        }
        Ok(next)
    }

    /// Ensures a normalized group path exists, updates [`SyncMeta`], and marks dirty if created.
    pub fn ensure_group_path(&mut self, raw_path: &str, now_unix: u64) -> Result<String> {
        let before_count = self.db.groups.len();
        let uuid = ensure_group_path(&mut self.db, raw_path)?;
        if self.db.groups.len() > before_count {
            self.vault_dirty = true;
            if let Some(group) = self.db.groups.iter().find(|g| g.uuid == uuid) {
                if record_group_upsert(&mut self.meta, group, now_unix) {
                    self.meta_dirty = true;
                }
            }
        }
        Ok(uuid)
    }

    /// Renames a virtual folder prefix, cascade-updates `folder_orders`, reconciles [`SyncMeta`],
    /// and marks dirty when changed.
    pub fn rename_folder_prefix(
        &mut self,
        old_prefix: &str,
        new_prefix: &str,
        now_unix: u64,
    ) -> Result<usize> {
        let renamed = rename_folder_prefix(&mut self.db, old_prefix, new_prefix)?;
        if renamed > 0 {
            self.vault_dirty = true;
            let meta_reconciled = sync_meta_after_bulk_change(&self.db, &mut self.meta, now_unix);
            let orders_reconciled = self.rewrite_folder_orders_on_rename(old_prefix, new_prefix, now_unix);
            if meta_reconciled || orders_reconciled {
                self.meta_dirty = true;
            }
        }
        Ok(renamed)
    }

    /// Deletes a virtual folder prefix (preserving entries), prunes `folder_orders`, reconciles
    /// [`SyncMeta`], and marks dirty.
    pub fn delete_folder_prefix(&mut self, prefix: &str, now_unix: u64) -> Result<usize> {
        let deleted = delete_folder_prefix(&mut self.db, prefix)?;
        if deleted > 0 {
            self.vault_dirty = true;
            let meta_reconciled = sync_meta_after_bulk_change(&self.db, &mut self.meta, now_unix);
            let orders_pruned = self.prune_folder_orders_on_delete(prefix, now_unix);
            if meta_reconciled || orders_pruned {
                self.meta_dirty = true;
            }
        }
        Ok(deleted)
    }

    fn rewrite_folder_orders_on_rename(
        &mut self,
        old_prefix: &str,
        new_prefix: &str,
        now_unix: u64,
    ) -> bool {
        if self.meta.folder_orders.is_empty() {
            return false;
        }
        let old_norm = normalize_parent_path(old_prefix);
        let new_norm = normalize_parent_path(new_prefix);
        if old_norm.is_empty() || new_norm.is_empty() || old_norm == new_norm {
            return false;
        }

        let old_parent = split_parent_path(&old_norm);
        let new_parent = split_parent_path(&new_norm);
        let old_child_bucket_prefix = format!("{old_norm}/");
        let valid_children = derive_valid_folder_children(&self.db);

        let mut acc: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut moved_from_old_parent = false;

        for (raw_key, bucket) in &self.meta.folder_orders {
            let key_norm = normalize_parent_path(raw_key);
            if key_norm == old_norm || key_norm.starts_with(&old_child_bucket_prefix) {
                let new_key = rewrite_folder_prefixed_path(&key_norm, &old_norm, &new_norm);
                let mapped = bucket
                    .items
                    .iter()
                    .map(|item| {
                        rewrite_folder_prefixed_path(
                            &normalize_parent_path(item),
                            &old_norm,
                            &new_norm,
                        )
                    });
                acc.entry(new_key).or_default().extend(mapped);
                continue;
            }

            if key_norm == old_parent && old_parent != new_parent {
                let mut filtered = Vec::with_capacity(bucket.items.len());
                for item in &bucket.items {
                    let item_norm = normalize_parent_path(item);
                    if item_norm == old_norm {
                        moved_from_old_parent = true;
                    } else {
                        filtered.push(rewrite_folder_prefixed_path(
                            &item_norm, &old_norm, &new_norm,
                        ));
                    }
                }
                acc.entry(key_norm).or_default().extend(filtered);
                continue;
            }

            let mapped = bucket.items.iter().map(|item| {
                rewrite_folder_prefixed_path(&normalize_parent_path(item), &old_norm, &new_norm)
            });
            acc.entry(key_norm).or_default().extend(mapped);
        }

        if old_parent != new_parent
            && (moved_from_old_parent || acc.get(&new_parent).is_some_and(|v| !v.is_empty()))
        {
            acc.entry(new_parent).or_default().push(new_norm);
        }

        let mut next_orders: BTreeMap<String, OrderedListSyncState> = BTreeMap::new();
        for (parent_path, items) in acc {
            if next_orders.len() >= MAX_FOLDER_ORDER_BUCKETS {
                break;
            }
            let Some(valid_set) = valid_children.get(&parent_path) else {
                continue;
            };
            let cleaned = sanitize_folder_bucket_items(&items, valid_set);
            if cleaned.is_empty() {
                continue;
            }
            let unchanged = self
                .meta
                .folder_orders
                .get(&parent_path)
                .filter(|prev| prev.items == cleaned);
            let state = match unchanged {
                Some(prev) => prev.clone(),
                None => {
                    let prev_ts = self
                        .meta
                        .folder_orders
                        .get(&parent_path)
                        .map(|p| p.updated_at);
                    OrderedListSyncState {
                        items: cleaned,
                        updated_at: monotonic_local_ts(now_unix, prev_ts),
                        updated_by: self.device_id.clone(),
                    }
                }
            };
            next_orders.insert(parent_path, state);
        }

        if next_orders != self.meta.folder_orders {
            self.meta.folder_orders = next_orders;
            true
        } else {
            false
        }
    }

    fn prune_folder_orders_on_delete(&mut self, prefix: &str, now_unix: u64) -> bool {
        if self.meta.folder_orders.is_empty() {
            return false;
        }
        let norm = normalize_parent_path(prefix);
        if norm.is_empty() {
            return false;
        }
        let child_prefix = format!("{norm}/");
        let valid_children = derive_valid_folder_children(&self.db);

        let mut next_orders: BTreeMap<String, OrderedListSyncState> = BTreeMap::new();
        for (raw_key, prev) in &self.meta.folder_orders {
            let key_norm = normalize_parent_path(raw_key);
            if key_norm == norm || key_norm.starts_with(&child_prefix) {
                continue;
            }
            let Some(valid_set) = valid_children.get(&key_norm) else {
                continue;
            };
            let filtered: Vec<String> = prev
                .items
                .iter()
                .map(|item| normalize_parent_path(item))
                .filter(|item| !item.is_empty() && item != &norm && !item.starts_with(&child_prefix))
                .collect();
            let cleaned = sanitize_folder_bucket_items(&filtered, valid_set);
            if cleaned.is_empty() {
                continue;
            }
            let state = if cleaned == prev.items && raw_key == &key_norm {
                prev.clone()
            } else {
                OrderedListSyncState {
                    items: cleaned,
                    updated_at: monotonic_local_ts(now_unix, Some(prev.updated_at)),
                    updated_by: self.device_id.clone(),
                }
            };
            next_orders.insert(key_norm, state);
        }

        if next_orders != self.meta.folder_orders {
            self.meta.folder_orders = next_orders;
            true
        } else {
            false
        }
    }

    /// Validates, normalizes, and merges an already-decrypted [`VaultDb`] into this session.
    pub fn merge_decrypted_vault_db(
        &mut self,
        mut incoming: VaultDb,
        policy: ImportConflictPolicy,
        now_unix: u64,
    ) -> Result<ImportSummary> {
        if !(1..=AEGIS_DB_VERSION).contains(&incoming.version) {
            return Err(CoreError::UnsupportedDbVersion(incoming.version));
        }
        normalize_vault_db(&mut incoming);
        let extra_before = self.db.extra.len();
        let summary = merge_vault_db(&mut self.db, incoming, policy);
        if summary.added > 0
            || summary.updated > 0
            || summary.duplicated > 0
            || summary.groups_added > 0
            || self.db.extra.len() != extra_before
        {
            self.vault_dirty = true;
        }
        if sync_meta_after_bulk_change(&self.db, &mut self.meta, now_unix) {
            self.meta_dirty = true;
        }
        Ok(summary)
    }

    /// Decrypts and merges an external Aegis vault JSON payload into the active session.
    pub fn import_aegis_vault(
        &mut self,
        json_bytes: &[u8],
        password: impl AsRef<str>,
        policy: ImportConflictPolicy,
        now_unix: u64,
    ) -> Result<ImportSummary> {
        let incoming = decrypt_aegis_vault(json_bytes, password)?;
        self.merge_decrypted_vault_db(incoming, policy, now_unix)
    }

    /// Applies a deterministic bidirectional LAN sync against a remote snapshot.
    pub fn apply_remote_sync(
        &mut self,
        remote_db: &VaultDb,
        remote_meta: &SyncMeta,
        now_unix: u64,
    ) -> SyncMergeReport {
        let report =
            merge_sync_state(&mut self.db, &mut self.meta, remote_db, remote_meta, now_unix);
        if !report.entries_added.is_empty()
            || !report.entries_updated.is_empty()
            || !report.entries_deleted.is_empty()
            || !report.groups_added.is_empty()
            || !report.groups_updated.is_empty()
            || !report.groups_deleted.is_empty()
            || !report.conflict_copy_uuids.is_empty()
        {
            self.vault_dirty = true;
        }
        if report.meta_changed {
            self.meta_dirty = true;
        }
        report
    }

    /// Builds a [`SyncSnapshotEnvelope`] for authenticated LAN synchronization.
    pub fn export_sync_envelope(
        &self,
        device_id: &str,
        now_unix: u64,
    ) -> Result<SyncSnapshotEnvelope> {
        if device_id.trim().is_empty() {
            return Err(CoreError::InvalidSyncProtocol(
                "sync snapshot envelope device_id must not be empty".to_owned(),
            ));
        }
        let mut meta = self.meta.clone();
        meta.device_id = device_id.to_owned();
        Ok(SyncSnapshotEnvelope {
            protocol_version: SYNC_PROTOCOL_VERSION,
            device_id: device_id.to_owned(),
            sent_at_unix: now_unix,
            db: self.db.clone(),
            meta,
        })
    }

    /// Exports the current in-memory database as a standard encrypted Aegis Vault v1 JSON byte stream.
    pub fn export_aegis_encrypted(&self, password: impl AsRef<str>) -> Result<Vec<u8>> {
        encrypt_aegis_vault(&self.db, password)
    }
}

fn split_parent_path(norm_path: &str) -> String {
    match norm_path.rsplit_once('/') {
        Some((parent, _)) => parent.to_owned(),
        None => String::new(),
    }
}

fn rewrite_folder_prefixed_path(path: &str, old_norm: &str, new_norm: &str) -> String {
    if path == old_norm {
        return new_norm.to_owned();
    }
    let prefix_slash = format!("{old_norm}/");
    if let Some(rest) = path.strip_prefix(&prefix_slash) {
        format!("{new_norm}/{rest}")
    } else {
        path.to_owned()
    }
}
