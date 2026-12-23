use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{CoreError, Result};
use crate::folder::{
    group_path_depth_exceeds_max, normalize_group_path_lossless, parse_group_path,
    MAX_FOLDER_DEPTH,
};
use crate::model::{VaultDb, VaultEntry, VaultGroup};
use crate::otp::{decode_base32_secret, OtpAlgorithm, DEFAULT_TOTP_PERIOD, STEAM_DIGITS};

/// Conflict resolution strategy when merging an imported Aegis backup into an existing vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImportConflictPolicy {
    /// Keep the existing entry in the target vault and ignore the incoming duplicate UUID.
    SkipExisting,
    /// Replace the existing entry with the incoming entry sharing the same UUID.
    OverwriteExisting,
    /// Keep the existing entry and insert the incoming entry under a newly generated v4 UUID.
    KeepBoth,
}

/// Statistics returned by [`merge_vault_db`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSummary {
    pub added: usize,
    pub updated: usize,
    pub skipped: usize,
    pub duplicated: usize,
    pub groups_merged: usize,
    pub groups_added: usize,
}

fn normalize_folder_path(raw_path: &str) -> Result<String> {
    if group_path_depth_exceeds_max(raw_path) {
        return Err(CoreError::InvalidFolderPath(format!(
            "folder path exceeds maximum depth of {MAX_FOLDER_DEPTH}"
        )));
    }
    let segments = parse_group_path(raw_path);
    if segments.is_empty() {
        return Err(CoreError::InvalidFolderPath(raw_path.to_owned()));
    }
    Ok(segments.join("/"))
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen = HashSet::new();
    items.retain(|item| seen.insert(item.clone()));
}

/// Validates an entry's UUID, OTP type, Base32 secret, algorithm, digits, and period/counter.
pub fn validate_entry(entry: &VaultEntry) -> Result<()> {
    if entry.uuid.trim().is_empty() {
        return Err(CoreError::InvalidOtpParameters(
            "entry uuid must not be empty".to_owned(),
        ));
    }

    let _ = decode_base32_secret(entry.info.secret.expose_secret())?;

    match entry.entry_type.trim().to_ascii_lowercase().as_str() {
        "totp" => {
            let _ = OtpAlgorithm::parse(&entry.info.algo)?;
            if !(1..=10).contains(&entry.info.digits) {
                return Err(CoreError::InvalidOtpParameters(format!(
                    "digits must be between 1 and 10, got {}",
                    entry.info.digits
                )));
            }
            let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
            if period == 0 {
                return Err(CoreError::InvalidOtpParameters(
                    "TOTP period must be greater than zero".to_owned(),
                ));
            }
            Ok(())
        }
        "hotp" => {
            let _ = OtpAlgorithm::parse(&entry.info.algo)?;
            if !(1..=10).contains(&entry.info.digits) {
                return Err(CoreError::InvalidOtpParameters(format!(
                    "digits must be between 1 and 10, got {}",
                    entry.info.digits
                )));
            }
            if entry.info.counter.is_none() {
                return Err(CoreError::InvalidOtpParameters(
                    "HOTP entry is missing counter".to_owned(),
                ));
            }
            Ok(())
        }
        "steam" => {
            if !entry.info.algo.trim().is_empty() {
                let algo = OtpAlgorithm::parse(&entry.info.algo)?;
                if algo != OtpAlgorithm::Sha1 {
                    return Err(CoreError::InvalidOtpParameters(
                        "Steam OTP only supports SHA1".to_owned(),
                    ));
                }
            }
            if entry.info.digits != 0 && entry.info.digits != STEAM_DIGITS {
                return Err(CoreError::InvalidOtpParameters(format!(
                    "Steam OTP requires {STEAM_DIGITS} digits, got {}",
                    entry.info.digits
                )));
            }
            let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
            if period == 0 {
                return Err(CoreError::InvalidOtpParameters(
                    "Steam TOTP period must be greater than zero".to_owned(),
                ));
            }
            Ok(())
        }
        _ => Err(CoreError::UnsupportedOtpType(entry.entry_type.clone())),
    }
}

/// Validates and inserts or updates an entry by `uuid`, returning its `uuid`.
///
/// For existing non-standard OTP entries (e.g. `motp`, `yandex`) whose `entry_type` and `info`
/// are unchanged, metadata edits (`name`, `issuer`, `note`, `favorite`, `icon`, `groups`) are
/// permitted without rejecting the entry for unsupported OTP code generation.
pub fn upsert_entry(db: &mut VaultDb, entry: VaultEntry) -> Result<String> {
    let allow_nonstandard_metadata_edit = db
        .entries
        .iter()
        .find(|e| e.uuid == entry.uuid)
        .is_some_and(|existing| {
            let is_standard = matches!(
                existing.entry_type.trim().to_ascii_lowercase().as_str(),
                "totp" | "hotp" | "steam"
            );
            !is_standard && entry.entry_type == existing.entry_type && entry.info == existing.info
        });

    if !allow_nonstandard_metadata_edit {
        validate_entry(&entry)?;
    }

    let uuid = entry.uuid.clone();
    if let Some(existing) = db.entries.iter_mut().find(|e| e.uuid == uuid) {
        *existing = entry;
    } else {
        db.entries.push(entry);
    }
    Ok(uuid)
}

/// Deletes an entry by `uuid` and returns the removed [`VaultEntry`].
pub fn delete_entry(db: &mut VaultDb, entry_uuid: &str) -> Result<VaultEntry> {
    let idx = db
        .entries
        .iter()
        .position(|e| e.uuid == entry_uuid)
        .ok_or_else(|| CoreError::EntryNotFound(entry_uuid.to_owned()))?;
    Ok(db.entries.remove(idx))
}

/// Safely increments the counter of an HOTP entry by 1 using `checked_add`.
pub fn advance_hotp_counter(db: &mut VaultDb, entry_uuid: &str) -> Result<u64> {
    let entry = db
        .entries
        .iter_mut()
        .find(|e| e.uuid == entry_uuid)
        .ok_or_else(|| CoreError::EntryNotFound(entry_uuid.to_owned()))?;

    if !entry.entry_type.trim().eq_ignore_ascii_case("hotp") {
        return Err(CoreError::UnsupportedOtpType(entry.entry_type.clone()));
    }

    let current = entry.info.counter.ok_or_else(|| {
        CoreError::InvalidOtpParameters("HOTP entry is missing counter".to_owned())
    })?;
    let next = current
        .checked_add(1)
        .ok_or_else(|| CoreError::CounterOverflow(entry_uuid.to_owned()))?;
    entry.info.counter = Some(next);
    Ok(next)
}

/// Ensures a normalized group path exists in `db.groups`, reusing an existing group UUID or creating one.
pub fn ensure_group_path(db: &mut VaultDb, raw_path: &str) -> Result<String> {
    let normalized = normalize_folder_path(raw_path)?;
    if let Some(existing) = db
        .groups
        .iter()
        .find(|g| normalize_group_path_lossless(&g.name) == normalized)
    {
        return Ok(existing.uuid.clone());
    }

    let uuid = Uuid::new_v4().to_string();
    db.groups.push(VaultGroup {
        uuid: uuid.clone(),
        name: normalized,
        extra: BTreeMap::new(),
    });
    Ok(uuid)
}

/// Renames a virtual folder prefix across `db.groups` strictly on `/` segment boundaries.
///
/// For example, renaming `"开发"` to `"研发"` matches `"开发"` and `"开发/云服务"`, while leaving
/// `"开发者"` untouched. When renaming causes two groups to share the same normalized path,
/// they are merged and all `entry.groups` UUID references are remapped and deduplicated.
pub fn rename_folder_prefix(db: &mut VaultDb, old_prefix: &str, new_prefix: &str) -> Result<usize> {
    let old_norm = normalize_folder_path(old_prefix)?;
    let new_norm = normalize_folder_path(new_prefix)?;
    if old_norm == new_norm {
        return Ok(0);
    }
    if new_norm.starts_with(&format!("{old_norm}/")) {
        return Err(CoreError::InvalidFolderPath(format!(
            "cannot rename folder '{old_norm}' into its own descendant '{new_norm}'"
        )));
    }

    let old_child_prefix = format!("{old_norm}/");
    let mut planned_renames: Vec<Option<String>> = Vec::with_capacity(db.groups.len());
    let mut renamed_count = 0usize;

    for group in &db.groups {
        let g_norm = normalize_group_path_lossless(&group.name);
        if g_norm == old_norm {
            planned_renames.push(Some(new_norm.clone()));
            renamed_count += 1;
        } else if let Some(rest) = g_norm.strip_prefix(&old_child_prefix) {
            let candidate = format!("{new_norm}/{rest}");
            if group_path_depth_exceeds_max(&candidate) {
                return Err(CoreError::InvalidFolderPath(format!(
                    "renamed folder path exceeds maximum depth of {MAX_FOLDER_DEPTH}"
                )));
            }
            planned_renames.push(Some(candidate));
            renamed_count += 1;
        } else {
            planned_renames.push(None);
        }
    }

    if renamed_count == 0 {
        return Ok(0);
    }

    let mut was_renamed = Vec::with_capacity(planned_renames.len());
    for (group, target_name) in db.groups.iter_mut().zip(planned_renames) {
        if let Some(name) = target_name {
            group.name = name;
            was_renamed.push(true);
        } else {
            was_renamed.push(false);
        }
    }

    // Resolve path collisions, preferring pre-existing untouched groups as canonical UUIDs.
    let mut canonical_by_path: HashMap<String, String> = HashMap::new();
    for (group, &renamed) in db.groups.iter().zip(was_renamed.iter()) {
        if !renamed {
            let norm = normalize_group_path_lossless(&group.name);
            canonical_by_path
                .entry(norm)
                .or_insert_with(|| group.uuid.clone());
        }
    }
    for group in &db.groups {
        let norm = normalize_group_path_lossless(&group.name);
        canonical_by_path
            .entry(norm)
            .or_insert_with(|| group.uuid.clone());
    }

    let mut uuid_remap: HashMap<String, String> = HashMap::new();
    let mut kept_groups = Vec::with_capacity(db.groups.len());
    let mut kept_uuids = HashSet::new();

    for group in db.groups.drain(..) {
        let norm = normalize_group_path_lossless(&group.name);
        if let Some(canonical_uuid) = canonical_by_path.get(&norm) {
            if &group.uuid != canonical_uuid {
                uuid_remap.insert(group.uuid.clone(), canonical_uuid.clone());
                continue;
            }
        }
        if kept_uuids.insert(group.uuid.clone()) {
            kept_groups.push(group);
        }
    }
    db.groups = kept_groups;

    if !uuid_remap.is_empty() {
        for entry in &mut db.entries {
            for group_uuid in &mut entry.groups {
                if let Some(canonical) = uuid_remap.get(group_uuid) {
                    *group_uuid = canonical.clone();
                }
            }
            dedup_preserve_order(&mut entry.groups);
        }
    }

    Ok(renamed_count)
}

/// Deletes groups matching `prefix` strictly on `/` segment boundaries and prunes dangling
/// group UUID references from entries without ever deleting any [`VaultEntry`].
pub fn delete_folder_prefix(db: &mut VaultDb, prefix: &str) -> Result<usize> {
    let norm_prefix = normalize_folder_path(prefix)?;
    let child_prefix = format!("{norm_prefix}/");

    let mut deleted_uuids = HashSet::new();
    let mut remaining_groups = Vec::with_capacity(db.groups.len());

    for group in db.groups.drain(..) {
        let g_norm = normalize_group_path_lossless(&group.name);
        if g_norm == norm_prefix || g_norm.starts_with(&child_prefix) {
            deleted_uuids.insert(group.uuid.clone());
        } else {
            remaining_groups.push(group);
        }
    }
    db.groups = remaining_groups;

    if !deleted_uuids.is_empty() {
        for entry in &mut db.entries {
            entry.groups.retain(|uuid| !deleted_uuids.contains(uuid));
        }
    }

    Ok(deleted_uuids.len())
}

/// Merges an imported [`VaultDb`] into `target` using group-name deduplication and `policy`.
pub fn merge_vault_db(
    target: &mut VaultDb,
    incoming: VaultDb,
    policy: ImportConflictPolicy,
) -> ImportSummary {
    let mut summary = ImportSummary::default();

    let mut target_group_by_path: HashMap<String, String> = HashMap::new();
    let mut target_group_uuids: HashSet<String> = HashSet::new();
    for group in &target.groups {
        target_group_uuids.insert(group.uuid.clone());
        let norm = normalize_group_path_lossless(&group.name);
        if !norm.is_empty() {
            target_group_by_path
                .entry(norm)
                .or_insert_with(|| group.uuid.clone());
        }
    }

    let mut group_remap: HashMap<String, String> = HashMap::new();
    for group in &incoming.groups {
        let norm = normalize_group_path_lossless(&group.name);
        if norm.is_empty() {
            continue;
        }

        if let Some(existing_uuid) = target_group_by_path.get(&norm) {
            if !group.uuid.trim().is_empty() && existing_uuid != &group.uuid {
                group_remap.insert(group.uuid.clone(), existing_uuid.clone());
            }
            summary.groups_merged += 1;
            continue;
        }

        let new_uuid = if group.uuid.trim().is_empty() || target_group_uuids.contains(&group.uuid)
        {
            let mut fresh = Uuid::new_v4().to_string();
            while target_group_uuids.contains(&fresh) {
                fresh = Uuid::new_v4().to_string();
            }
            if !group.uuid.trim().is_empty() {
                group_remap.insert(group.uuid.clone(), fresh.clone());
            }
            fresh
        } else {
            group.uuid.clone()
        };

        let mut cloned_group = group.clone();
        cloned_group.uuid = new_uuid.clone();
        target_group_uuids.insert(new_uuid.clone());
        target_group_by_path.insert(norm, new_uuid);
        target.groups.push(cloned_group);
        summary.groups_added += 1;
    }

    let mut entry_index_by_uuid: HashMap<String, usize> = target
        .entries
        .iter()
        .enumerate()
        .map(|(idx, e)| (e.uuid.clone(), idx))
        .collect();

    for incoming_entry in &incoming.entries {
        let mut entry = incoming_entry.clone();
        if entry.uuid.trim().is_empty() {
            let mut fresh_uuid = Uuid::new_v4().to_string();
            while entry_index_by_uuid.contains_key(&fresh_uuid) {
                fresh_uuid = Uuid::new_v4().to_string();
            }
            entry.uuid = fresh_uuid;
        }
        for group_uuid in &mut entry.groups {
            if let Some(mapped) = group_remap.get(group_uuid) {
                *group_uuid = mapped.clone();
            }
        }
        entry
            .groups
            .retain(|group_uuid| target_group_uuids.contains(group_uuid));
        dedup_preserve_order(&mut entry.groups);

        if let Some(&existing_idx) = entry_index_by_uuid.get(&entry.uuid) {
            match policy {
                ImportConflictPolicy::SkipExisting => {
                    summary.skipped += 1;
                }
                ImportConflictPolicy::OverwriteExisting => {
                    target.entries[existing_idx] = entry;
                    summary.updated += 1;
                }
                ImportConflictPolicy::KeepBoth => {
                    let mut fresh_uuid = Uuid::new_v4().to_string();
                    while entry_index_by_uuid.contains_key(&fresh_uuid) {
                        fresh_uuid = Uuid::new_v4().to_string();
                    }
                    entry.uuid = fresh_uuid.clone();
                    let new_idx = target.entries.len();
                    target.entries.push(entry);
                    entry_index_by_uuid.insert(fresh_uuid, new_idx);
                    summary.duplicated += 1;
                }
            }
        } else {
            let new_idx = target.entries.len();
            let uuid = entry.uuid.clone();
            target.entries.push(entry);
            entry_index_by_uuid.insert(uuid, new_idx);
            summary.added += 1;
        }
    }

    for (k, v) in &incoming.extra {
        target.extra.entry(k.clone()).or_insert_with(|| v.clone());
    }

    summary
}
