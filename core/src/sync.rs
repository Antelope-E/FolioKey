use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::{fmt, io};

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CoreError, Result};
use crate::folder::parse_group_path;
use crate::model::{MasterKey, OtpInfo, OtpSecret, VaultDb, VaultEntry, VaultGroup};
use crate::sync_protocol::{hkdf_sha256_expand, hkdf_sha256_extract};

/// Current schema version of [`SyncMeta`].
pub const SYNC_META_SCHEMA_VERSION: u32 = 1;

/// Default maximum allowed clock skew (in seconds) between LAN sync peers.
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 5;

/// Default tombstone retention window (90 days in seconds).
pub const DEFAULT_TOMBSTONE_RETENTION_SECS: u64 = 90 * 24 * 60 * 60;

/// Suffix appended to conflict copies preserved during concurrent sync forks.
pub const CONFLICT_COPY_SUFFIX: &str = " (冲突副本)";

/// Maximum number of item references retained in a single ordering list.
pub const MAX_ORDER_ITEMS: usize = 10_000;

/// Maximum number of `parentPath` folder order buckets retained in [`SyncMeta`].
pub const MAX_FOLDER_ORDER_BUCKETS: usize = 4_096;

/// Maximum permitted serialized/encrypted size in bytes of `sync_meta.enc`.
pub const MAX_SYNC_META_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of tombstone records permitted in [`SyncMeta`].
pub const MAX_SYNC_TOMBSTONES: usize = 50_000;

/// Maximum number of actor keys permitted in a single vector clock.
pub const MAX_VCLOCK_ACTORS: usize = 64;

/// Maximum permitted counter value inside a vector clock or revision field.
pub const MAX_VCLOCK_COUNTER: u64 = u64::MAX / 2;

/// Maximum tolerated future drift (seconds) when validating remote sync timestamps.
pub const MAX_FUTURE_TIMESTAMP_DRIFT_SECS: u64 = 86_400;

/// Maximum future offset (seconds) retained after clamping accepted remote timestamps.
pub const MAX_FUTURE_TIMESTAMP_CLAMP_SECS: u64 = 300;

/// Legacy `sync_meta.enc` cipher format version (`FKSM\x01`).
pub const SYNC_META_CIPHER_VERSION_V1: u8 = 1;

/// Current `sync_meta.enc` cipher format version (`FKSM\x02` with random 32B HKDF salt).
pub const SYNC_META_CIPHER_VERSION_V2: u8 = 2;

const SYNC_META_MAGIC: &[u8; 4] = b"FKSM";
const SYNC_META_HEADER_LEN_V1: usize = 5;
const SYNC_META_SALT_LEN_V2: usize = 32;
const SYNC_META_HEADER_LEN_V2: usize = 5 + SYNC_META_SALT_LEN_V2;
const SYNC_META_NONCE_LEN: usize = 12;
const SYNC_META_TAG_LEN: usize = 16;
const SYNC_META_V2_HKDF_INFO: &[u8] = b"foliokey:sync_meta:v2";
const CONFLICT_UUID_DOMAIN: &[u8] = b"foliokey:sync:conflict-copy:v1\0";

/// Entity kind tracked by [`SyncMeta`] tombstones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SyncEntityKind {
    Entry,
    Group,
}

fn zeroize_vclock(vc: &mut BTreeMap<String, u64>) {
    let drained = std::mem::take(vc);
    for (mut actor, mut counter) in drained {
        actor.zeroize();
        counter.zeroize();
    }
}

/// Per-UUID synchronization state tracked outside standard Aegis DB v3 JSON.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemSyncState {
    pub rev: u64,
    pub updated_at: u64,
    pub updated_by: String,
    pub content_hash: String,
    #[serde(default)]
    pub vclock: BTreeMap<String, u64>,
}

impl fmt::Debug for ItemSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemSyncState")
            .field("rev", &self.rev)
            .field("updated_at", &self.updated_at)
            .field("updated_by", &self.updated_by)
            .field("content_hash", &"[REDACTED]")
            .field("vclock_len", &self.vclock.len())
            .finish()
    }
}

impl Zeroize for ItemSyncState {
    fn zeroize(&mut self) {
        self.rev.zeroize();
        self.updated_at.zeroize();
        self.updated_by.zeroize();
        self.content_hash.zeroize();
        zeroize_vclock(&mut self.vclock);
    }
}

impl Drop for ItemSyncState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ItemSyncState {}

/// Deletion tombstone preventing deleted entries or groups from resurrecting on sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneRecord {
    pub entity_kind: SyncEntityKind,
    pub rev: u64,
    pub deleted_at: u64,
    pub deleted_by: String,
    #[serde(default)]
    pub vclock: BTreeMap<String, u64>,
}

impl Zeroize for TombstoneRecord {
    fn zeroize(&mut self) {
        self.rev.zeroize();
        self.deleted_at.zeroize();
        self.deleted_by.zeroize();
        zeroize_vclock(&mut self.vclock);
    }
}

impl Drop for TombstoneRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for TombstoneRecord {}

/// LWW-synchronized ordered list of UUIDs or normalized folder paths.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderedListSyncState {
    #[serde(default)]
    pub items: Vec<String>,
    #[serde(default)]
    pub updated_at: u64,
    #[serde(default)]
    pub updated_by: String,
}

impl fmt::Debug for OrderedListSyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OrderedListSyncState")
            .field("item_count", &self.items.len())
            .field("updated_at", &self.updated_at)
            .field("updated_by", &self.updated_by)
            .finish()
    }
}

impl Zeroize for OrderedListSyncState {
    fn zeroize(&mut self) {
        for item in &mut self.items {
            item.zeroize();
        }
        self.items.clear();
        self.updated_at.zeroize();
        self.updated_by.zeroize();
    }
}

impl Drop for OrderedListSyncState {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OrderedListSyncState {}

/// Sidecar synchronization metadata stored separately from Aegis DB v3 (`sync_meta.enc`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMeta {
    pub schema_version: u32,
    pub device_id: String,
    #[serde(default)]
    pub entries: BTreeMap<String, ItemSyncState>,
    #[serde(default)]
    pub groups: BTreeMap<String, ItemSyncState>,
    #[serde(default)]
    pub tombstones: BTreeMap<String, TombstoneRecord>,
    #[serde(default)]
    pub entry_order: Option<OrderedListSyncState>,
    #[serde(default)]
    pub folder_orders: BTreeMap<String, OrderedListSyncState>,
}

impl fmt::Debug for SyncMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncMeta")
            .field("schema_version", &self.schema_version)
            .field("device_id", &self.device_id)
            .field("entries_count", &self.entries.len())
            .field("groups_count", &self.groups.len())
            .field("tombstones_count", &self.tombstones.len())
            .field("has_entry_order", &self.entry_order.is_some())
            .field("folder_orders_count", &self.folder_orders.len())
            .finish()
    }
}

impl Zeroize for SyncMeta {
    fn zeroize(&mut self) {
        self.device_id.zeroize();
        let entries = std::mem::take(&mut self.entries);
        for (mut k, mut v) in entries {
            k.zeroize();
            v.zeroize();
        }
        let groups = std::mem::take(&mut self.groups);
        for (mut k, mut v) in groups {
            k.zeroize();
            v.zeroize();
        }
        let tombstones = std::mem::take(&mut self.tombstones);
        for (mut k, mut v) in tombstones {
            k.zeroize();
            v.zeroize();
        }
        if let Some(mut order) = self.entry_order.take() {
            order.zeroize();
        }
        let folder_orders = std::mem::take(&mut self.folder_orders);
        for (mut k, mut v) in folder_orders {
            k.zeroize();
            v.zeroize();
        }
    }
}

impl Drop for SyncMeta {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SyncMeta {}

impl SyncMeta {
    /// Creates an empty [`SyncMeta`] for `device_id`.
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            schema_version: SYNC_META_SCHEMA_VERSION,
            device_id: device_id.into(),
            entries: BTreeMap::new(),
            groups: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            entry_order: None,
            folder_orders: BTreeMap::new(),
        }
    }
}

/// Summary report produced by [`merge_sync_state`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMergeReport {
    pub entries_added: Vec<String>,
    pub entries_updated: Vec<String>,
    pub entries_deleted: Vec<String>,
    pub groups_added: Vec<String>,
    pub groups_updated: Vec<String>,
    pub groups_deleted: Vec<String>,
    pub conflict_copy_uuids: Vec<String>,
    pub conflicted_source_uuids: Vec<String>,
    pub order_changed: bool,
    pub meta_changed: bool,
}

/// Returns `true` if every component in `b` is less than or equal to the corresponding component in `a`.
pub fn vclock_dominates_or_eq(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> bool {
    b.iter()
        .all(|(k, &bv)| bv == 0 || a.get(k).copied().unwrap_or(0) >= bv)
}

/// Returns `true` if `a` causally dominates `b` (`a >= b` pointwise and `a > b` on at least one key).
pub fn vclock_dominates(a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>) -> bool {
    vclock_dominates_or_eq(a, b)
        && a.iter()
            .any(|(k, &av)| av > b.get(k).copied().unwrap_or(0))
}

/// Computes the pointwise maximum of two vector clocks, omitting zero entries.
pub fn merge_vclock(
    a: &BTreeMap<String, u64>,
    b: &BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    let mut merged = BTreeMap::new();
    for (k, &v) in a {
        if v > 0 {
            merged.insert(k.clone(), v);
        }
    }
    for (k, &v) in b {
        if v > 0 {
            let entry = merged.entry(k.clone()).or_insert(0);
            if v > *entry {
                *entry = v;
            }
        }
    }
    merged
}

fn canonicalize_vclock(vc: &BTreeMap<String, u64>, fallback_actor: &str, fallback_rev: u64) -> BTreeMap<String, u64> {
    let mut normalized = BTreeMap::new();
    for (k, &v) in vc {
        if v > 0 {
            normalized.insert(k.clone(), v);
        }
    }
    if normalized.is_empty() && !fallback_actor.is_empty() && fallback_rev > 0 {
        normalized.insert(fallback_actor.to_owned(), fallback_rev);
    }
    normalized
}

fn effective_item_vclock(state: &ItemSyncState) -> BTreeMap<String, u64> {
    canonicalize_vclock(&state.vclock, &state.updated_by, state.rev)
}

fn effective_tombstone_vclock(tomb: &TombstoneRecord) -> BTreeMap<String, u64> {
    canonicalize_vclock(&tomb.vclock, &tomb.deleted_by, tomb.rev)
}

fn bump_vclock(vc: &mut BTreeMap<String, u64>, actor: &str) {
    if actor.is_empty() {
        return;
    }
    let counter = vc.entry(actor.to_owned()).or_insert(0);
    *counter = counter.saturating_add(1);
}

struct CountingWriter(usize);

impl io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(buf.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "size overflow"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Sha256Writer(Sha256);

impl io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct CanonicalJsonValue<'a>(&'a serde_json::Value);

impl Serialize for CanonicalJsonValue<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self.0 {
            serde_json::Value::Null => serializer.serialize_unit(),
            serde_json::Value::Bool(b) => serializer.serialize_bool(*b),
            serde_json::Value::Number(n) => n.serialize(serializer),
            serde_json::Value::String(s) => serializer.serialize_str(s),
            serde_json::Value::Array(items) => {
                use serde::ser::SerializeSeq;
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(&CanonicalJsonValue(item))?;
                }
                seq.end()
            }
            serde_json::Value::Object(map) => {
                let mut sorted: BTreeMap<&str, CanonicalJsonValue<'_>> = BTreeMap::new();
                for (k, v) in map {
                    sorted.insert(k.as_str(), CanonicalJsonValue(v));
                }
                sorted.serialize(serializer)
            }
        }
    }
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_empty_str(s: &&str) -> bool {
    s.is_empty()
}

#[derive(Serialize)]
struct CanonicalOtpInfoView<'a> {
    secret: &'a OtpSecret,
    #[serde(skip_serializing_if = "is_empty_str")]
    algo: &'a str,
    #[serde(skip_serializing_if = "is_zero_u32")]
    digits: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    period: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    counter: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin: &'a Option<OtpSecret>,
    extra: BTreeMap<&'a str, CanonicalJsonValue<'a>>,
}

impl<'a> From<&'a OtpInfo> for CanonicalOtpInfoView<'a> {
    fn from(info: &'a OtpInfo) -> Self {
        let mut extra = BTreeMap::new();
        for (k, v) in &info.extra {
            extra.insert(k.as_str(), CanonicalJsonValue(v));
        }
        Self {
            secret: &info.secret,
            algo: &info.algo,
            digits: info.digits,
            period: info.period,
            counter: info.counter,
            pin: &info.pin,
            extra,
        }
    }
}

#[derive(Serialize)]
struct CanonicalEntryHashView<'a> {
    entry_type: &'a str,
    name: &'a str,
    issuer: &'a str,
    note: &'a str,
    favorite: bool,
    icon: &'a Option<String>,
    icon_mime: &'a Option<String>,
    info: CanonicalOtpInfoView<'a>,
    groups: BTreeSet<&'a str>,
    extra: BTreeMap<&'a str, CanonicalJsonValue<'a>>,
}

#[derive(Serialize)]
struct CanonicalGroupHashView<'a> {
    name: &'a str,
    extra: BTreeMap<&'a str, CanonicalJsonValue<'a>>,
}

fn compute_entry_hash_with_favorite(entry: &VaultEntry, favorite: bool) -> String {
    let groups: BTreeSet<&str> = entry.groups.iter().map(String::as_str).collect();
    let mut extra = BTreeMap::new();
    for (k, v) in &entry.extra {
        extra.insert(k.as_str(), CanonicalJsonValue(v));
    }
    let view = CanonicalEntryHashView {
        entry_type: &entry.entry_type,
        name: &entry.name,
        issuer: &entry.issuer,
        note: &entry.note,
        favorite,
        icon: &entry.icon,
        icon_mime: &entry.icon_mime,
        info: CanonicalOtpInfoView::from(&entry.info),
        groups,
        extra,
    };

    let mut hasher = Sha256Writer(Sha256::new());
    if serde_json::to_writer(&mut hasher, &view).is_err() {
        return String::new();
    }
    hex::encode(hasher.0.finalize())
}

/// Computes a deterministic, zero-heap streaming SHA-256 hex digest over a [`VaultEntry`].
pub fn compute_entry_content_hash(entry: &VaultEntry) -> String {
    compute_entry_hash_with_favorite(entry, entry.favorite)
}

/// Computes a deterministic, zero-heap streaming SHA-256 hex digest over a [`VaultGroup`].
pub fn compute_group_content_hash(group: &VaultGroup) -> String {
    let mut extra = BTreeMap::new();
    for (k, v) in &group.extra {
        extra.insert(k.as_str(), CanonicalJsonValue(v));
    }
    let view = CanonicalGroupHashView {
        name: &group.name,
        extra,
    };

    let mut hasher = Sha256Writer(Sha256::new());
    if serde_json::to_writer(&mut hasher, &view).is_err() {
        return String::new();
    }
    hex::encode(hasher.0.finalize())
}

fn derive_conflict_copy_uuid(
    source_uuid: &str,
    loser_content_hash: &str,
    winner_vclock: &BTreeMap<String, u64>,
    loser_vclock: &BTreeMap<String, u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(CONFLICT_UUID_DOMAIN);
    hasher.update(source_uuid.as_bytes());
    hasher.update([0]);
    hasher.update(loser_content_hash.as_bytes());
    hasher.update([0]);
    for (k, &v) in winner_vclock {
        if v > 0 {
            hasher.update(k.as_bytes());
            hasher.update(*b"=");
            hasher.update(v.to_le_bytes());
            hasher.update([0]);
        }
    }
    hasher.update([0xff]);
    for (k, &v) in loser_vclock {
        if v > 0 {
            hasher.update(k.as_bytes());
            hasher.update(*b"=");
            hasher.update(v.to_le_bytes());
            hasher.update([0]);
        }
    }

    let digest = hasher.finalize();
    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&digest[..16]);
    uuid_bytes[6] = (uuid_bytes[6] & 0x0f) | 0x50;
    uuid_bytes[8] = (uuid_bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(uuid_bytes).to_string()
}

/// Initializes a [`SyncMeta`] snapshot from an existing [`VaultDb`].
pub fn bootstrap_sync_meta(db: &VaultDb, device_id: &str, now_unix: u64) -> SyncMeta {
    let mut meta = SyncMeta::new(device_id);
    let mut init_vc = BTreeMap::new();
    bump_vclock(&mut init_vc, device_id);

    for group in &db.groups {
        meta.groups.insert(
            group.uuid.clone(),
            ItemSyncState {
                rev: 1,
                updated_at: now_unix,
                updated_by: device_id.to_owned(),
                content_hash: compute_group_content_hash(group),
                vclock: init_vc.clone(),
            },
        );
    }
    for entry in &db.entries {
        meta.entries.insert(
            entry.uuid.clone(),
            ItemSyncState {
                rev: 1,
                updated_at: now_unix,
                updated_by: device_id.to_owned(),
                content_hash: compute_entry_content_hash(entry),
                vclock: init_vc.clone(),
            },
        );
    }
    meta
}

/// Returns the `FKSM` cipher version byte if `ciphertext` begins with the `FKSM` magic header.
pub fn sync_meta_cipher_version(ciphertext: &[u8]) -> Option<u8> {
    if ciphertext.len() >= 5 && &ciphertext[..4] == SYNC_META_MAGIC {
        Some(ciphertext[4])
    } else {
        None
    }
}

fn derive_sync_meta_v2_key(
    master_key: &MasterKey,
    hkdf_salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let prk = hkdf_sha256_extract(hkdf_salt, master_key.as_bytes());
    let okm = hkdf_sha256_expand(&prk, SYNC_META_V2_HKDF_INFO, 32)?;
    let mut key = Zeroizing::new([0u8; 32]);
    if okm.len() != 32 {
        return Err(CoreError::EncryptionFailed(
            "unexpected derived sync meta key length".to_owned(),
        ));
    }
    key.copy_from_slice(&okm);
    Ok(key)
}

/// Encrypts [`SyncMeta`] using `FKSM\x02`:
/// `[4B "FKSM"][1B 0x02][32B random hkdf_salt][12B random nonce][ciphertext][16B tag]`.
///
/// Each write derives a fresh 256-bit AEAD key via `HKDF-SHA256(salt=hkdf_salt, ikm=master_key,
/// info="foliokey:sync_meta:v2")` and authenticates the 37-byte header as AAD.
pub fn encrypt_sync_meta(meta: &SyncMeta, master_key: &MasterKey) -> Result<Vec<u8>> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, meta)?;
    if counter.0 > MAX_SYNC_META_BYTES {
        return Err(CoreError::SyncFrameTooLarge {
            size: counter.0,
            max: MAX_SYNC_META_BYTES,
        });
    }
    let mut plaintext = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *plaintext, meta)?;

    let mut hkdf_salt = Zeroizing::new([0u8; SYNC_META_SALT_LEN_V2]);
    let mut nonce_bytes = [0u8; SYNC_META_NONCE_LEN];
    OsRng.fill_bytes(&mut *hkdf_salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let derived_key = derive_sync_meta_v2_key(master_key, &*hkdf_salt)?;

    let mut aad = [0u8; SYNC_META_HEADER_LEN_V2];
    aad[..4].copy_from_slice(SYNC_META_MAGIC);
    aad[4] = SYNC_META_CIPHER_VERSION_V2;
    aad[5..SYNC_META_HEADER_LEN_V2].copy_from_slice(&*hkdf_salt);

    let cipher = Aes256Gcm::new_from_slice(&*derived_key)
        .map_err(|e| CoreError::EncryptionFailed(format!("invalid AES-256 key: {e}")))?;
    let nonce = Nonce::from(nonce_bytes);
    let tag = cipher
        .encrypt_in_place_detached(&nonce, &aad, &mut plaintext)
        .map_err(|e| CoreError::EncryptionFailed(format!("sync meta encryption failed: {e}")))?;

    let total_len = SYNC_META_HEADER_LEN_V2 + SYNC_META_NONCE_LEN + plaintext.len() + SYNC_META_TAG_LEN;
    if total_len > MAX_SYNC_META_BYTES {
        return Err(CoreError::SyncFrameTooLarge {
            size: total_len,
            max: MAX_SYNC_META_BYTES,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&aad);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&plaintext);
    out.extend_from_slice(tag.as_slice());
    Ok(out)
}

/// Decrypts an encrypted `sync_meta.enc` payload (supporting both legacy `FKSM\x01` and
/// current `FKSM\x02`) using the vault [`MasterKey`].
pub fn decrypt_sync_meta(ciphertext: &[u8], master_key: &MasterKey) -> Result<SyncMeta> {
    if ciphertext.len() > MAX_SYNC_META_BYTES {
        return Err(CoreError::SyncFrameTooLarge {
            size: ciphertext.len(),
            max: MAX_SYNC_META_BYTES,
        });
    }
    let min_v1_len = SYNC_META_HEADER_LEN_V1 + SYNC_META_NONCE_LEN + SYNC_META_TAG_LEN;
    if ciphertext.len() < min_v1_len {
        return Err(CoreError::CorruptedCiphertext(
            "encrypted sync metadata is truncated".to_owned(),
        ));
    }
    if &ciphertext[..4] != SYNC_META_MAGIC {
        return Err(CoreError::CorruptedCiphertext(
            "invalid sync metadata magic header".to_owned(),
        ));
    }

    let (aad, nonce_start, key_bytes): (&[u8], usize, Zeroizing<[u8; 32]>) = match ciphertext[4] {
        SYNC_META_CIPHER_VERSION_V1 => (
            &ciphertext[..SYNC_META_HEADER_LEN_V1],
            SYNC_META_HEADER_LEN_V1,
            Zeroizing::new(*master_key.as_bytes()),
        ),
        SYNC_META_CIPHER_VERSION_V2 => {
            let min_v2_len = SYNC_META_HEADER_LEN_V2 + SYNC_META_NONCE_LEN + SYNC_META_TAG_LEN;
            if ciphertext.len() < min_v2_len {
                return Err(CoreError::CorruptedCiphertext(
                    "encrypted sync metadata v2 is truncated".to_owned(),
                ));
            }
            let salt = &ciphertext[5..SYNC_META_HEADER_LEN_V2];
            let derived = derive_sync_meta_v2_key(master_key, salt)?;
            (
                &ciphertext[..SYNC_META_HEADER_LEN_V2],
                SYNC_META_HEADER_LEN_V2,
                derived,
            )
        }
        other => {
            return Err(CoreError::CorruptedCiphertext(format!(
                "unsupported sync metadata cipher version: {other}"
            )));
        }
    };

    let payload_start = nonce_start + SYNC_META_NONCE_LEN;
    let tag_start = ciphertext.len() - SYNC_META_TAG_LEN;

    let mut nonce_bytes = [0u8; SYNC_META_NONCE_LEN];
    nonce_bytes.copy_from_slice(&ciphertext[nonce_start..payload_start]);
    let mut tag_bytes = [0u8; SYNC_META_TAG_LEN];
    tag_bytes.copy_from_slice(&ciphertext[tag_start..]);

    let mut buffer = Zeroizing::new(ciphertext[payload_start..tag_start].to_vec());
    let cipher = Aes256Gcm::new_from_slice(&*key_bytes)
        .map_err(|e| CoreError::CorruptedCiphertext(format!("invalid AES-256 key: {e}")))?;
    cipher
        .decrypt_in_place_detached(
            &Nonce::from(nonce_bytes),
            aad,
            &mut buffer,
            &Tag::from(tag_bytes),
        )
        .map_err(|_| {
            CoreError::CorruptedCiphertext("AES-GCM verification failed on sync metadata".to_owned())
        })?;

    let json_str = std::str::from_utf8(&buffer)?;
    let meta: SyncMeta = serde_json::from_str(json_str).map_err(|err| {
        CoreError::CorruptedCiphertext(format!(
            "invalid sync metadata json ({:?} at line {}, column {})",
            err.classify(),
            err.line(),
            err.column()
        ))
    })?;
    if meta.schema_version != SYNC_META_SCHEMA_VERSION {
        return Err(CoreError::CorruptedCiphertext(format!(
            "unsupported sync metadata schema version: {}",
            meta.schema_version
        )));
    }
    Ok(meta)
}

/// Verifies that the clock offset between `local_unix` and `remote_unix` is within `max_skew_secs`.
///
/// Returns the signed offset (`remote - local`) in seconds.
pub fn check_clock_skew(local_unix: u64, remote_unix: u64, max_skew_secs: u64) -> Result<i64> {
    let abs_diff = local_unix.abs_diff(remote_unix);
    let signed_skew = if remote_unix >= local_unix {
        i64::try_from(abs_diff).unwrap_or(i64::MAX)
    } else {
        i64::try_from(abs_diff)
            .map(|v| -v)
            .unwrap_or(i64::MIN)
    };

    if abs_diff > max_skew_secs {
        return Err(CoreError::ClockSkewExceeded {
            skew_secs: signed_skew,
            max_skew_secs,
        });
    }

    Ok(signed_skew)
}

/// Removes tombstones older than `retention_secs` relative to `now_unix`, returning the removed count.
pub fn prune_tombstones(meta: &mut SyncMeta, now_unix: u64, retention_secs: u64) -> usize {
    let before = meta.tombstones.len();
    meta.tombstones
        .retain(|_, record| now_unix.saturating_sub(record.deleted_at) <= retention_secs);
    before - meta.tombstones.len()
}

fn remove_matching_tombstone(
    tombstones: &mut BTreeMap<String, TombstoneRecord>,
    uuid: &str,
    expected_kind: SyncEntityKind,
) -> Option<TombstoneRecord> {
    let matches_kind = tombstones
        .get(uuid)
        .is_some_and(|t| t.entity_kind == expected_kind);
    if matches_kind {
        tombstones.remove(uuid)
    } else {
        None
    }
}

pub(crate) fn monotonic_local_ts(now_unix: u64, prev_ts: Option<u64>) -> u64 {
    match prev_ts {
        Some(prev) if prev <= now_unix.saturating_add(MAX_FUTURE_TIMESTAMP_DRIFT_SECS) => {
            now_unix.max(prev)
        }
        _ => now_unix,
    }
}

fn clamp_remote_ts(ts: u64, now_unix: u64) -> u64 {
    ts.min(now_unix.saturating_add(MAX_FUTURE_TIMESTAMP_CLAMP_SECS))
}

fn sanitize_remote_item_state(
    raw: Option<&ItemSyncState>,
    actual_hash: String,
    fallback_device: &str,
    now_unix: u64,
) -> ItemSyncState {
    match raw {
        Some(state) => ItemSyncState {
            rev: state.rev,
            updated_at: clamp_remote_ts(state.updated_at, now_unix),
            updated_by: state.updated_by.clone(),
            // Never trust remote self-reported content_hash; always use the locally recomputed digest.
            content_hash: actual_hash,
            vclock: effective_item_vclock(state),
        },
        None => {
            let mut vclock = BTreeMap::new();
            bump_vclock(&mut vclock, fallback_device);
            ItemSyncState {
                rev: 1,
                updated_at: now_unix,
                updated_by: fallback_device.to_owned(),
                content_hash: actual_hash,
                vclock,
            }
        }
    }
}

fn sanitize_remote_tombstone(tomb: &TombstoneRecord, now_unix: u64) -> TombstoneRecord {
    TombstoneRecord {
        entity_kind: tomb.entity_kind,
        rev: tomb.rev,
        deleted_at: clamp_remote_ts(tomb.deleted_at, now_unix),
        deleted_by: tomb.deleted_by.clone(),
        vclock: effective_tombstone_vclock(tomb),
    }
}

/// Updates `meta.entries` when an entry is inserted or modified locally.
///
/// Returns `true` if `meta` actually changed.
pub fn record_entry_upsert(meta: &mut SyncMeta, entry: &VaultEntry, now_unix: u64) -> bool {
    let new_hash = compute_entry_content_hash(entry);
    let device_id = meta.device_id.clone();

    if let Some(existing) = meta.entries.get_mut(&entry.uuid) {
        if existing.content_hash == new_hash {
            return false;
        }
        let mut vc = effective_item_vclock(existing);
        bump_vclock(&mut vc, &device_id);
        existing.rev = existing.rev.saturating_add(1);
        existing.updated_at = monotonic_local_ts(now_unix, Some(existing.updated_at));
        existing.updated_by = device_id;
        existing.content_hash = new_hash;
        existing.vclock = vc;
        remove_matching_tombstone(&mut meta.tombstones, &entry.uuid, SyncEntityKind::Entry);
        return true;
    }

    let (base_rev, prev_ts, mut vc) =
        match remove_matching_tombstone(&mut meta.tombstones, &entry.uuid, SyncEntityKind::Entry) {
            Some(t) => (t.rev, Some(t.deleted_at), effective_tombstone_vclock(&t)),
            None => (0, None, BTreeMap::new()),
        };
    bump_vclock(&mut vc, &device_id);

    meta.entries.insert(
        entry.uuid.clone(),
        ItemSyncState {
            rev: base_rev.saturating_add(1),
            updated_at: monotonic_local_ts(now_unix, prev_ts),
            updated_by: device_id,
            content_hash: new_hash,
            vclock: vc,
        },
    );
    true
}

/// Records an entry deletion tombstone in `meta`.
pub fn record_entry_delete(meta: &mut SyncMeta, entry_uuid: &str, now_unix: u64) {
    let (prev_rev, prev_ts, mut vc) = if let Some(existing) = meta.entries.remove(entry_uuid) {
        (
            existing.rev,
            Some(existing.updated_at),
            effective_item_vclock(&existing),
        )
    } else if let Some(t) = meta
        .tombstones
        .get(entry_uuid)
        .filter(|t| t.entity_kind == SyncEntityKind::Entry)
    {
        (t.rev, Some(t.deleted_at), effective_tombstone_vclock(t))
    } else {
        (0, None, BTreeMap::new())
    };

    bump_vclock(&mut vc, &meta.device_id);
    meta.tombstones.insert(
        entry_uuid.to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Entry,
            rev: prev_rev.saturating_add(1),
            deleted_at: monotonic_local_ts(now_unix, prev_ts),
            deleted_by: meta.device_id.clone(),
            vclock: vc,
        },
    );
}

/// Updates `meta.groups` when a group is inserted or modified locally.
///
/// Returns `true` if `meta` actually changed.
pub fn record_group_upsert(meta: &mut SyncMeta, group: &VaultGroup, now_unix: u64) -> bool {
    let new_hash = compute_group_content_hash(group);
    let device_id = meta.device_id.clone();

    if let Some(existing) = meta.groups.get_mut(&group.uuid) {
        if existing.content_hash == new_hash {
            return false;
        }
        let mut vc = effective_item_vclock(existing);
        bump_vclock(&mut vc, &device_id);
        existing.rev = existing.rev.saturating_add(1);
        existing.updated_at = monotonic_local_ts(now_unix, Some(existing.updated_at));
        existing.updated_by = device_id;
        existing.content_hash = new_hash;
        existing.vclock = vc;
        remove_matching_tombstone(&mut meta.tombstones, &group.uuid, SyncEntityKind::Group);
        return true;
    }

    let (base_rev, prev_ts, mut vc) =
        match remove_matching_tombstone(&mut meta.tombstones, &group.uuid, SyncEntityKind::Group) {
            Some(t) => (t.rev, Some(t.deleted_at), effective_tombstone_vclock(&t)),
            None => (0, None, BTreeMap::new()),
        };
    bump_vclock(&mut vc, &device_id);

    meta.groups.insert(
        group.uuid.clone(),
        ItemSyncState {
            rev: base_rev.saturating_add(1),
            updated_at: monotonic_local_ts(now_unix, prev_ts),
            updated_by: device_id,
            content_hash: new_hash,
            vclock: vc,
        },
    );
    true
}

/// Records a group deletion tombstone in `meta`.
pub fn record_group_delete(meta: &mut SyncMeta, group_uuid: &str, now_unix: u64) {
    let (prev_rev, prev_ts, mut vc) = if let Some(existing) = meta.groups.remove(group_uuid) {
        (
            existing.rev,
            Some(existing.updated_at),
            effective_item_vclock(&existing),
        )
    } else if let Some(t) = meta
        .tombstones
        .get(group_uuid)
        .filter(|t| t.entity_kind == SyncEntityKind::Group)
    {
        (t.rev, Some(t.deleted_at), effective_tombstone_vclock(t))
    } else {
        (0, None, BTreeMap::new())
    };

    bump_vclock(&mut vc, &meta.device_id);
    meta.tombstones.insert(
        group_uuid.to_owned(),
        TombstoneRecord {
            entity_kind: SyncEntityKind::Group,
            rev: prev_rev.saturating_add(1),
            deleted_at: monotonic_local_ts(now_unix, prev_ts),
            deleted_by: meta.device_id.clone(),
            vclock: vc,
        },
    );
}

/// Reconciles `meta` against all current groups and entries in `db` after bulk operations.
///
/// Returns `true` if `meta` changed.
pub fn sync_meta_after_bulk_change(db: &VaultDb, meta: &mut SyncMeta, now_unix: u64) -> bool {
    let mut changed = false;

    let current_group_ids: HashSet<&str> = db.groups.iter().map(|g| g.uuid.as_str()).collect();
    let deleted_group_ids: Vec<String> = meta
        .groups
        .keys()
        .filter(|uuid| !current_group_ids.contains(uuid.as_str()))
        .cloned()
        .collect();
    for group_uuid in deleted_group_ids {
        record_group_delete(meta, &group_uuid, now_unix);
        changed = true;
    }
    for group in &db.groups {
        if record_group_upsert(meta, group, now_unix) {
            changed = true;
        }
    }

    let current_entry_ids: HashSet<&str> = db.entries.iter().map(|e| e.uuid.as_str()).collect();
    let deleted_entry_ids: Vec<String> = meta
        .entries
        .keys()
        .filter(|uuid| !current_entry_ids.contains(uuid.as_str()))
        .cloned()
        .collect();
    for entry_uuid in deleted_entry_ids {
        record_entry_delete(meta, &entry_uuid, now_unix);
        changed = true;
    }
    for entry in &db.entries {
        if record_entry_upsert(meta, entry, now_unix) {
            changed = true;
        }
    }

    changed
}

enum ActiveVsTombstone {
    TombstoneWins(TombstoneRecord),
    ActiveWins(ItemSyncState),
}

fn resolve_active_vs_tombstone(
    active: &ItemSyncState,
    tomb: &TombstoneRecord,
) -> ActiveVsTombstone {
    let active_vc = effective_item_vclock(active);
    let tomb_vc = effective_tombstone_vclock(tomb);

    if vclock_dominates_or_eq(&tomb_vc, &active_vc) {
        let mut winning_tomb = tomb.clone();
        winning_tomb.vclock = tomb_vc;
        return ActiveVsTombstone::TombstoneWins(winning_tomb);
    }

    if vclock_dominates(&active_vc, &tomb_vc) {
        let mut winning_active = active.clone();
        winning_active.vclock = active_vc;
        return ActiveVsTombstone::ActiveWins(winning_active);
    }

    // Concurrent delete vs edit: deterministically pick by timestamp, tie-break by actor.
    let mut merged_vc = merge_vclock(&tomb_vc, &active_vc);
    let next_rev = active.rev.max(tomb.rev);
    if (tomb.deleted_at, tomb.deleted_by.as_str()) >= (active.updated_at, active.updated_by.as_str())
    {
        if merged_vc == active_vc {
            bump_vclock(&mut merged_vc, &tomb.deleted_by);
        }
        ActiveVsTombstone::TombstoneWins(TombstoneRecord {
            entity_kind: tomb.entity_kind,
            rev: next_rev,
            deleted_at: tomb.deleted_at,
            deleted_by: tomb.deleted_by.clone(),
            vclock: merged_vc,
        })
    } else {
        if merged_vc == tomb_vc {
            bump_vclock(&mut merged_vc, &active.updated_by);
        }
        ActiveVsTombstone::ActiveWins(ItemSyncState {
            rev: next_rev,
            updated_at: active.updated_at,
            updated_by: active.updated_by.clone(),
            content_hash: active.content_hash.clone(),
            vclock: merged_vc,
        })
    }
}

fn merge_two_tombstones(a: &TombstoneRecord, b: &TombstoneRecord) -> TombstoneRecord {
    let a_vc = effective_tombstone_vclock(a);
    let b_vc = effective_tombstone_vclock(b);

    let winner = if vclock_dominates(&b_vc, &a_vc)
        || (!vclock_dominates(&a_vc, &b_vc)
            && (b.rev, b.deleted_at, b.deleted_by.as_str())
                > (a.rev, a.deleted_at, a.deleted_by.as_str()))
    {
        b
    } else {
        a
    };

    TombstoneRecord {
        entity_kind: winner.entity_kind,
        rev: a.rev.max(b.rev),
        deleted_at: winner.deleted_at,
        deleted_by: winner.deleted_by.clone(),
        vclock: merge_vclock(&a_vc, &b_vc),
    }
}

fn fallback_entry_state(entry: &VaultEntry, device_id: &str, now_unix: u64) -> ItemSyncState {
    let mut vclock = BTreeMap::new();
    bump_vclock(&mut vclock, device_id);
    ItemSyncState {
        rev: 1,
        updated_at: now_unix,
        updated_by: device_id.to_owned(),
        content_hash: compute_entry_content_hash(entry),
        vclock,
    }
}

fn fallback_group_state(group: &VaultGroup, device_id: &str, now_unix: u64) -> ItemSyncState {
    let mut vclock = BTreeMap::new();
    bump_vclock(&mut vclock, device_id);
    ItemSyncState {
        rev: 1,
        updated_at: now_unix,
        updated_by: device_id.to_owned(),
        content_hash: compute_group_content_hash(group),
        vclock,
    }
}

pub(crate) fn normalize_parent_path(raw: &str) -> String {
    let segments = parse_group_path(raw);
    if segments.is_empty() {
        String::new()
    } else {
        segments.join("/")
    }
}

pub(crate) fn derive_valid_folder_children(db: &VaultDb) -> BTreeMap<String, BTreeSet<String>> {
    let mut valid_children: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for group in &db.groups {
        let segments = parse_group_path(&group.name);
        if segments.is_empty() {
            continue;
        }
        let mut parent = String::new();
        for seg in segments {
            let child = if parent.is_empty() {
                seg
            } else {
                format!("{parent}/{seg}")
            };
            valid_children
                .entry(parent)
                .or_default()
                .insert(child.clone());
            parent = child;
        }
    }
    valid_children
}

pub(crate) fn sanitize_order_items(items: &[String], valid_ids: &HashSet<&str>) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len().min(MAX_ORDER_ITEMS));
    let mut seen: HashSet<&str> = HashSet::with_capacity(items.len().min(MAX_ORDER_ITEMS));
    for item in items {
        let id = item.as_str();
        if valid_ids.contains(id) && seen.insert(id) {
            out.push(item.clone());
            if out.len() >= MAX_ORDER_ITEMS {
                break;
            }
        }
    }
    out
}

pub(crate) fn sanitize_folder_bucket_items(
    items: &[String],
    valid_children: &BTreeSet<String>,
) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len().min(MAX_ORDER_ITEMS));
    let mut seen: HashSet<String> = HashSet::with_capacity(items.len().min(MAX_ORDER_ITEMS));
    for raw in items {
        let norm = normalize_parent_path(raw);
        if !norm.is_empty() && valid_children.contains(&norm) && seen.insert(norm.clone()) {
            out.push(norm);
            if out.len() >= MAX_ORDER_ITEMS {
                break;
            }
        }
    }
    out
}

fn order_state_gt(a: &OrderedListSyncState, b: &OrderedListSyncState) -> bool {
    (
        a.updated_at,
        a.updated_by.as_str(),
        a.items.len(),
        &a.items,
    ) > (
        b.updated_at,
        b.updated_by.as_str(),
        b.items.len(),
        &b.items,
    )
}

#[allow(clippy::too_many_arguments)]
fn merge_entry_order_state(
    local_order: Option<&OrderedListSyncState>,
    remote_order: Option<&OrderedListSyncState>,
    valid_entry_ids: &HashSet<&str>,
    local_pre_ids: &HashSet<String>,
    local_pre_seq: &[String],
    remote_pre_ids: &HashSet<String>,
    remote_pre_seq: &[String],
    now_unix: u64,
) -> Option<OrderedListSyncState> {
    let clamped_remote = remote_order.map(|r| OrderedListSyncState {
        items: r.items.clone(),
        updated_at: clamp_remote_ts(r.updated_at, now_unix),
        updated_by: r.updated_by.clone(),
    });
    let (winner, loser, winner_pre_ids, loser_pre_seq) =
        match (local_order, clamped_remote.as_ref()) {
            (None, None) => return None,
            (Some(l), None) => (l, None, local_pre_ids, remote_pre_seq),
            (None, Some(r)) => (r, None, remote_pre_ids, local_pre_seq),
            (Some(l), Some(r)) => {
                if order_state_gt(r, l) {
                    (r, Some(l), remote_pre_ids, local_pre_seq)
                } else {
                    (l, Some(r), local_pre_ids, remote_pre_seq)
                }
            }
        };

    let mut merged = sanitize_order_items(&winner.items, valid_entry_ids);
    let mut seen: HashSet<String> = merged.iter().cloned().collect();

    if merged.len() < MAX_ORDER_ITEMS {
        if let Some(loser_state) = loser {
            for id in &loser_state.items {
                if merged.len() >= MAX_ORDER_ITEMS {
                    break;
                }
                if valid_entry_ids.contains(id.as_str())
                    && !winner_pre_ids.contains(id)
                    && seen.insert(id.clone())
                {
                    merged.push(id.clone());
                }
            }
        }
        for id in loser_pre_seq {
            if merged.len() >= MAX_ORDER_ITEMS {
                break;
            }
            if valid_entry_ids.contains(id.as_str())
                && !winner_pre_ids.contains(id)
                && seen.insert(id.clone())
            {
                merged.push(id.clone());
            }
        }
    }

    Some(OrderedListSyncState {
        items: merged,
        updated_at: winner.updated_at,
        updated_by: winner.updated_by.clone(),
    })
}

fn collect_normalized_folder_buckets(
    raw_buckets: &BTreeMap<String, OrderedListSyncState>,
    clamp_now: Option<u64>,
) -> BTreeMap<String, OrderedListSyncState> {
    let mut normalized: BTreeMap<String, OrderedListSyncState> = BTreeMap::new();
    for (raw_key, state) in raw_buckets.iter().take(MAX_FOLDER_ORDER_BUCKETS) {
        let key = normalize_parent_path(raw_key);
        let candidate = match clamp_now {
            Some(now) => OrderedListSyncState {
                items: state.items.clone(),
                updated_at: clamp_remote_ts(state.updated_at, now),
                updated_by: state.updated_by.clone(),
            },
            None => state.clone(),
        };
        match normalized.get_mut(&key) {
            Some(existing) => {
                if order_state_gt(&candidate, existing) {
                    *existing = candidate;
                }
            }
            None => {
                if normalized.len() < MAX_FOLDER_ORDER_BUCKETS {
                    normalized.insert(key, candidate);
                }
            }
        }
    }
    normalized
}

fn merge_folder_orders_state(
    local_buckets_raw: &BTreeMap<String, OrderedListSyncState>,
    remote_buckets_raw: &BTreeMap<String, OrderedListSyncState>,
    valid_children: &BTreeMap<String, BTreeSet<String>>,
    local_pre_children: &BTreeMap<String, BTreeSet<String>>,
    remote_pre_children: &BTreeMap<String, BTreeSet<String>>,
    now_unix: u64,
) -> BTreeMap<String, OrderedListSyncState> {
    let local_norm = collect_normalized_folder_buckets(local_buckets_raw, None);
    let remote_norm = collect_normalized_folder_buckets(remote_buckets_raw, Some(now_unix));

    let mut candidate_keys: BTreeSet<String> = BTreeSet::new();
    for key in local_norm.keys().chain(remote_norm.keys()) {
        if valid_children.contains_key(key) {
            candidate_keys.insert(key.clone());
        }
    }

    let mut out = BTreeMap::new();
    for parent_path in candidate_keys {
        if out.len() >= MAX_FOLDER_ORDER_BUCKETS {
            break;
        }
        let Some(valid_set) = valid_children.get(&parent_path) else {
            continue;
        };

        let local_b = local_norm.get(&parent_path);
        let remote_b = remote_norm.get(&parent_path);
        let (winner, loser, winner_pre_map, loser_pre_map) = match (local_b, remote_b) {
            (None, None) => continue,
            (Some(l), None) => (l, None, local_pre_children, remote_pre_children),
            (None, Some(r)) => (r, None, remote_pre_children, local_pre_children),
            (Some(l), Some(r)) => {
                if order_state_gt(r, l) {
                    (r, Some(l), remote_pre_children, local_pre_children)
                } else {
                    (l, Some(r), local_pre_children, remote_pre_children)
                }
            }
        };

        let mut merged = sanitize_folder_bucket_items(&winner.items, valid_set);
        let mut seen: HashSet<String> = merged.iter().cloned().collect();
        let empty_set = BTreeSet::new();
        let winner_pre_set = winner_pre_map.get(&parent_path).unwrap_or(&empty_set);
        let loser_pre_set = loser_pre_map.get(&parent_path).unwrap_or(&empty_set);

        if merged.len() < MAX_ORDER_ITEMS {
            if let Some(loser_state) = loser {
                for raw_child in &loser_state.items {
                    if merged.len() >= MAX_ORDER_ITEMS {
                        break;
                    }
                    let norm_child = normalize_parent_path(raw_child);
                    if !norm_child.is_empty()
                        && valid_set.contains(&norm_child)
                        && !winner_pre_set.contains(&norm_child)
                        && seen.insert(norm_child.clone())
                    {
                        merged.push(norm_child);
                    }
                }
            }
            for child in loser_pre_set {
                if merged.len() >= MAX_ORDER_ITEMS {
                    break;
                }
                if valid_set.contains(child)
                    && !winner_pre_set.contains(child)
                    && seen.insert(child.clone())
                {
                    merged.push(child.clone());
                }
            }
        }

        if !merged.is_empty() {
            out.insert(
                parent_path,
                OrderedListSyncState {
                    items: merged,
                    updated_at: winner.updated_at,
                    updated_by: winner.updated_by.clone(),
                },
            );
        }
    }

    out
}

/// Deterministically merges `remote_db` and `remote_meta` into `local_db` and `local_meta`
/// using per-item vector clocks (`vclock`).
///
/// Groups are merged before entries to avoid dangling group references. Concurrent forks on the
/// same entry UUID where only `favorite` differs converge via LWW without creating conflict copies;
/// other concurrent forks deterministically select a primary winner and preserve the losing side
/// under a deterministic RFC 4122 UUIDv5 conflict copy suffixed with `" (冲突副本)"`.
pub fn merge_sync_state(
    local_db: &mut VaultDb,
    local_meta: &mut SyncMeta,
    remote_db: &VaultDb,
    remote_meta: &SyncMeta,
    now_unix: u64,
) -> SyncMergeReport {
    let meta_before = local_meta.clone();
    let local_pre_entry_seq: Vec<String> = local_db.entries.iter().map(|e| e.uuid.clone()).collect();
    let local_pre_entry_ids: HashSet<String> = local_pre_entry_seq.iter().cloned().collect();
    let remote_pre_entry_seq: Vec<String> =
        remote_db.entries.iter().map(|e| e.uuid.clone()).collect();
    let remote_pre_entry_ids: HashSet<String> = remote_pre_entry_seq.iter().cloned().collect();
    let local_pre_folder_children = derive_valid_folder_children(local_db);
    let remote_pre_folder_children = derive_valid_folder_children(remote_db);

    let mut report = SyncMergeReport::default();

    merge_groups(local_db, local_meta, remote_db, remote_meta, now_unix, &mut report);
    merge_entries(local_db, local_meta, remote_db, remote_meta, now_unix, &mut report);

    let valid_group_uuids: HashSet<String> =
        local_db.groups.iter().map(|g| g.uuid.clone()).collect();
    for entry in &mut local_db.entries {
        let before_len = entry.groups.len();
        entry.groups.retain(|g| valid_group_uuids.contains(g));
        let mut seen = HashSet::new();
        entry.groups.retain(|g| seen.insert(g.clone()));
        if entry.groups.len() != before_len {
            let new_hash = compute_entry_content_hash(entry);
            let local_dev = local_meta.device_id.clone();
            if let Some(state) = local_meta.entries.get_mut(&entry.uuid) {
                if state.content_hash != new_hash {
                    let mut vc = effective_item_vclock(state);
                    bump_vclock(&mut vc, &local_dev);
                    state.rev = state.rev.saturating_add(1);
                    state.updated_at = state.updated_at.max(now_unix);
                    state.updated_by = local_dev;
                    state.content_hash = new_hash;
                    state.vclock = vc;
                }
            }
            if !report.entries_updated.contains(&entry.uuid) {
                report.entries_updated.push(entry.uuid.clone());
            }
        }
    }

    let valid_entry_ids: HashSet<&str> = local_db.entries.iter().map(|e| e.uuid.as_str()).collect();
    local_meta.entry_order = merge_entry_order_state(
        local_meta.entry_order.as_ref(),
        remote_meta.entry_order.as_ref(),
        &valid_entry_ids,
        &local_pre_entry_ids,
        &local_pre_entry_seq,
        &remote_pre_entry_ids,
        &remote_pre_entry_seq,
        now_unix,
    );

    let valid_children = derive_valid_folder_children(local_db);
    local_meta.folder_orders = merge_folder_orders_state(
        &local_meta.folder_orders,
        &remote_meta.folder_orders,
        &valid_children,
        &local_pre_folder_children,
        &remote_pre_folder_children,
        now_unix,
    );

    let pruned = prune_tombstones(local_meta, now_unix, DEFAULT_TOMBSTONE_RETENTION_SECS);
    report.order_changed = local_meta.entry_order != meta_before.entry_order
        || local_meta.folder_orders != meta_before.folder_orders;
    report.meta_changed = pruned > 0 || *local_meta != meta_before;
    report
}

fn merge_groups(
    local_db: &mut VaultDb,
    local_meta: &mut SyncMeta,
    remote_db: &VaultDb,
    remote_meta: &SyncMeta,
    now_unix: u64,
    report: &mut SyncMergeReport,
) {
    let mut local_groups: HashMap<String, VaultGroup> = local_db
        .groups
        .drain(..)
        .map(|g| (g.uuid.clone(), g))
        .collect();
    let remote_groups: HashMap<&str, &VaultGroup> = remote_db
        .groups
        .iter()
        .map(|g| (g.uuid.as_str(), g))
        .collect();

    let mut all_ids: BTreeSet<String> = BTreeSet::new();
    all_ids.extend(local_groups.keys().cloned());
    all_ids.extend(remote_groups.keys().map(|s| (*s).to_owned()));
    all_ids.extend(local_meta.groups.keys().cloned());
    all_ids.extend(remote_meta.groups.keys().cloned());
    for (uuid, tomb) in &local_meta.tombstones {
        if tomb.entity_kind == SyncEntityKind::Group {
            all_ids.insert(uuid.clone());
        }
    }
    for (uuid, tomb) in &remote_meta.tombstones {
        if tomb.entity_kind == SyncEntityKind::Group {
            all_ids.insert(uuid.clone());
        }
    }

    let mut merged_groups: Vec<VaultGroup> = Vec::with_capacity(all_ids.len());

    for uuid in all_ids {
        let local_item = local_groups.remove(&uuid);
        let remote_item = remote_groups.get(uuid.as_str()).copied();
        let local_tomb = local_meta
            .tombstones
            .get(&uuid)
            .filter(|t| t.entity_kind == SyncEntityKind::Group)
            .cloned();
        let remote_tomb = remote_meta
            .tombstones
            .get(&uuid)
            .filter(|t| t.entity_kind == SyncEntityKind::Group)
            .map(|t| sanitize_remote_tombstone(t, now_unix));

        match (local_item, remote_item) {
            (None, None) => {
                local_meta.groups.remove(&uuid);
                match (local_tomb, remote_tomb) {
                    (Some(lt), Some(rt)) => {
                        local_meta
                            .tombstones
                            .insert(uuid, merge_two_tombstones(&lt, &rt));
                    }
                    (None, Some(rt)) => {
                        let is_expired =
                            now_unix.saturating_sub(rt.deleted_at) > DEFAULT_TOMBSTONE_RETENTION_SECS;
                        let conflicts_with_other_kind = local_meta
                            .tombstones
                            .get(&uuid)
                            .is_some_and(|existing| existing.entity_kind != SyncEntityKind::Group);
                        if !is_expired && !conflicts_with_other_kind {
                            local_meta.tombstones.insert(uuid, rt);
                        }
                    }
                    _ => {}
                }
            }
            (None, Some(rg)) => {
                let actual_hash = compute_group_content_hash(rg);
                let mut rs = sanitize_remote_item_state(
                    remote_meta.groups.get(&uuid),
                    actual_hash,
                    &remote_meta.device_id,
                    now_unix,
                );

                if let Some(lt) = local_tomb {
                    match resolve_active_vs_tombstone(&rs, &lt) {
                        ActiveVsTombstone::TombstoneWins(winning_tomb) => {
                            local_meta.groups.remove(&uuid);
                            local_meta.tombstones.insert(uuid, winning_tomb);
                            continue;
                        }
                        ActiveVsTombstone::ActiveWins(winning_state) => {
                            rs = winning_state;
                        }
                    }
                }

                remove_matching_tombstone(&mut local_meta.tombstones, &uuid, SyncEntityKind::Group);
                local_meta.groups.insert(uuid.clone(), rs);
                merged_groups.push(rg.clone());
                report.groups_added.push(uuid);
            }
            (Some(lg), None) => {
                let mut ls = local_meta
                    .groups
                    .get(&uuid)
                    .cloned()
                    .unwrap_or_else(|| fallback_group_state(&lg, &local_meta.device_id, now_unix));
                ls.content_hash = compute_group_content_hash(&lg);
                ls.vclock = effective_item_vclock(&ls);

                if let Some(rt) = remote_tomb {
                    match resolve_active_vs_tombstone(&ls, &rt) {
                        ActiveVsTombstone::TombstoneWins(winning_tomb) => {
                            local_meta.groups.remove(&uuid);
                            local_meta.tombstones.insert(uuid.clone(), winning_tomb);
                            report.groups_deleted.push(uuid);
                            continue;
                        }
                        ActiveVsTombstone::ActiveWins(winning_state) => {
                            ls = winning_state;
                        }
                    }
                }

                local_meta.groups.insert(uuid, ls);
                merged_groups.push(lg);
            }
            (Some(lg), Some(rg)) => {
                remove_matching_tombstone(&mut local_meta.tombstones, &uuid, SyncEntityKind::Group);
                let mut ls = local_meta
                    .groups
                    .get(&uuid)
                    .cloned()
                    .unwrap_or_else(|| fallback_group_state(&lg, &local_meta.device_id, now_unix));
                ls.content_hash = compute_group_content_hash(&lg);
                let rs = sanitize_remote_item_state(
                    remote_meta.groups.get(&uuid),
                    compute_group_content_hash(rg),
                    &remote_meta.device_id,
                    now_unix,
                );

                let ls_vc = effective_item_vclock(&ls);
                let rs_vc = effective_item_vclock(&rs);

                if ls.content_hash == rs.content_hash {
                    let use_remote = (rs.rev, rs.updated_at, rs.updated_by.as_str())
                        > (ls.rev, ls.updated_at, ls.updated_by.as_str());
                    let chosen = if use_remote { &rs } else { &ls };
                    local_meta.groups.insert(
                        uuid,
                        ItemSyncState {
                            rev: ls.rev.max(rs.rev),
                            updated_at: chosen.updated_at,
                            updated_by: chosen.updated_by.clone(),
                            content_hash: chosen.content_hash.clone(),
                            vclock: merge_vclock(&ls_vc, &rs_vc),
                        },
                    );
                    merged_groups.push(lg);
                } else if vclock_dominates(&rs_vc, &ls_vc) {
                    let mut converged = rs;
                    converged.vclock = rs_vc;
                    local_meta.groups.insert(uuid.clone(), converged);
                    merged_groups.push(rg.clone());
                    report.groups_updated.push(uuid);
                } else if vclock_dominates(&ls_vc, &rs_vc) {
                    let mut converged = ls;
                    converged.vclock = ls_vc;
                    local_meta.groups.insert(uuid, converged);
                    merged_groups.push(lg);
                } else {
                    let remote_wins = (
                        rs.updated_at,
                        rs.updated_by.as_str(),
                        rs.content_hash.as_str(),
                    ) > (
                        ls.updated_at,
                        ls.updated_by.as_str(),
                        ls.content_hash.as_str(),
                    );
                    let (winner_group, mut winner_state) =
                        if remote_wins { (rg.clone(), rs) } else { (lg, ls.clone()) };
                    let mut merged_vc = merge_vclock(&ls_vc, &rs_vc);
                    if ls_vc == rs_vc {
                        bump_vclock(&mut merged_vc, &winner_state.updated_by);
                    }
                    winner_state.rev = ls.rev.max(winner_state.rev);
                    winner_state.vclock = merged_vc;

                    local_meta.groups.insert(uuid.clone(), winner_state);
                    merged_groups.push(winner_group);
                    if remote_wins {
                        report.groups_updated.push(uuid);
                    }
                }
            }
        }
    }

    local_db.groups = merged_groups;
}

fn merge_entries(
    local_db: &mut VaultDb,
    local_meta: &mut SyncMeta,
    remote_db: &VaultDb,
    remote_meta: &SyncMeta,
    now_unix: u64,
    report: &mut SyncMergeReport,
) {
    let mut local_entries: HashMap<String, VaultEntry> = local_db
        .entries
        .drain(..)
        .map(|e| (e.uuid.clone(), e))
        .collect();
    let remote_entries: HashMap<&str, &VaultEntry> = remote_db
        .entries
        .iter()
        .map(|e| (e.uuid.as_str(), e))
        .collect();

    let mut all_ids: BTreeSet<String> = BTreeSet::new();
    all_ids.extend(local_entries.keys().cloned());
    all_ids.extend(remote_entries.keys().map(|s| (*s).to_owned()));
    all_ids.extend(local_meta.entries.keys().cloned());
    all_ids.extend(remote_meta.entries.keys().cloned());
    for (uuid, tomb) in &local_meta.tombstones {
        if tomb.entity_kind == SyncEntityKind::Entry {
            all_ids.insert(uuid.clone());
        }
    }
    for (uuid, tomb) in &remote_meta.tombstones {
        if tomb.entity_kind == SyncEntityKind::Entry {
            all_ids.insert(uuid.clone());
        }
    }

    let mut merged_entries: Vec<VaultEntry> = Vec::with_capacity(all_ids.len());
    let mut seen_entry_uuids: HashSet<String> = HashSet::with_capacity(all_ids.len());
    let mut pending_conflict_copies: Vec<(VaultEntry, ItemSyncState, String)> = Vec::new();

    for uuid in all_ids {
        let local_item = local_entries.remove(&uuid);
        let remote_item = remote_entries.get(uuid.as_str()).copied();
        let local_tomb = local_meta
            .tombstones
            .get(&uuid)
            .filter(|t| t.entity_kind == SyncEntityKind::Entry)
            .cloned();
        let remote_tomb = remote_meta
            .tombstones
            .get(&uuid)
            .filter(|t| t.entity_kind == SyncEntityKind::Entry)
            .map(|t| sanitize_remote_tombstone(t, now_unix));

        match (local_item, remote_item) {
            (None, None) => {
                local_meta.entries.remove(&uuid);
                match (local_tomb, remote_tomb) {
                    (Some(lt), Some(rt)) => {
                        local_meta
                            .tombstones
                            .insert(uuid, merge_two_tombstones(&lt, &rt));
                    }
                    (None, Some(rt)) => {
                        let is_expired =
                            now_unix.saturating_sub(rt.deleted_at) > DEFAULT_TOMBSTONE_RETENTION_SECS;
                        let conflicts_with_other_kind = local_meta
                            .tombstones
                            .get(&uuid)
                            .is_some_and(|existing| existing.entity_kind != SyncEntityKind::Entry);
                        if !is_expired && !conflicts_with_other_kind {
                            local_meta.tombstones.insert(uuid, rt);
                        }
                    }
                    _ => {}
                }
            }
            (None, Some(re)) => {
                let mut rs = sanitize_remote_item_state(
                    remote_meta.entries.get(&uuid),
                    compute_entry_content_hash(re),
                    &remote_meta.device_id,
                    now_unix,
                );

                if let Some(lt) = local_tomb {
                    match resolve_active_vs_tombstone(&rs, &lt) {
                        ActiveVsTombstone::TombstoneWins(winning_tomb) => {
                            local_meta.entries.remove(&uuid);
                            local_meta.tombstones.insert(uuid, winning_tomb);
                            continue;
                        }
                        ActiveVsTombstone::ActiveWins(winning_state) => {
                            rs = winning_state;
                        }
                    }
                }

                remove_matching_tombstone(&mut local_meta.tombstones, &uuid, SyncEntityKind::Entry);
                local_meta.entries.insert(uuid.clone(), rs);
                seen_entry_uuids.insert(uuid.clone());
                merged_entries.push(re.clone());
                report.entries_added.push(uuid);
            }
            (Some(le), None) => {
                let mut ls = local_meta
                    .entries
                    .get(&uuid)
                    .cloned()
                    .unwrap_or_else(|| fallback_entry_state(&le, &local_meta.device_id, now_unix));
                ls.content_hash = compute_entry_content_hash(&le);
                ls.vclock = effective_item_vclock(&ls);

                if let Some(rt) = remote_tomb {
                    match resolve_active_vs_tombstone(&ls, &rt) {
                        ActiveVsTombstone::TombstoneWins(winning_tomb) => {
                            local_meta.entries.remove(&uuid);
                            local_meta.tombstones.insert(uuid.clone(), winning_tomb);
                            report.entries_deleted.push(uuid);
                            continue;
                        }
                        ActiveVsTombstone::ActiveWins(winning_state) => {
                            ls = winning_state;
                        }
                    }
                }

                local_meta.entries.insert(uuid.clone(), ls);
                seen_entry_uuids.insert(uuid);
                merged_entries.push(le);
            }
            (Some(le), Some(re)) => {
                remove_matching_tombstone(&mut local_meta.tombstones, &uuid, SyncEntityKind::Entry);
                let mut ls = local_meta
                    .entries
                    .get(&uuid)
                    .cloned()
                    .unwrap_or_else(|| fallback_entry_state(&le, &local_meta.device_id, now_unix));
                ls.content_hash = compute_entry_content_hash(&le);
                let rs = sanitize_remote_item_state(
                    remote_meta.entries.get(&uuid),
                    compute_entry_content_hash(re),
                    &remote_meta.device_id,
                    now_unix,
                );

                let ls_vc = effective_item_vclock(&ls);
                let rs_vc = effective_item_vclock(&rs);

                if ls.content_hash == rs.content_hash {
                    let use_remote = (rs.rev, rs.updated_at, rs.updated_by.as_str())
                        > (ls.rev, ls.updated_at, ls.updated_by.as_str());
                    let chosen = if use_remote { &rs } else { &ls };
                    local_meta.entries.insert(
                        uuid.clone(),
                        ItemSyncState {
                            rev: ls.rev.max(rs.rev),
                            updated_at: chosen.updated_at,
                            updated_by: chosen.updated_by.clone(),
                            content_hash: chosen.content_hash.clone(),
                            vclock: merge_vclock(&ls_vc, &rs_vc),
                        },
                    );
                    seen_entry_uuids.insert(uuid);
                    merged_entries.push(le);
                } else if vclock_dominates(&rs_vc, &ls_vc) {
                    let mut converged = rs;
                    converged.vclock = rs_vc;
                    local_meta.entries.insert(uuid.clone(), converged);
                    seen_entry_uuids.insert(uuid.clone());
                    merged_entries.push(re.clone());
                    report.entries_updated.push(uuid);
                } else if vclock_dominates(&ls_vc, &rs_vc) {
                    let mut converged = ls;
                    converged.vclock = ls_vc;
                    local_meta.entries.insert(uuid.clone(), converged);
                    seen_entry_uuids.insert(uuid);
                    merged_entries.push(le);
                } else if le.favorite != re.favorite
                    && compute_entry_hash_with_favorite(&le, false)
                        == compute_entry_hash_with_favorite(re, false)
                {
                    // Favorite-only concurrent edit: converge deterministically via LWW
                    // without creating redundant conflict copies.
                    let remote_wins = (
                        rs.updated_at,
                        rs.updated_by.as_str(),
                        re.favorite,
                    ) > (
                        ls.updated_at,
                        ls.updated_by.as_str(),
                        le.favorite,
                    );
                    let ls_rev = ls.rev;
                    let rs_rev = rs.rev;
                    let (winner_entry, mut winner_state) =
                        if remote_wins { (re.clone(), rs) } else { (le, ls) };

                    let mut merged_vc = merge_vclock(&ls_vc, &rs_vc);
                    if ls_vc == rs_vc {
                        bump_vclock(&mut merged_vc, &winner_state.updated_by);
                    }
                    winner_state.rev = ls_rev.max(rs_rev);
                    winner_state.content_hash = compute_entry_content_hash(&winner_entry);
                    winner_state.vclock = merged_vc;

                    local_meta.entries.insert(uuid.clone(), winner_state);
                    seen_entry_uuids.insert(uuid.clone());
                    merged_entries.push(winner_entry);
                    if remote_wins {
                        report.entries_updated.push(uuid);
                    }
                } else {
                    // True concurrent fork: deterministic winner keeps `uuid`; losing side is
                    // preserved as an idempotent RFC 4122 UUIDv5 conflict copy inheriting
                    // `loser_state` timestamps, author, rev, and vclock.
                    let remote_wins = (
                        rs.updated_at,
                        rs.updated_by.as_str(),
                        rs.content_hash.as_str(),
                    ) > (
                        ls.updated_at,
                        ls.updated_by.as_str(),
                        ls.content_hash.as_str(),
                    );
                    let ls_rev = ls.rev;
                    let rs_rev = rs.rev;
                    let (winner_entry, mut winner_state, winner_pre_vc, mut conflict_copy, loser_state, loser_pre_vc) =
                        if remote_wins {
                            (re.clone(), rs, rs_vc, le, ls, ls_vc)
                        } else {
                            (le, ls, ls_vc, re.clone(), rs, rs_vc)
                        };

                    let mut merged_vc = merge_vclock(&winner_pre_vc, &loser_pre_vc);
                    if winner_pre_vc == loser_pre_vc {
                        bump_vclock(&mut merged_vc, &winner_state.updated_by);
                    }
                    winner_state.rev = ls_rev.max(rs_rev);
                    winner_state.vclock = merged_vc;

                    local_meta.entries.insert(uuid.clone(), winner_state);
                    seen_entry_uuids.insert(uuid.clone());
                    merged_entries.push(winner_entry);
                    if remote_wins {
                        report.entries_updated.push(uuid.clone());
                    }

                    let copy_uuid = derive_conflict_copy_uuid(
                        &uuid,
                        &loser_state.content_hash,
                        &winner_pre_vc,
                        &loser_pre_vc,
                    );
                    conflict_copy.uuid = copy_uuid.clone();
                    if !conflict_copy.name.ends_with(CONFLICT_COPY_SUFFIX) {
                        conflict_copy.name.push_str(CONFLICT_COPY_SUFFIX);
                    }
                    let copy_state = ItemSyncState {
                        rev: loser_state.rev,
                        updated_at: loser_state.updated_at,
                        updated_by: loser_state.updated_by.clone(),
                        content_hash: compute_entry_content_hash(&conflict_copy),
                        vclock: loser_pre_vc,
                    };

                    pending_conflict_copies.push((conflict_copy, copy_state, uuid));
                }
            }
        }
    }

    for (conflict_copy, copy_state, source_uuid) in pending_conflict_copies {
        let copy_uuid = conflict_copy.uuid.clone();
        if seen_entry_uuids.contains(&copy_uuid) {
            continue;
        }
        if let Some(tomb) = local_meta
            .tombstones
            .get(&copy_uuid)
            .filter(|t| t.entity_kind == SyncEntityKind::Entry)
        {
            if vclock_dominates_or_eq(&effective_tombstone_vclock(tomb), &copy_state.vclock) {
                continue;
            }
            remove_matching_tombstone(&mut local_meta.tombstones, &copy_uuid, SyncEntityKind::Entry);
        }

        seen_entry_uuids.insert(copy_uuid.clone());
        local_meta.entries.insert(copy_uuid.clone(), copy_state);
        merged_entries.push(conflict_copy);
        report.conflict_copy_uuids.push(copy_uuid);
        report.conflicted_source_uuids.push(source_uuid);
    }

    local_db.entries = merged_entries;
}
