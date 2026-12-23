use std::collections::{BTreeMap, HashMap, HashSet};
use std::{fmt, io};

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CoreError, Result};
use crate::model::{
    zeroize_json_value, AegisVaultFile, CipherParams, KeySlot, MasterKey, PasswordSlot, VaultDb,
    VaultDbField, VaultGroup, VaultHeader, AEGIS_DB_VERSION, AEGIS_VAULT_VERSION,
    SLOT_TYPE_PASSWORD,
};

/// Default scrypt work factor N (`2^16`), providing stronger brute-force resistance while
/// remaining compatible with the Aegis Vault v1 specification.
pub const DEFAULT_SCRYPT_N: u32 = 65_536;

/// Default scrypt block size `r`.
pub const DEFAULT_SCRYPT_R: u32 = 8;

/// Default scrypt parallelization factor `p` (`64 MiB`, 4x prior work factor).
pub const DEFAULT_SCRYPT_P: u32 = 2;

/// Minimum scrypt work factor `N` accepted for local encrypted vaults.
pub const MIN_LOCAL_SCRYPT_N: u32 = 32_768;

/// Minimum scrypt block size `r` accepted for local encrypted vaults.
pub const MIN_LOCAL_SCRYPT_R: u32 = 8;

/// Minimum scrypt parallelization factor `p` accepted for local encrypted vaults.
pub const MIN_LOCAL_SCRYPT_P: u32 = 1;

/// Minimum scrypt salt length in bytes accepted for local encrypted vaults.
pub const MIN_LOCAL_SALT_LEN: usize = 16;

/// Maximum permitted `log2(N)` for scrypt key derivation (`N <= 2^20`).
pub const MAX_SCRYPT_LOG_N: u8 = 20;

/// Maximum permitted scrypt block size `r`.
pub const MAX_SCRYPT_R: u32 = 32;

/// Maximum permitted scrypt parallelization factor `p`.
pub const MAX_SCRYPT_P: u32 = 16;

/// Maximum permitted scrypt RAM footprint (`128 * N * r <= 256 MiB`).
pub const MAX_SCRYPT_MEM_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum permitted scrypt work product (`N * r * p <= 2^24`).
pub const MAX_SCRYPT_WORK: u64 = 1u64 << 24;

/// Maximum permitted cumulative scrypt work (`sum(N * r * p)`) across all password slots.
pub const MAX_TOTAL_SCRYPT_WORK: u64 = 1u64 << 24;

/// Maximum permitted number of total key slots (all types combined) in a vault header.
pub const MAX_TOTAL_SLOTS: usize = 64;

/// Maximum permitted number of password slots in a single vault header.
pub const MAX_PASSWORD_SLOTS: usize = 16;

/// Maximum permitted scrypt salt length in bytes.
pub const MAX_SALT_LEN: usize = 128;

/// Maximum permitted size in bytes of an Aegis vault JSON document.
pub const MAX_VAULT_JSON_BYTES: usize = 32 * 1024 * 1024;

/// Policy controlling minimum `scrypt` strength requirements during vault decryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScryptPolicy {
    /// Enforces baseline security floors (`n >= 32_768`, `r >= 8`, `p >= 1`, `salt >= 16B`).
    LocalVault,
    /// Permits older external Aegis backups with weaker historical KDF parameters.
    LegacyAegisImport,
}

/// Unlocked vault cryptographic material encapsulating the [`MasterKey`] and its wrapped
/// [`PasswordSlot`], allowing repeated vault saves without retaining the plaintext password or
/// re-running `scrypt`.
#[derive(Clone)]
pub struct VaultKeyMaterial {
    master_key: MasterKey,
    password_slot: PasswordSlot,
}

impl VaultKeyMaterial {
    /// Returns a reference to the unwrapped 256-bit master key.
    pub fn master_key(&self) -> &MasterKey {
        &self.master_key
    }

    /// Returns a reference to the wrapped password slot (`type = 1`).
    pub fn password_slot(&self) -> &PasswordSlot {
        &self.password_slot
    }
}

impl fmt::Debug for VaultKeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultKeyMaterial")
            .field("master_key", &"[REDACTED]")
            .field("slot_uuid", &self.password_slot.uuid)
            .field("n", &self.password_slot.n)
            .field("r", &self.password_slot.r)
            .field("p", &self.password_slot.p)
            .finish()
    }
}

impl Zeroize for VaultKeyMaterial {
    fn zeroize(&mut self) {
        self.master_key.zeroize();
        self.password_slot.zeroize();
    }
}

impl Drop for VaultKeyMaterial {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultKeyMaterial {}

/// Length in bytes of the AES-256 master key.
pub const MASTER_KEY_LEN: usize = 32;

/// Length in bytes of the scrypt random salt.
pub const SALT_LEN: usize = 32;

/// Length in bytes of an AES-256-GCM nonce (96 bits).
pub const NONCE_LEN: usize = 12;

/// Length in bytes of an AES-256-GCM authentication tag (128 bits).
pub const TAG_LEN: usize = 16;

#[derive(Deserialize)]
struct RawVaultHeader {
    #[serde(default)]
    slots: Option<Vec<serde_json::Value>>,
    #[serde(default)]
    params: Option<CipherParams>,
}

#[derive(Deserialize)]
struct RawVaultEnvelope {
    version: u32,
    header: RawVaultHeader,
    db: serde_json::Value,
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

fn decode_hex_into(value: &str, dest: &mut [u8], label: &str) -> Result<()> {
    let trimmed = value.trim();
    let expected_hex_len = dest.len().checked_mul(2).ok_or_else(|| {
        CoreError::CorruptedCiphertext(format!("unexpected buffer size in {label}"))
    })?;
    if trimmed.len() != expected_hex_len {
        return Err(CoreError::CorruptedCiphertext(format!(
            "unexpected length in {label}: expected {} bytes",
            dest.len()
        )));
    }
    hex::decode_to_slice(trimmed, dest)
        .map_err(|_| CoreError::CorruptedCiphertext(format!("invalid hex in {label}")))?;
    Ok(())
}

fn decode_hex_fixed<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    decode_hex_into(value, &mut out, label)?;
    Ok(out)
}

fn validate_scrypt_params(
    n: u32,
    r: u32,
    p: u32,
    salt_len: usize,
    policy: ScryptPolicy,
) -> Result<u8> {
    let (min_n, min_r, min_p, min_salt) = match policy {
        ScryptPolicy::LocalVault => (
            MIN_LOCAL_SCRYPT_N,
            MIN_LOCAL_SCRYPT_R,
            MIN_LOCAL_SCRYPT_P,
            MIN_LOCAL_SALT_LEN,
        ),
        ScryptPolicy::LegacyAegisImport => (2, 1, 1, 1),
    };

    if salt_len < min_salt || salt_len > MAX_SALT_LEN {
        return Err(CoreError::InvalidScryptParams(format!(
            "salt length {salt_len} must be within {min_salt}..={MAX_SALT_LEN} bytes"
        )));
    }

    if n < min_n || !n.is_power_of_two() || r < min_r || p < min_p {
        return Err(CoreError::InvalidScryptParams(format!(
            "n={n}, r={r}, p={p} must satisfy n >= {min_n} (power of 2), r >= {min_r}, p >= {min_p}"
        )));
    }

    let log_n = u8::try_from(n.trailing_zeros())
        .map_err(|_| CoreError::InvalidScryptParams(format!("invalid log_n for n={n}")))?;
    if log_n > MAX_SCRYPT_LOG_N {
        return Err(CoreError::InvalidScryptParams(format!(
            "log_n={log_n} exceeds maximum {MAX_SCRYPT_LOG_N}"
        )));
    }
    if r > MAX_SCRYPT_R {
        return Err(CoreError::InvalidScryptParams(format!(
            "r={r} exceeds maximum {MAX_SCRYPT_R}"
        )));
    }
    if p > MAX_SCRYPT_P {
        return Err(CoreError::InvalidScryptParams(format!(
            "p={p} exceeds maximum {MAX_SCRYPT_P}"
        )));
    }

    let mem_bytes = 128u64
        .checked_mul(u64::from(n))
        .and_then(|v| v.checked_mul(u64::from(r)))
        .ok_or_else(|| {
            CoreError::InvalidScryptParams("scrypt memory calculation overflow".to_owned())
        })?;
    if mem_bytes > MAX_SCRYPT_MEM_BYTES {
        return Err(CoreError::InvalidScryptParams(format!(
            "scrypt memory requirement {mem_bytes} bytes exceeds maximum {MAX_SCRYPT_MEM_BYTES}"
        )));
    }

    let work = u64::from(n)
        .checked_mul(u64::from(r))
        .and_then(|v| v.checked_mul(u64::from(p)))
        .ok_or_else(|| {
            CoreError::InvalidScryptParams("scrypt work calculation overflow".to_owned())
        })?;
    if work > MAX_SCRYPT_WORK {
        return Err(CoreError::InvalidScryptParams(format!(
            "scrypt work N*r*p={work} exceeds maximum {MAX_SCRYPT_WORK}"
        )));
    }

    Ok(log_n)
}

fn derive_scrypt_key_validated(
    password: &[u8],
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    let params = scrypt::Params::new(log_n, r, p, MASTER_KEY_LEN)
        .map_err(|e| CoreError::InvalidScryptParams(e.to_string()))?;

    let mut derived = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    scrypt::scrypt(password, salt, &params, &mut *derived)
        .map_err(|e| CoreError::InvalidScryptParams(e.to_string()))?;
    Ok(derived)
}

fn derive_scrypt_key(
    password: &[u8],
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
    policy: ScryptPolicy,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    let log_n = validate_scrypt_params(n, r, p, salt.len(), policy)?;
    derive_scrypt_key_validated(password, salt, log_n, r, p)
}

fn aes_gcm_encrypt_detached(
    key: &[u8; MASTER_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    buffer: &mut [u8],
) -> Result<[u8; TAG_LEN]> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CoreError::EncryptionFailed(format!("invalid AES-256 key: {e}")))?;
    let gcm_nonce = Nonce::from(*nonce);
    let tag = cipher
        .encrypt_in_place_detached(&gcm_nonce, b"", buffer)
        .map_err(|e| CoreError::EncryptionFailed(format!("AES-GCM encryption failed: {e}")))?;
    let mut tag_bytes = [0u8; TAG_LEN];
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok(tag_bytes)
}

fn aes_gcm_decrypt_detached(
    key: &[u8; MASTER_KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    tag: &[u8; TAG_LEN],
    buffer: &mut [u8],
) -> std::result::Result<(), aes_gcm::Error> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| aes_gcm::Error)?;
    let gcm_nonce = Nonce::from(*nonce);
    let gcm_tag = Tag::from(*tag);
    cipher.decrypt_in_place_detached(&gcm_nonce, b"", buffer, &gcm_tag)
}

fn constant_time_eq_key(a: &[u8; MASTER_KEY_LEN], b: &[u8; MASTER_KEY_LEN]) -> bool {
    let mut diff = 0u8;
    for i in 0..MASTER_KEY_LEN {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn try_unwrap_password_slot(
    slot: &PasswordSlot,
    password: &[u8],
    policy: ScryptPolicy,
) -> Result<Option<MasterKey>> {
    // Validate all hex lengths, KDF bounds, and wrapped key BEFORE running expensive scrypt.
    let salt_hex = slot.salt.trim();
    if salt_hex.is_empty() || !salt_hex.len().is_multiple_of(2) || salt_hex.len() > MAX_SALT_LEN * 2 {
        return Err(CoreError::InvalidScryptParams(format!(
            "salt hex length {} must be even and within 2..={}",
            salt_hex.len(),
            MAX_SALT_LEN * 2
        )));
    }
    let salt = Zeroizing::new(hex::decode(salt_hex).map_err(|_| {
        CoreError::CorruptedCiphertext("invalid hex in slot salt".to_owned())
    })?);
    let log_n = validate_scrypt_params(slot.n, slot.r, slot.p, salt.len(), policy)?;
    let nonce = decode_hex_fixed::<NONCE_LEN>(&slot.key_params.nonce, "slot key_params.nonce")?;
    let tag = decode_hex_fixed::<TAG_LEN>(&slot.key_params.tag, "slot key_params.tag")?;
    let mut master_key = MasterKey::zeroed();
    decode_hex_into(&slot.key, master_key.as_mut_bytes(), "slot key")?;

    let derived = derive_scrypt_key_validated(password, &salt, log_n, slot.r, slot.p)?;
    match aes_gcm_decrypt_detached(&derived, &nonce, &tag, master_key.as_mut_bytes()) {
        Ok(()) => Ok(Some(master_key)),
        Err(_) => Ok(None),
    }
}

fn check_slot_budget(raw_slots: &[serde_json::Value]) -> Result<Vec<serde_json::Value>> {
    if raw_slots.len() > MAX_TOTAL_SLOTS {
        return Err(CoreError::InvalidScryptParams(format!(
            "total slot count {} exceeds maximum {MAX_TOTAL_SLOTS}",
            raw_slots.len()
        )));
    }

    let password_slot_values: Vec<serde_json::Value> = raw_slots
        .iter()
        .filter(|slot| {
            slot.get("type").and_then(|v| v.as_u64()) == Some(u64::from(SLOT_TYPE_PASSWORD))
        })
        .cloned()
        .collect();

    if password_slot_values.is_empty() {
        return Err(CoreError::NoPasswordSlot);
    }
    if password_slot_values.len() > MAX_PASSWORD_SLOTS {
        return Err(CoreError::InvalidScryptParams(format!(
            "password slot count {} exceeds maximum {MAX_PASSWORD_SLOTS}",
            password_slot_values.len()
        )));
    }

    let mut total_work = 0u64;
    for raw_slot in &password_slot_values {
        let n_val = raw_slot.get("n").and_then(|v| v.as_u64());
        let r_val = raw_slot.get("r").and_then(|v| v.as_u64());
        let p_val = raw_slot.get("p").and_then(|v| v.as_u64());
        if let (Some(n), Some(r), Some(p)) = (n_val, r_val, p_val) {
            let slot_work = n
                .checked_mul(r)
                .and_then(|v| v.checked_mul(p))
                .ok_or_else(|| {
                    CoreError::InvalidScryptParams("scrypt work calculation overflow".to_owned())
                })?;
            if slot_work > MAX_SCRYPT_WORK {
                return Err(CoreError::InvalidScryptParams(format!(
                    "scrypt work N*r*p={slot_work} exceeds maximum {MAX_SCRYPT_WORK}"
                )));
            }
            total_work = total_work.checked_add(slot_work).ok_or_else(|| {
                CoreError::InvalidScryptParams("cumulative scrypt work overflow".to_owned())
            })?;
            if total_work > MAX_TOTAL_SCRYPT_WORK {
                return Err(CoreError::InvalidScryptParams(format!(
                    "total scrypt work {total_work} across password slots exceeds maximum {MAX_TOTAL_SCRYPT_WORK}"
                )));
            }
        }
    }

    Ok(password_slot_values)
}

fn get_or_create_group(
    groups: &mut Vec<VaultGroup>,
    name_to_uuid: &mut HashMap<String, String>,
    group_name: &str,
) -> String {
    if let Some(existing_uuid) = name_to_uuid.get(group_name) {
        return existing_uuid.clone();
    }
    let uuid = Uuid::new_v4().to_string();
    groups.push(VaultGroup {
        uuid: uuid.clone(),
        name: group_name.to_owned(),
        extra: BTreeMap::new(),
    });
    name_to_uuid.insert(group_name.to_owned(), uuid.clone());
    uuid
}

/// Ensures every entry in `db.entries` has a non-empty, strictly unique UUID.
///
/// Preserves the first occurrence of each valid UUID verbatim and reassigns a fresh UUID v4
/// to subsequent duplicates or blank UUIDs without dropping any entry. Returns `true` if any
/// entry UUID was modified.
pub(crate) fn deduplicate_entry_uuids(db: &mut VaultDb) -> bool {
    let mut reserved: HashSet<String> = db
        .entries
        .iter()
        .map(|entry| entry.uuid.trim())
        .filter(|uuid| !uuid.is_empty())
        .map(str::to_owned)
        .collect();
    let mut seen: HashSet<String> = HashSet::with_capacity(db.entries.len());
    let mut changed = false;

    for entry in &mut db.entries {
        let trimmed = entry.uuid.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            if trimmed.len() != entry.uuid.len() {
                entry.uuid = trimmed.to_owned();
                changed = true;
            }
            continue;
        }

        let mut fresh = Uuid::new_v4().to_string();
        while reserved.contains(&fresh) {
            fresh = Uuid::new_v4().to_string();
        }
        reserved.insert(fresh.clone());
        seen.insert(fresh.clone());
        entry.uuid = fresh;
        changed = true;
    }

    changed
}

/// Ensures every group in `db.groups` has a non-empty, strictly unique UUID, remapping and
/// deduplicating any affected `entry.groups` references. Returns `true` if modified.
pub(crate) fn deduplicate_group_uuids(db: &mut VaultDb) -> bool {
    let mut reserved: HashSet<String> = db
        .groups
        .iter()
        .map(|g| g.uuid.trim())
        .filter(|uuid| !uuid.is_empty())
        .map(str::to_owned)
        .collect();
    let mut seen: HashSet<String> = HashSet::with_capacity(db.groups.len());
    let mut changed = false;

    for group in &mut db.groups {
        let trimmed = group.uuid.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_owned()) {
            if trimmed.len() != group.uuid.len() {
                let trimmed_owned = trimmed.to_owned();
                let old = std::mem::replace(&mut group.uuid, trimmed_owned.clone());
                for entry in &mut db.entries {
                    for g_ref in &mut entry.groups {
                        if g_ref == &old {
                            *g_ref = trimmed_owned.clone();
                        }
                    }
                }
                changed = true;
            }
            continue;
        }

        let mut fresh = Uuid::new_v4().to_string();
        while reserved.contains(&fresh) {
            fresh = Uuid::new_v4().to_string();
        }
        reserved.insert(fresh.clone());
        seen.insert(fresh.clone());
        group.uuid = fresh;
        changed = true;
    }

    if changed {
        let valid: HashSet<&str> = db.groups.iter().map(|g| g.uuid.as_str()).collect();
        for entry in &mut db.entries {
            let mut dedup = HashSet::with_capacity(entry.groups.len());
            entry.groups.retain(|g_ref| {
                let t = g_ref.trim();
                valid.contains(t) && dedup.insert(g_ref.clone())
            });
        }
    }

    changed
}

pub(crate) fn normalize_vault_db(db: &mut VaultDb) {
    if db.version < AEGIS_DB_VERSION {
        let had_no_groups = db.groups.is_empty();
        let mut name_to_uuid: HashMap<String, String> = HashMap::new();
        for group in &db.groups {
            name_to_uuid
                .entry(group.name.clone())
                .or_insert_with(|| group.uuid.clone());
        }

        for entry in &mut db.entries {
            if had_no_groups && !entry.groups.is_empty() {
                let legacy_groups = std::mem::take(&mut entry.groups);
                for raw_ref in legacy_groups {
                    let trimmed = raw_ref.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let target_uuid = if Uuid::parse_str(trimmed).is_ok() {
                        trimmed.to_owned()
                    } else {
                        get_or_create_group(&mut db.groups, &mut name_to_uuid, trimmed)
                    };
                    if !entry.groups.contains(&target_uuid) {
                        entry.groups.push(target_uuid);
                    }
                }
            }

            if let Some(legacy_group_val) = entry.extra.remove("group") {
                match legacy_group_val {
                    serde_json::Value::String(group_name) => {
                        let trimmed = group_name.trim();
                        if !trimmed.is_empty() {
                            let group_uuid =
                                get_or_create_group(&mut db.groups, &mut name_to_uuid, trimmed);
                            if !entry.groups.contains(&group_uuid) {
                                entry.groups.push(group_uuid);
                            }
                        }
                    }
                    serde_json::Value::Null => {}
                    other => {
                        entry.extra.insert("group".to_owned(), other);
                    }
                }
            }
        }

        db.version = AEGIS_DB_VERSION;
    }

    let _ = deduplicate_group_uuids(db);
    let _ = deduplicate_entry_uuids(db);
}

fn has_non_empty_encryption_header(header: &RawVaultHeader) -> bool {
    header.slots.as_ref().is_some_and(|s| !s.is_empty()) || header.params.is_some()
}

fn decode_db_base64(db_b64: &str, policy: ScryptPolicy) -> Result<Zeroizing<Vec<u8>>> {
    match policy {
        ScryptPolicy::LocalVault => STANDARD
            .decode(db_b64.trim())
            .map(Zeroizing::new)
            .map_err(|_| CoreError::CorruptedCiphertext("invalid base64 in db field".to_owned())),
        ScryptPolicy::LegacyAegisImport => {
            let mut stripped = Zeroizing::new(String::with_capacity(db_b64.len()));
            for ch in db_b64.chars() {
                if !ch.is_ascii_whitespace() {
                    stripped.push(ch);
                }
            }
            STANDARD
                .decode(stripped.as_bytes())
                .or_else(|_| STANDARD_NO_PAD.decode(stripped.as_bytes()))
                .map(Zeroizing::new)
                .map_err(|_| CoreError::CorruptedCiphertext("invalid base64 in db field".to_owned()))
        }
    }
}

/// Checks whether a serialized Aegis Vault v1 JSON document has an encrypted `db` payload
/// without deserializing the full inner database.
pub fn is_encrypted_aegis_vault(json_bytes: &[u8]) -> Result<bool> {
    if json_bytes.len() > MAX_VAULT_JSON_BYTES {
        return Err(CoreError::CorruptedCiphertext(
            "vault json exceeds maximum allowed size".to_owned(),
        ));
    }
    let mut envelope: RawVaultEnvelope = serde_json::from_slice(json_bytes)?;
    if envelope.version != AEGIS_VAULT_VERSION {
        zeroize_json_value(&mut envelope.db);
        return Err(CoreError::UnsupportedVaultVersion(envelope.version));
    }

    let result = if envelope.db.is_string() {
        if envelope.header.slots.is_none() || envelope.header.params.is_none() {
            Err(CoreError::CorruptedCiphertext(
                "encrypted vault must contain header.slots and header.params".to_owned(),
            ))
        } else {
            Ok(true)
        }
    } else if envelope.db.is_object() {
        if has_non_empty_encryption_header(&envelope.header) {
            Err(CoreError::CorruptedCiphertext(
                "plaintext vault must not contain non-empty header.slots or non-null header.params"
                    .to_owned(),
            ))
        } else {
            Ok(false)
        }
    } else {
        Err(CoreError::CorruptedCiphertext(
            "vault db field must be a Base64 string or JSON object".to_owned(),
        ))
    };
    zeroize_json_value(&mut envelope.db);
    result
}

fn decrypt_encrypted_db_and_slot(
    header: RawVaultHeader,
    db_b64: Zeroizing<String>,
    password_bytes: &[u8],
    policy: ScryptPolicy,
) -> Result<(VaultDb, VaultKeyMaterial)> {
    let slots = header.slots.ok_or_else(|| {
        CoreError::CorruptedCiphertext("missing header.slots in encrypted vault".to_owned())
    })?;
    let db_params = header.params.ok_or_else(|| {
        CoreError::CorruptedCiphertext("missing header.params in encrypted vault".to_owned())
    })?;

    // Validate outer cipher parameters and cumulative scrypt budget before any KDF execution.
    let db_nonce = decode_hex_fixed::<NONCE_LEN>(&db_params.nonce, "header.params.nonce")?;
    let db_tag = decode_hex_fixed::<TAG_LEN>(&db_params.tag, "header.params.tag")?;
    let password_slot_values = check_slot_budget(&slots)?;

    let mut unlocked: Option<(MasterKey, PasswordSlot)> = None;
    let mut saw_password_mismatch = false;
    let mut first_structural_err: Option<CoreError> = None;

    for raw_slot in password_slot_values {
        let slot: PasswordSlot = match serde_json::from_value(raw_slot) {
            Ok(parsed) => parsed,
            Err(_) => {
                if first_structural_err.is_none() {
                    first_structural_err = Some(CoreError::CorruptedCiphertext(
                        "malformed password slot".to_owned(),
                    ));
                }
                continue;
            }
        };

        match try_unwrap_password_slot(&slot, password_bytes, policy) {
            Ok(Some(unwrapped)) => {
                unlocked = Some((unwrapped, slot));
                break;
            }
            Ok(None) => {
                saw_password_mismatch = true;
            }
            Err(err) => {
                if first_structural_err.is_none() {
                    first_structural_err = Some(err);
                }
            }
        }
    }

    let (master_key, password_slot) = match unlocked {
        Some(pair) => pair,
        None if saw_password_mismatch => return Err(CoreError::InvalidPassword),
        None => return Err(first_structural_err.unwrap_or(CoreError::InvalidPassword)),
    };

    let mut ciphertext = decode_db_base64(&db_b64, policy)?;
    aes_gcm_decrypt_detached(master_key.as_bytes(), &db_nonce, &db_tag, &mut ciphertext).map_err(
        |_| {
            CoreError::CorruptedCiphertext(
                "AES-GCM tag verification failed on db payload".to_owned(),
            )
        },
    )?;

    let json_str = std::str::from_utf8(&ciphertext)?;
    let mut db: VaultDb = serde_json::from_str(json_str).map_err(|err| {
        CoreError::CorruptedCiphertext(format!(
            "invalid decrypted vault json ({:?} at line {}, column {})",
            err.classify(),
            err.line(),
            err.column()
        ))
    })?;
    if !(1..=AEGIS_DB_VERSION).contains(&db.version) {
        return Err(CoreError::UnsupportedDbVersion(db.version));
    }
    normalize_vault_db(&mut db);
    Ok((
        db,
        VaultKeyMaterial {
            master_key,
            password_slot,
        },
    ))
}

/// Decrypts an encrypted Aegis Vault v1 JSON file, rejecting plaintext vaults, and returns both
/// the normalized DB v3 [`VaultDb`] and its [`VaultKeyMaterial`] under `policy`.
pub fn decrypt_encrypted_aegis_vault_with_key(
    json_bytes: &[u8],
    password: impl AsRef<str>,
    policy: ScryptPolicy,
) -> Result<(VaultDb, VaultKeyMaterial)> {
    if json_bytes.len() > MAX_VAULT_JSON_BYTES {
        return Err(CoreError::CorruptedCiphertext(
            "vault json exceeds maximum allowed size".to_owned(),
        ));
    }
    let mut envelope: RawVaultEnvelope = serde_json::from_slice(json_bytes)?;
    if envelope.version != AEGIS_VAULT_VERSION {
        zeroize_json_value(&mut envelope.db);
        return Err(CoreError::UnsupportedVaultVersion(envelope.version));
    }

    match envelope.db {
        serde_json::Value::String(db_b64) => {
            let db_b64 = Zeroizing::new(db_b64);
            decrypt_encrypted_db_and_slot(envelope.header, db_b64, password.as_ref().as_bytes(), policy)
        }
        serde_json::Value::Object(_) => {
            zeroize_json_value(&mut envelope.db);
            Err(CoreError::CorruptedCiphertext(
                "plaintext vault is not permitted when opening an encrypted vault".to_owned(),
            ))
        }
        _ => {
            zeroize_json_value(&mut envelope.db);
            Err(CoreError::CorruptedCiphertext(
                "vault db field must be a Base64 string or JSON object".to_owned(),
            ))
        }
    }
}

/// Decrypts (or imports plaintext) an Aegis Vault v1 JSON file into a normalized DB v3 [`VaultDb`].
///
/// Password slots (`type = 1`) are evaluated using `scrypt` + AES-256-GCM; non-password slots
/// (such as biometric slots `type = 2` or raw slots `type = 0`) are safely ignored. Damaged
/// individual password slots are skipped so subsequent valid slots can still unlock the vault.
/// Inner databases using version 1 or 2 are upgraded to DB v3 in memory.
pub fn decrypt_aegis_vault(json_bytes: &[u8], password: impl AsRef<str>) -> Result<VaultDb> {
    if json_bytes.len() > MAX_VAULT_JSON_BYTES {
        return Err(CoreError::CorruptedCiphertext(
            "vault json exceeds maximum allowed size".to_owned(),
        ));
    }
    let mut envelope: RawVaultEnvelope = serde_json::from_slice(json_bytes)?;
    if envelope.version != AEGIS_VAULT_VERSION {
        zeroize_json_value(&mut envelope.db);
        return Err(CoreError::UnsupportedVaultVersion(envelope.version));
    }

    match envelope.db {
        serde_json::Value::Object(_) => {
            if has_non_empty_encryption_header(&envelope.header) {
                zeroize_json_value(&mut envelope.db);
                return Err(CoreError::CorruptedCiphertext(
                    "plaintext vault must not contain non-empty header.slots or non-null header.params"
                        .to_owned(),
                ));
            }
            let parse_res = VaultDb::deserialize(&envelope.db);
            zeroize_json_value(&mut envelope.db);
            let mut db = parse_res?;
            if !(1..=AEGIS_DB_VERSION).contains(&db.version) {
                return Err(CoreError::UnsupportedDbVersion(db.version));
            }
            normalize_vault_db(&mut db);
            Ok(db)
        }
        serde_json::Value::String(db_b64) => {
            let db_b64 = Zeroizing::new(db_b64);
            let (db, _key_material) = decrypt_encrypted_db_and_slot(
                envelope.header,
                db_b64,
                password.as_ref().as_bytes(),
                ScryptPolicy::LegacyAegisImport,
            )?;
            Ok(db)
        }
        _ => {
            zeroize_json_value(&mut envelope.db);
            Err(CoreError::CorruptedCiphertext(
                "vault db field must be a Base64 string or JSON object".to_owned(),
            ))
        }
    }
}

/// Generates a fresh 256-bit master key and scrypt-wrapped [`PasswordSlot`] using the current
/// default parameters (`DEFAULT_SCRYPT_N`, `DEFAULT_SCRYPT_R`, `DEFAULT_SCRYPT_P`).
pub fn create_vault_key_material(password: impl AsRef<str>) -> Result<VaultKeyMaterial> {
    let mut master_key = MasterKey::zeroed();
    let mut salt = Zeroizing::new([0u8; SALT_LEN]);
    let mut slot_nonce = [0u8; NONCE_LEN];

    OsRng.fill_bytes(master_key.as_mut_bytes());
    OsRng.fill_bytes(&mut *salt);
    OsRng.fill_bytes(&mut slot_nonce);

    let wrapping_key = derive_scrypt_key(
        password.as_ref().as_bytes(),
        &*salt,
        DEFAULT_SCRYPT_N,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
        ScryptPolicy::LocalVault,
    )?;

    let mut wrapped_key_buf = Zeroizing::new(*master_key.as_bytes());
    let slot_tag = aes_gcm_encrypt_detached(&wrapping_key, &slot_nonce, &mut *wrapped_key_buf)?;

    let password_slot = PasswordSlot {
        slot_type: SLOT_TYPE_PASSWORD,
        uuid: Uuid::new_v4().to_string(),
        key: hex::encode(*wrapped_key_buf),
        key_params: CipherParams {
            nonce: hex::encode(slot_nonce),
            tag: hex::encode(slot_tag),
        },
        n: DEFAULT_SCRYPT_N,
        r: DEFAULT_SCRYPT_R,
        p: DEFAULT_SCRYPT_P,
        salt: hex::encode(*salt),
        repaired: true,
        is_backup: Some(false),
        extra: BTreeMap::new(),
    };

    Ok(VaultKeyMaterial {
        master_key,
        password_slot,
    })
}

/// Verifies `password` against an active [`VaultKeyMaterial`]'s wrapped password slot using
/// constant-time master-key comparison.
pub fn verify_password_against_key_material(
    key_material: &VaultKeyMaterial,
    password: impl AsRef<str>,
) -> Result<()> {
    match try_unwrap_password_slot(
        &key_material.password_slot,
        password.as_ref().as_bytes(),
        ScryptPolicy::LegacyAegisImport,
    )? {
        Some(unwrapped)
            if constant_time_eq_key(unwrapped.as_bytes(), key_material.master_key.as_bytes()) =>
        {
            Ok(())
        }
        _ => Err(CoreError::InvalidPassword),
    }
}

/// Encrypts a [`VaultDb`] (DB v3) reusing an active [`VaultKeyMaterial`]'s master key and
/// password slot, generating a fresh random 12-byte `db_nonce` on every call.
///
/// Avoids retaining plaintext passwords in memory and skips `scrypt` on routine saves.
pub fn encrypt_aegis_vault_with_key_material(
    db: &VaultDb,
    key_material: &VaultKeyMaterial,
) -> Result<Zeroizing<Vec<u8>>> {
    if db.version != AEGIS_DB_VERSION {
        return Err(CoreError::UnsupportedDbVersion(db.version));
    }

    let mut db_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut db_nonce);

    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, db)?;
    let mut plaintext_db = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *plaintext_db, db)?;

    let db_tag = aes_gcm_encrypt_detached(
        key_material.master_key.as_bytes(),
        &db_nonce,
        &mut plaintext_db,
    )?;
    let encoded_db = Zeroizing::new(STANDARD.encode(&*plaintext_db));

    let vault_file = AegisVaultFile {
        version: AEGIS_VAULT_VERSION,
        header: VaultHeader {
            slots: Some(vec![KeySlot::Password(key_material.password_slot.clone())]),
            params: Some(CipherParams {
                nonce: hex::encode(db_nonce),
                tag: hex::encode(db_tag),
            }),
            extra: BTreeMap::new(),
        },
        db: VaultDbField::Encrypted(encoded_db.as_str().to_owned()),
        extra: BTreeMap::new(),
    };

    let mut out_counter = CountingWriter(0);
    serde_json::to_writer_pretty(&mut out_counter, &vault_file)?;
    let mut out = Zeroizing::new(Vec::with_capacity(out_counter.0));
    serde_json::to_writer_pretty(&mut *out, &vault_file)?;
    Ok(out)
}

/// Encrypts a [`VaultDb`] (DB v3) into a standard Aegis Vault v1 JSON byte vector.
///
/// Generates a fresh CSPRNG 32-byte master key, 32-byte scrypt salt, and two independent
/// 12-byte AES-256-GCM nonces (one for key wrapping, one for DB encryption) on every call,
/// emitting only a single clean password slot (`type = 1`, `repaired = true`, `is_backup = false`).
pub fn encrypt_aegis_vault(db: &VaultDb, password: impl AsRef<str>) -> Result<Vec<u8>> {
    let key_material = create_vault_key_material(password)?;
    let encrypted = encrypt_aegis_vault_with_key_material(db, &key_material)?;
    Ok(encrypted.to_vec())
}
