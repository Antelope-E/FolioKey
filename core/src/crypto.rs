use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::{
    AegisVaultFile, CipherParams, KeySlot, MasterKey, PasswordSlot, VaultDb, VaultDbField,
    VaultGroup, VaultHeader, AEGIS_DB_VERSION, AEGIS_VAULT_VERSION, SLOT_TYPE_PASSWORD,
};

/// Default scrypt work factor N (`2^15`), matching Aegis Vault v1 specification.
pub const DEFAULT_SCRYPT_N: u32 = 32_768;

/// Default scrypt block size `r`.
pub const DEFAULT_SCRYPT_R: u32 = 8;

/// Default scrypt parallelization factor `p`.
pub const DEFAULT_SCRYPT_P: u32 = 1;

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

/// Maximum permitted number of password slots in a single vault header.
pub const MAX_PASSWORD_SLOTS: usize = 16;

/// Maximum permitted scrypt salt length in bytes.
pub const MAX_SALT_LEN: usize = 128;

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
    let bytes = Zeroizing::new(
        hex::decode(value.trim())
            .map_err(|e| CoreError::CorruptedCiphertext(format!("invalid hex in {label}: {e}")))?,
    );
    if bytes.len() != dest.len() {
        return Err(CoreError::CorruptedCiphertext(format!(
            "unexpected length in {label}: expected {} bytes, got {}",
            dest.len(),
            bytes.len()
        )));
    }
    dest.copy_from_slice(&bytes);
    Ok(())
}

fn decode_hex_fixed<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    decode_hex_into(value, &mut out, label)?;
    Ok(out)
}

fn derive_scrypt_key(
    password: &[u8],
    salt: &[u8],
    n: u32,
    r: u32,
    p: u32,
) -> Result<Zeroizing<[u8; MASTER_KEY_LEN]>> {
    if salt.is_empty() || salt.len() > MAX_SALT_LEN {
        return Err(CoreError::InvalidScryptParams(format!(
            "salt length {} must be within 1..={MAX_SALT_LEN} bytes",
            salt.len()
        )));
    }

    if n < 2 || !n.is_power_of_two() || r == 0 || p == 0 {
        return Err(CoreError::InvalidScryptParams(format!(
            "n={n}, r={r}, p={p} must satisfy n >= 2 (power of 2), r > 0, p > 0"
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
        .ok_or_else(|| CoreError::InvalidScryptParams("scrypt memory calculation overflow".to_owned()))?;
    if mem_bytes > MAX_SCRYPT_MEM_BYTES {
        return Err(CoreError::InvalidScryptParams(format!(
            "scrypt memory requirement {mem_bytes} bytes exceeds maximum {MAX_SCRYPT_MEM_BYTES}"
        )));
    }

    let work = u64::from(n)
        .checked_mul(u64::from(r))
        .and_then(|v| v.checked_mul(u64::from(p)))
        .ok_or_else(|| CoreError::InvalidScryptParams("scrypt work calculation overflow".to_owned()))?;
    if work > MAX_SCRYPT_WORK {
        return Err(CoreError::InvalidScryptParams(format!(
            "scrypt work N*r*p={work} exceeds maximum {MAX_SCRYPT_WORK}"
        )));
    }

    let params = scrypt::Params::new(log_n, r, p, MASTER_KEY_LEN)
        .map_err(|e| CoreError::InvalidScryptParams(e.to_string()))?;

    let mut derived = Zeroizing::new([0u8; MASTER_KEY_LEN]);
    scrypt::scrypt(password, salt, &params, &mut *derived)
        .map_err(|e| CoreError::InvalidScryptParams(e.to_string()))?;
    Ok(derived)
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

fn try_unwrap_password_slot(slot: &PasswordSlot, password: &[u8]) -> Result<Option<MasterKey>> {
    let salt_hex = slot.salt.trim();
    if salt_hex.is_empty() || salt_hex.len() > MAX_SALT_LEN * 2 {
        return Err(CoreError::InvalidScryptParams(format!(
            "salt hex length {} must be within 1..={}",
            salt_hex.len(),
            MAX_SALT_LEN * 2
        )));
    }
    let salt = hex::decode(salt_hex)
        .map_err(|e| CoreError::CorruptedCiphertext(format!("invalid hex in slot salt: {e}")))?;

    let nonce = decode_hex_fixed::<NONCE_LEN>(&slot.key_params.nonce, "slot key_params.nonce")?;
    let tag = decode_hex_fixed::<TAG_LEN>(&slot.key_params.tag, "slot key_params.tag")?;

    let derived = derive_scrypt_key(password, &salt, slot.n, slot.r, slot.p)?;
    let mut master_key = MasterKey::zeroed();
    decode_hex_into(&slot.key, master_key.as_mut_bytes(), "slot key")?;

    match aes_gcm_decrypt_detached(&derived, &nonce, &tag, master_key.as_mut_bytes()) {
        Ok(()) => Ok(Some(master_key)),
        Err(_) => Ok(None),
    }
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

fn normalize_vault_db(db: &mut VaultDb) {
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

    let _ = deduplicate_entry_uuids(db);
}

/// Checks whether a serialized Aegis Vault v1 JSON document has an encrypted `db` payload
/// without deserializing the full inner database.
pub fn is_encrypted_aegis_vault(json_bytes: &[u8]) -> Result<bool> {
    let envelope: RawVaultEnvelope = serde_json::from_slice(json_bytes)?;
    if envelope.version != AEGIS_VAULT_VERSION {
        return Err(CoreError::UnsupportedVaultVersion(envelope.version));
    }

    if envelope.db.is_string() {
        if envelope.header.slots.is_none() || envelope.header.params.is_none() {
            return Err(CoreError::CorruptedCiphertext(
                "encrypted vault must contain header.slots and header.params".to_owned(),
            ));
        }
        Ok(true)
    } else if envelope.db.is_object() {
        if envelope.header.slots.is_some() || envelope.header.params.is_some() {
            return Err(CoreError::CorruptedCiphertext(
                "plaintext vault must not contain non-null header.slots or header.params"
                    .to_owned(),
            ));
        }
        Ok(false)
    } else {
        Err(CoreError::CorruptedCiphertext(
            "vault db field must be a Base64 string or JSON object".to_owned(),
        ))
    }
}

/// Decrypts (or imports plaintext) an Aegis Vault v1 JSON file into a normalized DB v3 [`VaultDb`].
///
/// Password slots (`type = 1`) are evaluated using `scrypt` + AES-256-GCM; non-password slots
/// (such as biometric slots `type = 2` or raw slots `type = 0`) are safely ignored. Damaged
/// individual password slots are skipped so subsequent valid slots can still unlock the vault.
/// Inner databases using version 1 or 2 are upgraded to DB v3 in memory.
pub fn decrypt_aegis_vault(json_bytes: &[u8], password: impl AsRef<str>) -> Result<VaultDb> {
    let envelope: RawVaultEnvelope = serde_json::from_slice(json_bytes)?;
    if envelope.version != AEGIS_VAULT_VERSION {
        return Err(CoreError::UnsupportedVaultVersion(envelope.version));
    }

    match envelope.db {
        serde_json::Value::Object(_) => {
            if envelope.header.slots.is_some() || envelope.header.params.is_some() {
                return Err(CoreError::CorruptedCiphertext(
                    "plaintext vault must not contain non-null header.slots or header.params"
                        .to_owned(),
                ));
            }
            let mut db: VaultDb = serde_json::from_value(envelope.db)?;
            if !(1..=AEGIS_DB_VERSION).contains(&db.version) {
                return Err(CoreError::UnsupportedDbVersion(db.version));
            }
            normalize_vault_db(&mut db);
            Ok(db)
        }
        serde_json::Value::String(db_b64) => {
            let slots = envelope.header.slots.ok_or_else(|| {
                CoreError::CorruptedCiphertext("missing header.slots in encrypted vault".to_owned())
            })?;
            let db_params = envelope.header.params.ok_or_else(|| {
                CoreError::CorruptedCiphertext(
                    "missing header.params in encrypted vault".to_owned(),
                )
            })?;

            let password_slot_values: Vec<serde_json::Value> = slots
                .into_iter()
                .filter(|slot| {
                    slot.get("type").and_then(|v| v.as_u64()) == Some(u64::from(SLOT_TYPE_PASSWORD))
                })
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

            let password_bytes = password.as_ref().as_bytes();
            let mut master_key: Option<MasterKey> = None;
            let mut saw_password_mismatch = false;
            let mut first_structural_err: Option<CoreError> = None;

            for raw_slot in password_slot_values {
                let slot: PasswordSlot = match serde_json::from_value(raw_slot) {
                    Ok(parsed) => parsed,
                    Err(err) => {
                        if first_structural_err.is_none() {
                            first_structural_err = Some(CoreError::CorruptedCiphertext(format!(
                                "malformed password slot: {err}"
                            )));
                        }
                        continue;
                    }
                };

                match try_unwrap_password_slot(&slot, password_bytes) {
                    Ok(Some(unwrapped)) => {
                        master_key = Some(unwrapped);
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

            let master_key = match master_key {
                Some(mk) => mk,
                None => {
                    if saw_password_mismatch {
                        return Err(CoreError::InvalidPassword);
                    }
                    if let Some(err) = first_structural_err {
                        return Err(err);
                    }
                    return Err(CoreError::InvalidPassword);
                }
            };

            let mut ciphertext = Zeroizing::new(STANDARD.decode(db_b64.trim()).map_err(|e| {
                CoreError::CorruptedCiphertext(format!("invalid base64 in db field: {e}"))
            })?);
            let db_nonce = decode_hex_fixed::<NONCE_LEN>(&db_params.nonce, "header.params.nonce")?;
            let db_tag = decode_hex_fixed::<TAG_LEN>(&db_params.tag, "header.params.tag")?;

            aes_gcm_decrypt_detached(master_key.as_bytes(), &db_nonce, &db_tag, &mut ciphertext)
                .map_err(|_| {
                    CoreError::CorruptedCiphertext(
                        "AES-GCM tag verification failed on db payload".to_owned(),
                    )
                })?;

            let json_str = std::str::from_utf8(&ciphertext)?;
            let mut db: VaultDb = serde_json::from_str(json_str)?;
            if !(1..=AEGIS_DB_VERSION).contains(&db.version) {
                return Err(CoreError::UnsupportedDbVersion(db.version));
            }
            normalize_vault_db(&mut db);
            Ok(db)
        }
        _ => Err(CoreError::CorruptedCiphertext(
            "vault db field must be a Base64 string or JSON object".to_owned(),
        )),
    }
}

/// Encrypts a [`VaultDb`] (DB v3) into a standard Aegis Vault v1 JSON byte vector.
///
/// Generates a fresh CSPRNG 32-byte master key, 32-byte scrypt salt, and two independent
/// 12-byte AES-256-GCM nonces (one for key wrapping, one for DB encryption) on every call,
/// emitting only a single clean password slot (`type = 1`, `repaired = true`, `is_backup = false`).
pub fn encrypt_aegis_vault(db: &VaultDb, password: impl AsRef<str>) -> Result<Vec<u8>> {
    if db.version != AEGIS_DB_VERSION {
        return Err(CoreError::UnsupportedDbVersion(db.version));
    }

    let mut master_key = MasterKey::zeroed();
    let mut salt = [0u8; SALT_LEN];
    let mut slot_nonce = [0u8; NONCE_LEN];
    let mut db_nonce = [0u8; NONCE_LEN];

    OsRng.fill_bytes(master_key.as_mut_bytes());
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut slot_nonce);
    OsRng.fill_bytes(&mut db_nonce);

    let wrapping_key = derive_scrypt_key(
        password.as_ref().as_bytes(),
        &salt,
        DEFAULT_SCRYPT_N,
        DEFAULT_SCRYPT_R,
        DEFAULT_SCRYPT_P,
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
        salt: hex::encode(salt),
        repaired: true,
        is_backup: Some(false),
        extra: BTreeMap::new(),
    };

    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, db)?;
    let mut plaintext_db = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *plaintext_db, db)?;

    let db_tag = aes_gcm_encrypt_detached(master_key.as_bytes(), &db_nonce, &mut plaintext_db)?;
    let encoded_db = STANDARD.encode(&*plaintext_db);

    let vault_file = AegisVaultFile {
        version: AEGIS_VAULT_VERSION,
        header: VaultHeader {
            slots: Some(vec![KeySlot::Password(password_slot)]),
            params: Some(CipherParams {
                nonce: hex::encode(db_nonce),
                tag: hex::encode(db_tag),
            }),
            extra: BTreeMap::new(),
        },
        db: VaultDbField::Encrypted(encoded_db),
        extra: BTreeMap::new(),
    };

    Ok(serde_json::to_vec_pretty(&vault_file)?)
}
