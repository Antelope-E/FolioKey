use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Supported Aegis outer vault wrapper version.
pub const AEGIS_VAULT_VERSION: u32 = 1;

/// Supported Aegis inner database version.
pub const AEGIS_DB_VERSION: u32 = 3;

/// Raw AES key slot type identifier.
pub const SLOT_TYPE_RAW: u8 = 0;

/// Password-derived scrypt key slot type identifier.
pub const SLOT_TYPE_PASSWORD: u8 = 1;

/// Biometric / hardware keystore slot type identifier.
pub const SLOT_TYPE_BIOMETRIC: u8 = 2;

/// Maximum number of entries permitted in a vault database during sync/validation.
pub const MAX_VAULT_ENTRIES: usize = 10_000;

/// Maximum number of groups permitted in a vault database during sync/validation.
pub const MAX_VAULT_GROUPS: usize = 4_096;

/// Maximum byte length permitted for entry `name` or `issuer` fields during validation.
pub const MAX_NAME_ISSUER_BYTES: usize = 512;

/// Maximum byte length permitted for entry `note` fields during validation.
pub const MAX_NOTE_BYTES: usize = 16 * 1024;

/// Maximum byte length permitted for entry `icon` payloads during validation.
pub const MAX_ICON_BYTES: usize = 512 * 1024;

/// Iteratively overwrites all strings and object keys/values within a `serde_json::Value`
/// with zeroes using an explicit stack (safe against deeply nested JSON).
pub fn zeroize_json_value(value: &mut serde_json::Value) {
    let mut stack = vec![std::mem::take(value)];
    while let Some(node) = stack.pop() {
        match node {
            serde_json::Value::String(mut s) => s.zeroize(),
            serde_json::Value::Array(arr) => {
                for item in arr {
                    stack.push(item);
                }
            }
            serde_json::Value::Object(map) => {
                for (mut k, v) in map {
                    k.zeroize();
                    stack.push(v);
                }
            }
            serde_json::Value::Null
            | serde_json::Value::Bool(_)
            | serde_json::Value::Number(_) => {}
        }
    }
}

pub(crate) fn zeroize_json_map(map: &mut BTreeMap<String, serde_json::Value>) {
    let drained = std::mem::take(map);
    for (mut k, mut v) in drained {
        k.zeroize();
        zeroize_json_value(&mut v);
    }
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

fn default_entry_uuid() -> String {
    Uuid::new_v4().to_string()
}

fn deserialize_uuid_or_generate<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    match Option::<String>::deserialize(deserializer)? {
        Some(value) if !value.trim().is_empty() => Ok(value),
        _ => Ok(default_entry_uuid()),
    }
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

/// 256-bit vault master key, zeroized on drop and redacted in debug output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    /// Creates an all-zero [`MasterKey`] buffer for in-place initialization.
    pub fn zeroed() -> Self {
        Self([0u8; 32])
    }

    /// Creates a [`MasterKey`] from raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns a reference to the underlying 32-byte key.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Returns a mutable reference to the underlying 32-byte key buffer.
    pub(crate) fn as_mut_bytes(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey([REDACTED])")
    }
}

/// User vault password wrapper that zeroizes on drop and redacts debug formatting.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultPassword(String);

impl VaultPassword {
    /// Wraps a password string.
    pub fn new(password: impl Into<String>) -> Self {
        Self(password.into())
    }

    /// Returns the underlying password string slice.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for VaultPassword {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for VaultPassword {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for VaultPassword {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl AsRef<[u8]> for VaultPassword {
    fn as_ref(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl fmt::Debug for VaultPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultPassword([REDACTED])")
    }
}

/// Sensitive OTP secret or PIN wrapper that zeroizes on drop and redacts debug output.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct OtpSecret(String);

impl OtpSecret {
    /// Wraps an OTP secret string.
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Returns the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl From<String> for OtpSecret {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for OtpSecret {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl AsRef<str> for OtpSecret {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OtpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OtpSecret([REDACTED])")
    }
}

/// Top-level Aegis Vault v1 file structure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AegisVaultFile {
    pub version: u32,
    pub header: VaultHeader,
    pub db: VaultDbField,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Header section of an Aegis Vault v1 file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultHeader {
    #[serde(default)]
    pub slots: Option<Vec<KeySlot>>,
    #[serde(default)]
    pub params: Option<CipherParams>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// AES-256-GCM nonce and authentication tag encoded as hexadecimal strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CipherParams {
    pub nonce: String,
    pub tag: String,
}

impl Zeroize for CipherParams {
    fn zeroize(&mut self) {
        self.nonce.zeroize();
        self.tag.zeroize();
    }
}

/// Password-based scrypt key wrapping slot (`type = 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PasswordSlot {
    #[serde(rename = "type")]
    pub slot_type: u8,
    pub uuid: String,
    pub key: String,
    pub key_params: CipherParams,
    pub n: u32,
    pub r: u32,
    pub p: u32,
    pub salt: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub repaired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_backup: Option<bool>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Zeroize for PasswordSlot {
    fn zeroize(&mut self) {
        self.uuid.zeroize();
        self.key.zeroize();
        self.key_params.zeroize();
        self.salt.zeroize();
        zeroize_json_map(&mut self.extra);
    }
}

/// Key slot union supporting password slots while safely ignoring non-password slots.
#[derive(Debug, Clone, PartialEq)]
pub enum KeySlot {
    Password(PasswordSlot),
    Other(serde_json::Value),
}

impl Serialize for KeySlot {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Password(slot) => slot.serialize(serializer),
            Self::Other(val) => val.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for KeySlot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        if val.get("type").and_then(|v| v.as_u64()) == Some(u64::from(SLOT_TYPE_PASSWORD)) {
            let slot: PasswordSlot =
                serde_json::from_value(val).map_err(serde::de::Error::custom)?;
            Ok(Self::Password(slot))
        } else {
            Ok(Self::Other(val))
        }
    }
}

/// Vault database payload, either encrypted Base64 ciphertext or plaintext DB JSON.
#[derive(Debug, Clone, PartialEq)]
pub enum VaultDbField {
    Encrypted(String),
    Plaintext(VaultDb),
}

impl Serialize for VaultDbField {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Encrypted(encoded) => encoded.serialize(serializer),
            Self::Plaintext(db) => db.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for VaultDbField {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let val = serde_json::Value::deserialize(deserializer)?;
        match val {
            serde_json::Value::String(encoded) => Ok(Self::Encrypted(encoded)),
            serde_json::Value::Object(_) => {
                let db: VaultDb =
                    serde_json::from_value(val).map_err(serde::de::Error::custom)?;
                Ok(Self::Plaintext(db))
            }
            _ => Err(serde::de::Error::custom(
                "vault db field must be a Base64 string or database JSON object",
            )),
        }
    }
}

/// Inner Aegis DB v3 database structure.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultDb {
    pub version: u32,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub entries: Vec<VaultEntry>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub groups: Vec<VaultGroup>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl VaultDb {
    /// Creates an empty DB v3 container.
    pub fn new_empty() -> Self {
        Self {
            version: AEGIS_DB_VERSION,
            entries: Vec::new(),
            groups: Vec::new(),
            extra: BTreeMap::new(),
        }
    }
}

impl Zeroize for VaultDb {
    fn zeroize(&mut self) {
        for entry in &mut self.entries {
            entry.zeroize();
        }
        self.entries.clear();
        for group in &mut self.groups {
            group.zeroize();
        }
        self.groups.clear();
        zeroize_json_map(&mut self.extra);
    }
}

impl Drop for VaultDb {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultDb {}

/// Single authenticator entry inside DB v3.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultEntry {
    #[serde(rename = "type")]
    pub entry_type: String,
    #[serde(
        default = "default_entry_uuid",
        deserialize_with = "deserialize_uuid_or_generate"
    )]
    pub uuid: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub issuer: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub note: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub favorite: bool,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub icon_mime: Option<String>,
    pub info: OtpInfo,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub groups: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl fmt::Debug for VaultEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_keys: Vec<&str> = self.extra.keys().map(String::as_str).collect();
        f.debug_struct("VaultEntry")
            .field("entry_type", &self.entry_type)
            .field("uuid", &self.uuid)
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("note", &"[REDACTED]")
            .field("favorite", &self.favorite)
            .field("has_icon", &self.icon.is_some())
            .field("icon_mime", &self.icon_mime)
            .field("info", &self.info)
            .field("groups", &self.groups)
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

impl Zeroize for VaultEntry {
    fn zeroize(&mut self) {
        self.uuid.zeroize();
        self.entry_type.zeroize();
        self.name.zeroize();
        self.issuer.zeroize();
        self.note.zeroize();
        self.icon.zeroize();
        self.icon_mime.zeroize();
        self.info.zeroize();
        for group_uuid in &mut self.groups {
            group_uuid.zeroize();
        }
        self.groups.clear();
        zeroize_json_map(&mut self.extra);
    }
}

impl Drop for VaultEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultEntry {}

/// OTP algorithm configuration and secret material for a [`VaultEntry`].
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OtpInfo {
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub secret: OtpSecret,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "String::is_empty"
    )]
    pub algo: String,
    #[serde(
        default,
        deserialize_with = "deserialize_null_default",
        skip_serializing_if = "is_zero_u32"
    )]
    pub digits: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub counter: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<OtpSecret>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl Zeroize for OtpInfo {
    fn zeroize(&mut self) {
        self.secret.zeroize();
        self.algo.zeroize();
        self.digits.zeroize();
        self.period.zeroize();
        self.counter.zeroize();
        self.pin.zeroize();
        zeroize_json_map(&mut self.extra);
    }
}

impl Drop for OtpInfo {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OtpInfo {}

impl fmt::Debug for OtpInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_keys: Vec<&str> = self.extra.keys().map(String::as_str).collect();
        f.debug_struct("OtpInfo")
            .field("secret", &self.secret)
            .field("algo", &self.algo)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("counter", &self.counter)
            .field("pin", &self.pin)
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

/// Group definition inside DB v3.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct VaultGroup {
    pub uuid: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub name: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

impl fmt::Debug for VaultGroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let extra_keys: Vec<&str> = self.extra.keys().map(String::as_str).collect();
        f.debug_struct("VaultGroup")
            .field("uuid", &self.uuid)
            .field("name", &self.name)
            .field("extra_keys", &extra_keys)
            .finish()
    }
}

impl Zeroize for VaultGroup {
    fn zeroize(&mut self) {
        self.uuid.zeroize();
        self.name.zeroize();
        zeroize_json_map(&mut self.extra);
    }
}

impl Drop for VaultGroup {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for VaultGroup {}
