use std::fmt;

use foliokey_core::CoreError;

/// Structured FFI error type exposed to Android/Kotlin via UniFFI.
///
/// Error messages never include user passwords, 2FA secrets, pairing tokens, or link keys.
#[derive(Debug, uniffi::Error)]
pub enum FfiError {
    InvalidPassword,
    VaultLocked,
    VaultNotFound,
    InvalidInput { detail: String },
    InvalidUri { detail: String },
    IoError { detail: String },
    CryptoError { detail: String },
    PairingExpired,
    SyncAuthFailed,
    RemoteVaultLocked,
    NetworkError { detail: String },
    ProtocolError { detail: String },
    InternalError { detail: String },
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPassword => f.write_str("invalid vault password"),
            Self::VaultLocked => f.write_str("vault is locked"),
            Self::VaultNotFound => f.write_str("vault file not found"),
            Self::InvalidInput { detail } => write!(f, "invalid input: {detail}"),
            Self::InvalidUri { detail } => write!(f, "invalid uri: {detail}"),
            Self::IoError { detail } => write!(f, "i/o error: {detail}"),
            Self::CryptoError { detail } => write!(f, "cryptographic error: {detail}"),
            Self::PairingExpired => f.write_str("pairing payload expired"),
            Self::SyncAuthFailed => f.write_str("sync authentication failed"),
            Self::RemoteVaultLocked => f.write_str("remote desktop vault is locked"),
            Self::NetworkError { detail } => write!(f, "network error: {detail}"),
            Self::ProtocolError { detail } => write!(f, "protocol error: {detail}"),
            Self::InternalError { detail } => write!(f, "internal error: {detail}"),
        }
    }
}

impl std::error::Error for FfiError {}

impl From<CoreError> for FfiError {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::InvalidPassword => Self::InvalidPassword,
            CoreError::PairingExpired => Self::PairingExpired,
            CoreError::SyncAuthFailed(_) => Self::SyncAuthFailed,
            CoreError::InvalidOtpAuthUri(detail) => Self::InvalidUri { detail },
            CoreError::NoPasswordSlot
            | CoreError::UnsupportedVaultVersion(_)
            | CoreError::UnsupportedDbVersion(_)
            | CoreError::CorruptedCiphertext(_)
            | CoreError::InvalidScryptParams(_)
            | CoreError::EncryptionFailed(_) => Self::CryptoError {
                detail: err.to_string(),
            },
            CoreError::InvalidSyncProtocol(_)
            | CoreError::SyncFrameTooLarge { .. }
            | CoreError::SyncSequenceMismatch { .. }
            | CoreError::ClockSkewExceeded { .. } => Self::ProtocolError {
                detail: err.to_string(),
            },
            CoreError::InvalidBase32Secret(_)
            | CoreError::UnsupportedOtpType(_)
            | CoreError::UnsupportedAlgorithm(_)
            | CoreError::InvalidOtpParameters(_)
            | CoreError::EntryNotFound(_)
            | CoreError::GroupNotFound(_)
            | CoreError::InvalidFolderPath(_)
            | CoreError::CounterOverflow(_)
            | CoreError::InvalidJson(_)
            | CoreError::InvalidUtf8(_) => Self::InvalidInput {
                detail: err.to_string(),
            },
        }
    }
}

impl From<std::io::Error> for FfiError {
    fn from(err: std::io::Error) -> Self {
        Self::IoError {
            detail: err.to_string(),
        }
    }
}

/// Supported OTP token types exposed over UniFFI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiOtpType {
    Totp,
    Hotp,
    Steam,
}

impl FfiOtpType {
    pub fn as_core_str(&self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::Hotp => "hotp",
            Self::Steam => "steam",
        }
    }

    pub fn from_core_str(entry_type: &str) -> Result<Self, FfiError> {
        match entry_type.trim().to_ascii_lowercase().as_str() {
            "totp" => Ok(Self::Totp),
            "hotp" => Ok(Self::Hotp),
            "steam" => Ok(Self::Steam),
            other => Err(FfiError::InvalidInput {
                detail: format!("unsupported otp type: {other}"),
            }),
        }
    }
}

/// Behavior when deleting a virtual folder prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FfiDeleteFolderMode {
    MoveToUnfiled,
    DeleteEntries,
}

/// Redacted vault entry representation exposed to list/detail views (never contains `secret`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiVaultEntry {
    pub uuid: String,
    pub otp_type: FfiOtpType,
    pub name: String,
    pub issuer: String,
    pub note: String,
    pub favorite: bool,
    pub groups: Vec<String>,
    pub digits: u32,
    pub period: u32,
    pub counter: u64,
    pub algorithm: String,
    pub updated_at: u64,
}

/// Input payload for creating or updating an entry.
///
/// When updating an existing entry, setting `secret` to `None` or blank retains the existing secret.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiEntryInput {
    pub otp_type: FfiOtpType,
    pub name: String,
    pub issuer: String,
    pub secret: Option<String>,
    pub note: String,
    pub favorite: bool,
    pub groups: Vec<String>,
    pub digits: Option<u32>,
    pub period: Option<u32>,
    pub counter: Option<u64>,
    pub algorithm: Option<String>,
}

impl fmt::Debug for FfiEntryInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiEntryInput")
            .field("otp_type", &self.otp_type)
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("secret", &self.secret.as_ref().map(|_| "[REDACTED]"))
            .field("note", &"[REDACTED]")
            .field("favorite", &self.favorite)
            .field("groups", &self.groups)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("counter", &self.counter)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

/// Per-entry OTP calculation result including current and next-period code for TOTP/Steam.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiOtpSnapshot {
    pub uuid: String,
    pub code: Option<String>,
    pub next_code: Option<String>,
    pub remaining_secs: u64,
    pub period: u32,
    pub digits: u32,
    pub error: Option<String>,
}

/// Virtual folder tree node.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFolderNode {
    pub name: String,
    pub full_path: String,
    pub direct_count: u32,
    pub total_count: u32,
    pub children: Vec<FfiFolderNode>,
}

/// Virtual folder tree summary for navigation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFolderTree {
    pub total_entries: u32,
    pub favorite_count: u32,
    pub unfiled_count: u32,
    pub roots: Vec<FfiFolderNode>,
}

/// Binary QR code module matrix (`1` = dark, `0` = light, row-major `width * width`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiQrMatrix {
    pub width: u32,
    pub modules: Vec<u8>,
}

/// Summary of an Aegis JSON vault import operation.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiImportSummary {
    pub imported: u32,
    pub updated: u32,
    pub skipped: u32,
}

/// Parsed preview metadata from a `foliokey-pair://` QR URI (without raw `pair_token`).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPairingInfo {
    pub protocol_version: u32,
    pub server_device_id: String,
    pub server_device_name: String,
    pub hosts: Vec<String>,
    pub port: u16,
    pub expires_at_unix: u64,
}

/// Result of completing pairing with a desktop host.
///
/// Android should immediately persist `link_key` in Keystore-backed storage and wipe its buffer.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiPairedPeerResult {
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub link_key: Vec<u8>,
    pub paired_at_unix: u64,
}

impl fmt::Debug for FfiPairedPeerResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiPairedPeerResult")
            .field("peer_device_id", &self.peer_device_id)
            .field("peer_device_name", &self.peer_device_name)
            .field("link_key", &"[REDACTED]")
            .field("paired_at_unix", &self.paired_at_unix)
            .finish()
    }
}

/// Summary report returned after bidirectional LAN sync.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiSyncReport {
    pub peer_device_id: String,
    pub local_changed: bool,
    pub entries_added: u32,
    pub entries_updated: u32,
    pub entries_deleted: u32,
    pub synced_at_unix: u64,
}

/// Synchronized folder ordering bucket keyed by normalized `parent_path` (`""` for root).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FfiFolderOrderBucket {
    pub parent_path: String,
    pub items: Vec<String>,
}

/// Event received over a persistent reverse LAN signaling channel.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum FfiSignalEvent {
    SyncTrigger {
        trigger_id: String,
        reason: String,
        triggered_at_unix: u64,
    },
    HeartbeatAck,
    Closed,
}
