use thiserror::Error;

/// Unified result type for `foliokey-core`.
pub type Result<T> = std::result::Result<T, CoreError>;

/// Structured error enumeration for vault parsing, cryptography, and OTP generation.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Provided password did not unwrap any password slot in the vault.
    #[error("invalid password")]
    InvalidPassword,

    /// Vault is encrypted but contains no password slot (`type = 1`).
    #[error("vault has no password slot")]
    NoPasswordSlot,

    /// Outer vault wrapper version is unsupported.
    #[error("unsupported vault version: {0}")]
    UnsupportedVaultVersion(u32),

    /// Inner vault database version is unsupported.
    #[error("unsupported vault database version: {0}")]
    UnsupportedDbVersion(u32),

    /// Ciphertext, Base64/hex encoding, or AEAD tag verification failed.
    #[error("corrupted ciphertext or encryption metadata: {0}")]
    CorruptedCiphertext(String),

    /// Scrypt KDF parameters in a password slot are invalid or unsafe.
    #[error("invalid scrypt parameters: {0}")]
    InvalidScryptParams(String),

    /// JSON serialization or deserialization failed.
    #[error("invalid json: {0}")]
    InvalidJson(#[from] serde_json::Error),

    /// Decrypted vault payload is not valid UTF-8.
    #[error("invalid utf-8 payload: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),

    /// Base32 secret could not be cleaned or decoded.
    #[error("invalid base32 secret: {0}")]
    InvalidBase32Secret(String),

    /// OTP entry type is not supported by the generator.
    #[error("unsupported otp type: {0}")]
    UnsupportedOtpType(String),

    /// Hash algorithm name is unsupported for the requested OTP operation.
    #[error("unsupported hash algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// OTP parameters (digits, period, or counter) are invalid or missing.
    #[error("invalid otp parameters: {0}")]
    InvalidOtpParameters(String),

    /// Encryption operation failed internally.
    #[error("encryption failed: {0}")]
    EncryptionFailed(String),

    /// `otpauth://` URI failed syntax, scheme, or parameter validation.
    #[error("invalid otpauth uri: {0}")]
    InvalidOtpAuthUri(String),

    /// Requested vault entry UUID was not found.
    #[error("entry not found: {0}")]
    EntryNotFound(String),

    /// Requested vault group UUID or path was not found.
    #[error("group not found: {0}")]
    GroupNotFound(String),

    /// Folder path is empty or contains no valid segments.
    #[error("invalid folder path: {0}")]
    InvalidFolderPath(String),

    /// HOTP counter reached `u64::MAX` and cannot be incremented.
    #[error("counter overflow for entry: {0}")]
    CounterOverflow(String),

    /// Device clock skew between sync peers exceeds the configured threshold.
    #[error("clock skew exceeded: offset {skew_secs}s exceeds max allowed {max_skew_secs}s")]
    ClockSkewExceeded { skew_secs: i64, max_skew_secs: u64 },

    /// LAN sync protocol message failed syntax, version, or field validation.
    #[error("invalid sync protocol message: {0}")]
    InvalidSyncProtocol(String),

    /// LAN sync frame exceeds the maximum allowed payload size.
    #[error("sync frame exceeds maximum size ({size} bytes > {max} bytes)")]
    SyncFrameTooLarge { size: usize, max: usize },

    /// LAN sync cryptographic authentication, ECDH, or MAC verification failed.
    #[error("sync authentication failed: {0}")]
    SyncAuthFailed(String),

    /// Pairing payload or session has expired.
    #[error("pairing payload expired")]
    PairingExpired,

    /// Frame sequence number did not match expected monotonic counter.
    #[error("sync sequence error: expected {expected}, got {actual}")]
    SyncSequenceMismatch { expected: u64, actual: u64 },
}
