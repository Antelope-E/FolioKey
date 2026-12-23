use std::fmt;
use std::sync::OnceLock;

use data_encoding::{Encoding, Specification, BASE32_NOPAD};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, Result};
use crate::model::VaultEntry;

/// Default TOTP time step in seconds.
pub const DEFAULT_TOTP_PERIOD: u64 = 30;

/// Fixed Steam Guard token length in characters.
pub const STEAM_DIGITS: u32 = 5;

/// Maximum raw string length permitted when decoding a Base32 OTP secret.
pub const MAX_BASE32_SECRET_LEN: usize = 4_096;

const STEAM_ALPHABET: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;
type HmacSha512 = Hmac<Sha512>;

fn lenient_base32_encoding() -> &'static Encoding {
    static ENCODING: OnceLock<Encoding> = OnceLock::new();
    ENCODING.get_or_init(|| {
        let mut spec = Specification::new();
        spec.symbols.push_str("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567");
        spec.padding = None;
        spec.check_trailing_bits = false;
        spec.encoding().unwrap_or(BASE32_NOPAD)
    })
}

/// Supported HMAC hash algorithms for HOTP/TOTP generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl OtpAlgorithm {
    /// Parses an algorithm identifier such as `"SHA1"`, `"SHA256"`, or `"SHA512"`.
    pub fn parse(algo: &str) -> Result<Self> {
        match algo.trim().to_ascii_uppercase().as_str() {
            "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            _ => Err(CoreError::UnsupportedAlgorithm(
                "unsupported hash algorithm (expected SHA1, SHA256, or SHA512)".to_owned(),
            )),
        }
    }
}

/// Generated TOTP code along with its period and remaining validity seconds.
///
/// Implements [`Zeroize`] and redacted [`fmt::Debug`]. Intentionally omits `Drop` to remain
/// compatible with value moves in existing desktop consumers; wrap in [`Zeroizing`] or use
/// [`crate::EntryOtpSnapshot`] for automatic drop-time wiping.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpCode {
    pub code: String,
    pub period: u64,
    pub remaining_seconds: u64,
}

impl Zeroize for TotpCode {
    fn zeroize(&mut self) {
        self.code.zeroize();
        self.period.zeroize();
        self.remaining_seconds.zeroize();
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpCode")
            .field("code", &"[REDACTED]")
            .field("period", &self.period)
            .field("remaining_seconds", &self.remaining_seconds)
            .finish()
    }
}

/// Unified OTP calculation output for a [`VaultEntry`].
///
/// Implements [`Zeroize`] and redacted [`fmt::Debug`]. Intentionally omits `Drop` to remain
/// compatible with value moves in existing desktop consumers; wrap in [`Zeroizing`] or use
/// [`crate::EntryOtpSnapshot`] for automatic drop-time wiping.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OtpOutput {
    Totp(TotpCode),
    Hotp { code: String, counter: u64 },
}

impl Zeroize for OtpOutput {
    fn zeroize(&mut self) {
        match self {
            Self::Totp(totp) => totp.zeroize(),
            Self::Hotp { code, counter } => {
                code.zeroize();
                counter.zeroize();
            }
        }
    }
}

impl fmt::Debug for OtpOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Totp(totp) => f.debug_tuple("Totp").field(totp).finish(),
            Self::Hotp { counter, .. } => f
                .debug_struct("Hotp")
                .field("code", &"[REDACTED]")
                .field("counter", counter)
                .finish(),
        }
    }
}

/// Cleans whitespace/hyphens/trailing padding/casing and decodes a Base32 OTP secret into zeroizing bytes.
pub fn decode_base32_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>> {
    if secret.len() > MAX_BASE32_SECRET_LEN {
        return Err(CoreError::InvalidBase32Secret(
            "base32 secret exceeds maximum allowed length".to_owned(),
        ));
    }

    let mut normalized = Zeroizing::new(String::with_capacity(secret.len()));
    for ch in secret.chars() {
        if !ch.is_whitespace() && ch != '-' {
            normalized.push(ch.to_ascii_uppercase());
        }
    }
    let trimmed_len = normalized.trim_end_matches('=').len();
    normalized.truncate(trimmed_len);

    if normalized.is_empty() {
        return Err(CoreError::InvalidBase32Secret(
            "secret must not be empty".to_owned(),
        ));
    }

    let decoded = lenient_base32_encoding()
        .decode(normalized.as_bytes())
        .map_err(|e| {
            CoreError::InvalidBase32Secret(format!(
                "invalid base32 encoding ({:?} at byte {})",
                e.kind, e.position
            ))
        })?;

    if decoded.is_empty() {
        return Err(CoreError::InvalidBase32Secret(
            "decoded secret is empty".to_owned(),
        ));
    }

    Ok(Zeroizing::new(decoded))
}

fn hmac_truncate<M: Mac + hmac::digest::KeyInit>(secret: &[u8], counter_bytes: &[u8; 8]) -> Result<u32> {
    let mut mac = <M as Mac>::new_from_slice(secret)
        .map_err(|e| CoreError::InvalidOtpParameters(e.to_string()))?;
    mac.update(counter_bytes);
    let mut bytes = mac.finalize().into_bytes();
    let truncated = dynamic_truncate(&bytes);
    bytes.as_mut_slice().zeroize();
    Ok(truncated)
}

fn compute_hmac_slice(secret: &[u8], counter_bytes: &[u8; 8], algo: OtpAlgorithm) -> Result<u32> {
    if secret.is_empty() {
        return Err(CoreError::InvalidOtpParameters(
            "OTP secret must not be empty".to_owned(),
        ));
    }

    match algo {
        OtpAlgorithm::Sha1 => hmac_truncate::<HmacSha1>(secret, counter_bytes),
        OtpAlgorithm::Sha256 => hmac_truncate::<HmacSha256>(secret, counter_bytes),
        OtpAlgorithm::Sha512 => hmac_truncate::<HmacSha512>(secret, counter_bytes),
    }
}

fn dynamic_truncate(digest: &[u8]) -> u32 {
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3])
}

/// Generates an RFC 4226 HOTP code from raw secret bytes.
pub fn generate_hotp_raw(
    secret: &[u8],
    counter: u64,
    algo: OtpAlgorithm,
    digits: u32,
) -> Result<String> {
    if !(1..=10).contains(&digits) {
        return Err(CoreError::InvalidOtpParameters(format!(
            "digits must be between 1 and 10, got {digits}"
        )));
    }
    let counter_bytes = counter.to_be_bytes();
    let binary = compute_hmac_slice(secret, &counter_bytes, algo)?;
    let modulus = 10u64.pow(digits);
    let otp = u64::from(binary) % modulus;
    Ok(format!("{otp:0width$}", width = digits as usize))
}

/// Generates an RFC 4226 HOTP code from a Base32-encoded secret.
pub fn generate_hotp(
    base32_secret: &str,
    counter: u64,
    algo: OtpAlgorithm,
    digits: u32,
) -> Result<String> {
    let secret = decode_base32_secret(base32_secret)?;
    generate_hotp_raw(&secret, counter, algo, digits)
}

/// Generates an RFC 6238 TOTP code and remaining period seconds from raw secret bytes.
pub fn generate_totp_raw(
    secret: &[u8],
    unix_timestamp: u64,
    period: u64,
    algo: OtpAlgorithm,
    digits: u32,
) -> Result<TotpCode> {
    if period == 0 {
        return Err(CoreError::InvalidOtpParameters(
            "TOTP period must be greater than zero".to_owned(),
        ));
    }
    let counter = unix_timestamp / period;
    let remaining_seconds = period - (unix_timestamp % period);
    let code = generate_hotp_raw(secret, counter, algo, digits)?;
    Ok(TotpCode {
        code,
        period,
        remaining_seconds,
    })
}

/// Generates an RFC 6238 TOTP code and remaining period seconds from a Base32-encoded secret.
pub fn generate_totp(
    base32_secret: &str,
    unix_timestamp: u64,
    period: u64,
    algo: OtpAlgorithm,
    digits: u32,
) -> Result<TotpCode> {
    let secret = decode_base32_secret(base32_secret)?;
    generate_totp_raw(&secret, unix_timestamp, period, algo, digits)
}

/// Generates a 5-character Steam Guard OTP code from raw secret bytes.
pub fn generate_steam_totp_raw(
    secret: &[u8],
    unix_timestamp: u64,
    period: u64,
) -> Result<TotpCode> {
    if period == 0 {
        return Err(CoreError::InvalidOtpParameters(
            "Steam TOTP period must be greater than zero".to_owned(),
        ));
    }
    let counter = unix_timestamp / period;
    let remaining_seconds = period - (unix_timestamp % period);
    let mut full_code = compute_hmac_slice(secret, &counter.to_be_bytes(), OtpAlgorithm::Sha1)?;

    let mut code = String::with_capacity(STEAM_DIGITS as usize);
    for _ in 0..STEAM_DIGITS {
        let idx = (full_code as usize) % STEAM_ALPHABET.len();
        code.push(char::from(STEAM_ALPHABET[idx]));
        full_code /= STEAM_ALPHABET.len() as u32;
    }

    Ok(TotpCode {
        code,
        period,
        remaining_seconds,
    })
}

/// Generates a 5-character Steam Guard OTP code from a Base32-encoded secret.
pub fn generate_steam_totp(
    base32_secret: &str,
    unix_timestamp: u64,
    period: u64,
) -> Result<TotpCode> {
    let secret = decode_base32_secret(base32_secret)?;
    generate_steam_totp_raw(&secret, unix_timestamp, period)
}

/// Generates the current OTP output for a [`VaultEntry`] at `unix_timestamp`.
pub fn generate_otp_for_entry(entry: &VaultEntry, unix_timestamp: u64) -> Result<OtpOutput> {
    let secret = entry.info.secret.expose_secret();
    match entry.entry_type.trim().to_ascii_lowercase().as_str() {
        "totp" => {
            let algo = OtpAlgorithm::parse(&entry.info.algo)?;
            let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
            let totp = generate_totp(secret, unix_timestamp, period, algo, entry.info.digits)?;
            Ok(OtpOutput::Totp(totp))
        }
        "hotp" => {
            let algo = OtpAlgorithm::parse(&entry.info.algo)?;
            let counter = entry.info.counter.ok_or_else(|| {
                CoreError::InvalidOtpParameters("HOTP entry is missing counter".to_owned())
            })?;
            let code = generate_hotp(secret, counter, algo, entry.info.digits)?;
            Ok(OtpOutput::Hotp { code, counter })
        }
        "steam" => {
            let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
            let totp = generate_steam_totp(secret, unix_timestamp, period)?;
            Ok(OtpOutput::Totp(totp))
        }
        _ => Err(CoreError::UnsupportedOtpType(entry.entry_type.clone())),
    }
}
