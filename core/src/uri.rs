use std::collections::BTreeMap;

use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CoreError, Result};
use crate::model::{OtpInfo, OtpSecret, VaultEntry};
use crate::otp::{decode_base32_secret, OtpAlgorithm, DEFAULT_TOTP_PERIOD, STEAM_DIGITS};

/// Maximum byte length permitted when parsing an `otpauth://` URI.
pub const MAX_OTPAUTH_URI_LEN: usize = 8_192;

fn canonical_algo_name(algo: OtpAlgorithm) -> &'static str {
    match algo {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    }
}

fn clean_base32_for_storage(raw_secret: &str) -> Result<Zeroizing<String>> {
    // Validate decodability first so invalid characters, middle '=', or invalid lengths fail here.
    let _decoded = decode_base32_secret(raw_secret)?;

    let mut cleaned = Zeroizing::new(String::with_capacity(raw_secret.len()));
    for ch in raw_secret.chars() {
        if !ch.is_whitespace() && ch != '-' {
            cleaned.push(ch.to_ascii_uppercase());
        }
    }
    let trimmed_len = cleaned.trim_end_matches('=').len();
    cleaned.truncate(trimmed_len);
    Ok(cleaned)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8_inner(input: &str, plus_as_space: bool) -> Result<Zeroizing<String>> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;

    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CoreError::InvalidOtpAuthUri(
                    "incomplete percent-encoding in URI component".to_owned(),
                ));
            }
            let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) else {
                return Err(CoreError::InvalidOtpAuthUri(
                    "invalid hex digits in percent-encoding".to_owned(),
                ));
            };
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    let raw_bytes = std::mem::take(&mut *out);
    String::from_utf8(raw_bytes)
        .map(Zeroizing::new)
        .map_err(|err| {
            let mut bad = err.into_bytes();
            bad.zeroize();
            CoreError::InvalidOtpAuthUri("URI component is not valid UTF-8".to_owned())
        })
}

fn percent_decode_utf8(input: &str) -> Result<String> {
    let decoded = percent_decode_utf8_inner(input, false)?;
    Ok(decoded.as_str().to_owned())
}

fn percent_decode_query_utf8(input: &str) -> Result<Zeroizing<String>> {
    percent_decode_utf8_inner(input, true)
}

fn percent_encode_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0f) as usize]));
        }
    }
    out
}

/// Parses an `otpauth://` URI into a validated [`VaultEntry`] with a newly generated v4 UUID.
///
/// Supports `totp`, `hotp`, and Steam (`otpauth://steam/...` or `otpauth://totp/...?encoder=steam`).
/// Uses zero-copy slice parsing so raw query secrets are never copied into auxiliary URL buffers.
pub fn parse_otpauth_uri(uri: &str) -> Result<VaultEntry> {
    if uri.len() > MAX_OTPAUTH_URI_LEN {
        return Err(CoreError::InvalidOtpAuthUri(
            "otpauth URI exceeds maximum allowed length".to_owned(),
        ));
    }

    let trimmed = uri.trim();
    let without_fragment = match trimmed.split_once('#') {
        Some((before, _)) => before,
        None => trimmed,
    };
    let (scheme, rest) = without_fragment.split_once("://").ok_or_else(|| {
        CoreError::InvalidOtpAuthUri("malformed URI, missing '://'".to_owned())
    })?;

    if !scheme.eq_ignore_ascii_case("otpauth") {
        return Err(CoreError::InvalidOtpAuthUri(
            "unsupported URI scheme, expected 'otpauth'".to_owned(),
        ));
    }

    let (before_query, query_opt) = match rest.split_once('?') {
        Some((path_part, query_part)) => (path_part, Some(query_part)),
        None => (rest, None),
    };
    let (raw_host, raw_label) = match before_query.split_once('/') {
        Some((host, label)) => (host, label),
        None => (before_query, ""),
    };

    let raw_type = raw_host.trim().to_ascii_lowercase();
    if raw_type.is_empty() {
        return Err(CoreError::InvalidOtpAuthUri("missing OTP type host".to_owned()));
    }

    if !matches!(raw_type.as_str(), "totp" | "hotp" | "steam") {
        return Err(CoreError::UnsupportedOtpType(
            "unsupported otpauth type".to_owned(),
        ));
    }

    let mut raw_secret: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut raw_algorithm: Option<String> = None;
    let mut raw_digits: Option<Zeroizing<String>> = None;
    let mut raw_period: Option<Zeroizing<String>> = None;
    let mut raw_counter: Option<Zeroizing<String>> = None;
    let mut encoder: Option<String> = None;

    if let Some(query_str) = query_opt {
        for pair in query_str.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let decoded_key = percent_decode_query_utf8(raw_k)?;
            let key_lower = decoded_key.to_ascii_lowercase();
            match key_lower.as_str() {
                "secret" => {
                    raw_secret = Some(percent_decode_query_utf8(raw_v)?);
                }
                "issuer" => {
                    let decoded_val = percent_decode_query_utf8(raw_v)?;
                    let trimmed_val = decoded_val.trim();
                    if !trimmed_val.is_empty() {
                        query_issuer = Some(trimmed_val.to_owned());
                    }
                }
                "algorithm" => {
                    let decoded_val = percent_decode_query_utf8(raw_v)?;
                    raw_algorithm = Some(decoded_val.as_str().to_owned());
                }
                "digits" => {
                    raw_digits = Some(percent_decode_query_utf8(raw_v)?);
                }
                "period" => {
                    raw_period = Some(percent_decode_query_utf8(raw_v)?);
                }
                "counter" => {
                    raw_counter = Some(percent_decode_query_utf8(raw_v)?);
                }
                "encoder" => {
                    let decoded_val = percent_decode_query_utf8(raw_v)?;
                    encoder = Some(decoded_val.trim().to_ascii_lowercase());
                }
                _ => {}
            }
        }
    }

    let entry_type = match (raw_type.as_str(), encoder.as_deref()) {
        ("totp", Some("steam")) | ("steam", _) => "steam".to_owned(),
        _ => raw_type,
    };

    let secret_input = raw_secret.ok_or_else(|| {
        CoreError::InvalidOtpAuthUri("missing required 'secret' query parameter".to_owned())
    })?;
    let cleaned_secret = clean_base32_for_storage(&secret_input)?;

    let algo = match raw_algorithm {
        Some(ref a) if !a.trim().is_empty() => {
            let parsed_algo = OtpAlgorithm::parse(a)?;
            if entry_type == "steam" && parsed_algo != OtpAlgorithm::Sha1 {
                return Err(CoreError::InvalidOtpParameters(
                    "Steam OTP only supports SHA1".to_owned(),
                ));
            }
            canonical_algo_name(parsed_algo).to_owned()
        }
        _ => "SHA1".to_owned(),
    };

    let digits = match raw_digits {
        Some(ref d) if !d.trim().is_empty() => {
            let parsed_digits = d.trim().parse::<u32>().map_err(|_| {
                CoreError::InvalidOtpParameters("invalid digits parameter".to_owned())
            })?;
            if !(1..=10).contains(&parsed_digits) {
                return Err(CoreError::InvalidOtpParameters(format!(
                    "digits must be between 1 and 10, got {parsed_digits}"
                )));
            }
            if entry_type == "steam" && parsed_digits != STEAM_DIGITS {
                return Err(CoreError::InvalidOtpParameters(format!(
                    "Steam OTP requires {STEAM_DIGITS} digits, got {parsed_digits}"
                )));
            }
            parsed_digits
        }
        _ => {
            if entry_type == "steam" {
                STEAM_DIGITS
            } else {
                6
            }
        }
    };

    let (period, counter) = if entry_type == "hotp" {
        let parsed_counter = match raw_counter {
            Some(ref c) if !c.trim().is_empty() => c.trim().parse::<u64>().map_err(|_| {
                CoreError::InvalidOtpAuthUri("invalid counter parameter".to_owned())
            })?,
            _ => 0,
        };
        (None, Some(parsed_counter))
    } else {
        let parsed_period = match raw_period {
            Some(ref p) if !p.trim().is_empty() => p.trim().parse::<u64>().map_err(|_| {
                CoreError::InvalidOtpParameters("invalid period parameter".to_owned())
            })?,
            _ => DEFAULT_TOTP_PERIOD,
        };
        if parsed_period == 0 {
            return Err(CoreError::InvalidOtpParameters(
                "TOTP period must be greater than zero".to_owned(),
            ));
        }
        (Some(parsed_period), None)
    };

    let (label_issuer, account_name) = match raw_label.split_once(':') {
        Some((raw_iss, raw_acc)) => (
            percent_decode_utf8(raw_iss)?.trim().to_owned(),
            percent_decode_utf8(raw_acc)?.trim().to_owned(),
        ),
        None => {
            let decoded_label = percent_decode_utf8(raw_label)?;
            match decoded_label.split_once(':') {
                Some((iss, acc)) => (iss.trim().to_owned(), acc.trim().to_owned()),
                None => (String::new(), decoded_label.trim().to_owned()),
            }
        }
    };

    let issuer = query_issuer.unwrap_or(label_issuer);

    Ok(VaultEntry {
        entry_type,
        uuid: Uuid::new_v4().to_string(),
        name: account_name,
        issuer,
        note: String::new(),
        favorite: false,
        icon: None,
        icon_mime: None,
        info: OtpInfo {
            secret: OtpSecret::new(cleaned_secret.as_str()),
            algo,
            digits,
            period,
            counter,
            pin: None,
            extra: BTreeMap::new(),
        },
        groups: Vec::new(),
        extra: BTreeMap::new(),
    })
}

/// Encodes a supported [`VaultEntry`] (`totp`, `hotp`, `steam`) as a standard `otpauth://` URI.
///
/// Because the URI contains the plaintext OTP secret, the output is wrapped in [`Zeroizing<String>`].
pub fn export_otpauth_uri(entry: &VaultEntry) -> Result<Zeroizing<String>> {
    let entry_type = entry.entry_type.trim().to_ascii_lowercase();
    if !matches!(entry_type.as_str(), "totp" | "hotp" | "steam") {
        return Err(CoreError::UnsupportedOtpType(entry.entry_type.clone()));
    }

    let cleaned_secret = clean_base32_for_storage(entry.info.secret.expose_secret())?;

    let (algo, digits) = if entry_type == "steam" {
        if !entry.info.algo.trim().is_empty() {
            let parsed_algo = OtpAlgorithm::parse(&entry.info.algo)?;
            if parsed_algo != OtpAlgorithm::Sha1 {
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
        ("SHA1", STEAM_DIGITS)
    } else {
        let algo_str = if entry.info.algo.trim().is_empty() {
            "SHA1"
        } else {
            canonical_algo_name(OtpAlgorithm::parse(&entry.info.algo)?)
        };
        if !(1..=10).contains(&entry.info.digits) {
            return Err(CoreError::InvalidOtpParameters(format!(
                "digits must be between 1 and 10, got {}",
                entry.info.digits
            )));
        }
        (algo_str, entry.info.digits)
    };

    let issuer = entry.issuer.trim();
    let name = entry.name.trim();
    let label = match (issuer.is_empty(), name.is_empty()) {
        (false, false) => format!(
            "{}:{}",
            percent_encode_component(issuer),
            percent_encode_component(name)
        ),
        (false, true) => percent_encode_component(issuer),
        (true, false) => percent_encode_component(name),
        (true, true) => "account".to_owned(),
    };

    let prefix = format!("otpauth://{entry_type}/{label}?");
    let mut non_secret_query = String::new();
    if !issuer.is_empty() {
        non_secret_query.push_str("issuer=");
        non_secret_query.push_str(&percent_encode_component(issuer));
        non_secret_query.push('&');
    }
    non_secret_query.push_str("algorithm=");
    non_secret_query.push_str(algo);
    non_secret_query.push_str("&digits=");
    non_secret_query.push_str(&digits.to_string());

    if entry_type == "hotp" {
        let counter = entry.info.counter.ok_or_else(|| {
            CoreError::InvalidOtpParameters("HOTP entry is missing counter".to_owned())
        })?;
        non_secret_query.push_str("&counter=");
        non_secret_query.push_str(&counter.to_string());
    } else {
        let period = entry.info.period.unwrap_or(DEFAULT_TOTP_PERIOD);
        if period == 0 {
            return Err(CoreError::InvalidOtpParameters(
                "TOTP period must be greater than zero".to_owned(),
            ));
        }
        non_secret_query.push_str("&period=");
        non_secret_query.push_str(&period.to_string());
    }

    let exact_len = prefix.len() + non_secret_query.len() + "&secret=".len() + cleaned_secret.len();
    let mut out = Zeroizing::new(String::with_capacity(exact_len));
    out.push_str(&prefix);
    out.push_str(&non_secret_query);
    out.push_str("&secret=");
    out.push_str(&cleaned_secret);

    Ok(out)
}
