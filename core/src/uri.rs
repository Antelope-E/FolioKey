use std::collections::BTreeMap;

use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::model::{OtpInfo, OtpSecret, VaultEntry};
use crate::otp::{decode_base32_secret, OtpAlgorithm, DEFAULT_TOTP_PERIOD, STEAM_DIGITS};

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

fn percent_decode_utf8(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(CoreError::InvalidOtpAuthUri(
                    "incomplete percent-encoding in URI path".to_owned(),
                ));
            }
            let hex_pair = std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| {
                CoreError::InvalidOtpAuthUri("invalid percent-encoding bytes".to_owned())
            })?;
            let byte = u8::from_str_radix(hex_pair, 16).map_err(|_| {
                CoreError::InvalidOtpAuthUri(format!(
                    "invalid hex digits in percent-encoding: %{hex_pair}"
                ))
            })?;
            out.push(byte);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    String::from_utf8(out)
        .map_err(|e| CoreError::InvalidOtpAuthUri(format!("label is not valid UTF-8: {e}")))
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
pub fn parse_otpauth_uri(uri: &str) -> Result<VaultEntry> {
    let parsed = Url::parse(uri.trim())
        .map_err(|e| CoreError::InvalidOtpAuthUri(format!("malformed URI: {e}")))?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(CoreError::InvalidOtpAuthUri(format!(
            "unsupported URI scheme '{}', expected 'otpauth'",
            parsed.scheme()
        )));
    }

    let raw_type = parsed
        .host_str()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .ok_or_else(|| CoreError::InvalidOtpAuthUri("missing OTP type host".to_owned()))?;

    if !matches!(raw_type.as_str(), "totp" | "hotp" | "steam") {
        return Err(CoreError::UnsupportedOtpType(raw_type));
    }

    let mut raw_secret: Option<Zeroizing<String>> = None;
    let mut query_issuer: Option<String> = None;
    let mut raw_algorithm: Option<String> = None;
    let mut raw_digits: Option<String> = None;
    let mut raw_period: Option<String> = None;
    let mut raw_counter: Option<String> = None;
    let mut encoder: Option<String> = None;

    for (key, value) in parsed.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => {
                raw_secret = Some(Zeroizing::new(value.into_owned()));
            }
            "issuer" => {
                let trimmed = value.trim().to_owned();
                if !trimmed.is_empty() {
                    query_issuer = Some(trimmed);
                }
            }
            "algorithm" => {
                raw_algorithm = Some(value.into_owned());
            }
            "digits" => {
                raw_digits = Some(value.into_owned());
            }
            "period" => {
                raw_period = Some(value.into_owned());
            }
            "counter" => {
                raw_counter = Some(value.into_owned());
            }
            "encoder" => {
                encoder = Some(value.trim().to_ascii_lowercase());
            }
            _ => {}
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
                CoreError::InvalidOtpParameters(format!("invalid digits parameter: {d}"))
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
                CoreError::InvalidOtpAuthUri(format!("invalid counter parameter: {c}"))
            })?,
            _ => 0,
        };
        (None, Some(parsed_counter))
    } else {
        let parsed_period = match raw_period {
            Some(ref p) if !p.trim().is_empty() => p.trim().parse::<u64>().map_err(|_| {
                CoreError::InvalidOtpParameters(format!("invalid period parameter: {p}"))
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

    let raw_label = parsed.path().strip_prefix('/').unwrap_or(parsed.path());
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
