use std::collections::HashSet;
use std::fmt;
use std::io;

use aes_gcm::{AeadInPlace, Aes256Gcm, KeyInit, Nonce, Tag};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{CoreError, Result};
use crate::folder::group_path_depth_exceeds_max;
use crate::model::{
    VaultDb, AEGIS_DB_VERSION, MAX_ICON_BYTES, MAX_NAME_ISSUER_BYTES, MAX_NOTE_BYTES,
    MAX_VAULT_ENTRIES, MAX_VAULT_GROUPS,
};
use crate::otp::MAX_BASE32_SECRET_LEN;
use crate::sync::{
    check_clock_skew, SyncEntityKind, SyncMeta, MAX_FOLDER_ORDER_BUCKETS,
    MAX_FUTURE_TIMESTAMP_DRIFT_SECS, MAX_ORDER_ITEMS, MAX_SYNC_TOMBSTONES, MAX_VCLOCK_ACTORS,
    MAX_VCLOCK_COUNTER, SYNC_META_SCHEMA_VERSION,
};

/// Supported LAN sync wire protocol version.
pub const SYNC_PROTOCOL_VERSION: u32 = 1;

/// mDNS service type advertised by FolioKey desktop/mobile LAN sync hosts.
pub const MDNS_SERVICE_TYPE: &str = "_foliokey-sync._tcp.local.";

/// Maximum permitted length (16 MiB) of a single sync frame body or snapshot envelope.
pub const MAX_SYNC_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// Maximum permitted length (64 KiB) of a single reverse LAN signaling control frame body.
pub const MAX_SIGNAL_FRAME_BYTES: usize = 64 * 1024;

/// Maximum permitted JSON payload size (64 KiB) for plaintext handshake control frames.
pub const MAX_HANDSHAKE_FRAME_BYTES: usize = 64 * 1024;

/// Length in bytes of a handshake frame header (`[1B kind][4B BE payload_len]`).
pub const HANDSHAKE_HEADER_LEN: usize = 5;

/// Wire message type for pairing initiation.
pub const MSG_PAIR_INIT: u8 = 0x01;

/// Wire message type for pairing response.
pub const MSG_PAIR_RESPONSE: u8 = 0x02;

/// Wire message type for routine sync initiation.
pub const MSG_SYNC_INIT: u8 = 0x03;

/// Wire message type for routine sync acceptance.
pub const MSG_SYNC_ACCEPT: u8 = 0x04;

/// Wire message type for persistent reverse LAN signaling initiation.
pub const MSG_SIGNAL_INIT: u8 = 0x05;

/// Wire message type for persistent reverse LAN signaling acceptance.
pub const MSG_SIGNAL_ACCEPT: u8 = 0x06;

/// Wire message type for handshake error notifications.
pub const MSG_HANDSHAKE_ERROR: u8 = 0x7F;

/// Maximum number of host addresses permitted inside a [`PairingPayload`].
pub const MAX_PAIRING_HOSTS: usize = 16;

/// Maximum length in bytes of a single host string in [`PairingPayload`].
pub const MAX_HOST_LEN: usize = 253;

/// Maximum length in bytes of `device_id` and `device_name` protocol fields.
pub const MAX_DEVICE_FIELD_LEN: usize = 128;

/// Length in bytes of symmetric keys and X25519 keys.
pub const SYNC_KEY_LEN: usize = 32;

/// Length in bytes of an AES-256-GCM frame nonce.
pub const SYNC_NONCE_LEN: usize = 12;

/// Length in bytes of ephemeral handshake nonces.
pub const SYNC_HANDSHAKE_NONCE_LEN: usize = 32;

/// Length in bytes of an AES-256-GCM authentication tag.
pub const SYNC_TAG_LEN: usize = 16;

/// Length in bytes of an HMAC-SHA256 authentication tag.
pub const SYNC_MAC_LEN: usize = 32;

/// Direction byte used in nonces and AAD for client -> server frames.
pub const DIR_CLIENT_TO_SERVER: u8 = 0x01;

/// Direction byte used in nonces and AAD for server -> client frames.
pub const DIR_SERVER_TO_CLIENT: u8 = 0x02;

/// URI scheme for pairing QR codes.
pub const PAIRING_URI_SCHEME: &str = "foliokey-pair";

/// URI host for v1 pairing payloads.
pub const PAIRING_URI_HOST: &str = "v1";

const FRAME_HEADER_LEN: usize = 1 + 8;
const MIN_FRAME_BODY_LEN: usize = FRAME_HEADER_LEN + SYNC_TAG_LEN;
const MAX_PAIRING_URI_DATA_BYTES: usize = 16 * 1024;

type HmacSha256 = Hmac<Sha256>;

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

fn serialize_zeroizing<T: Serialize>(value: &T, max_bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, value)?;
    if counter.0 > max_bytes {
        return Err(CoreError::SyncFrameTooLarge {
            size: counter.0,
            max: max_bytes,
        });
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *buf, value)?;
    Ok(buf)
}

fn decode_fixed_b64<const N: usize>(b64: &str, label: &str) -> Result<[u8; N]> {
    if b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unexpected whitespace in {label}"
        )));
    }
    let decoded = Zeroizing::new(
        STANDARD
            .decode(b64)
            .map_err(|e| CoreError::InvalidSyncProtocol(format!("invalid base64 in {label}: {e}")))?,
    );
    if decoded.len() != N {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unexpected length in {label}: expected {N} bytes, got {}",
            decoded.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn decode_fixed_b64_zeroizing<const N: usize>(
    b64: &str,
    label: &str,
) -> Result<Zeroizing<[u8; N]>> {
    if b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unexpected whitespace in {label}"
        )));
    }
    let decoded = Zeroizing::new(
        STANDARD
            .decode(b64)
            .map_err(|e| CoreError::InvalidSyncProtocol(format!("invalid base64 in {label}: {e}")))?,
    );
    if decoded.len() != N {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unexpected length in {label}: expected {N} bytes, got {}",
            decoded.len()
        )));
    }
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Strictly decodes a 32-byte Base64-encoded handshake nonce, rejecting any ASCII whitespace.
///
/// Intended for canonical nonce replay-cache keying (`[u8; SYNC_HANDSHAKE_NONCE_LEN]`).
pub fn decode_handshake_nonce_b64(b64: &str) -> Result<[u8; SYNC_HANDSHAKE_NONCE_LEN]> {
    decode_fixed_b64::<SYNC_HANDSHAKE_NONCE_LEN>(b64, "handshake nonce")
}

fn validate_device_field(value: &str, label: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > MAX_DEVICE_FIELD_LEN {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "{label} must be 1..={MAX_DEVICE_FIELD_LEN} bytes and non-blank"
        )));
    }
    Ok(())
}

fn append_lp_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<()> {
    let len = u32::try_from(data.len())
        .map_err(|_| CoreError::InvalidSyncProtocol("transcript field too large".to_owned()))?;
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

fn append_lp_str(buf: &mut Vec<u8>, s: &str) -> Result<()> {
    append_lp_bytes(buf, s.as_bytes())
}

fn compute_hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; SYNC_MAC_LEN]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| CoreError::SyncAuthFailed(format!("invalid HMAC key: {e}")))?;
    mac.update(data);
    let mut digest = mac.finalize().into_bytes();
    let mut out = [0u8; SYNC_MAC_LEN];
    out.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    Ok(out)
}

fn verify_hmac_sha256(key: &[u8], data: &[u8], expected_tag: &[u8; SYNC_MAC_LEN]) -> Result<()> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| CoreError::SyncAuthFailed(format!("invalid HMAC key: {e}")))?;
    mac.update(data);
    mac.verify_slice(expected_tag)
        .map_err(|_| CoreError::SyncAuthFailed("HMAC verification failed".to_owned()))
}

/// Computes RFC 5869 `HKDF-Extract` using HMAC-SHA256.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; SYNC_KEY_LEN]> {
    let zero_salt = [0u8; SYNC_KEY_LEN];
    let effective_salt = if salt.is_empty() { &zero_salt } else { salt };
    let mut out = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    if let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(effective_salt) {
        mac.update(ikm);
        let mut digest = mac.finalize().into_bytes();
        out.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
    }
    out
}

/// Computes RFC 5869 `HKDF-Expand` using HMAC-SHA256 (`1 <= out_len <= 255 * 32`).
pub fn hkdf_sha256_expand(
    prk: &[u8; SYNC_KEY_LEN],
    info: &[u8],
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    if out_len == 0 || out_len > 255 * SYNC_KEY_LEN {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "invalid HKDF output length: {out_len}"
        )));
    }

    let mut okm = Zeroizing::new(Vec::with_capacity(out_len));
    let mut prev = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    let mut has_prev = false;
    let mut counter: u8 = 1;

    while okm.len() < out_len {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(prk)
            .map_err(|e| CoreError::SyncAuthFailed(format!("invalid HKDF PRK: {e}")))?;
        if has_prev {
            mac.update(&*prev);
        }
        mac.update(info);
        mac.update(&[counter]);
        let mut digest = mac.finalize().into_bytes();
        prev.copy_from_slice(&digest);
        digest.as_mut_slice().zeroize();
        has_prev = true;

        let take = (out_len - okm.len()).min(SYNC_KEY_LEN);
        okm.extend_from_slice(&prev[..take]);
        counter = counter.saturating_add(1);
    }

    Ok(okm)
}

fn hkdf_sha256_expand_32(
    prk: &[u8; SYNC_KEY_LEN],
    info: &[u8],
) -> Result<Zeroizing<[u8; SYNC_KEY_LEN]>> {
    let okm = hkdf_sha256_expand(prk, info, SYNC_KEY_LEN)?;
    let mut out = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    out.copy_from_slice(&okm);
    Ok(out)
}

fn build_hkdf_info(
    domain: &[u8],
    client_device_id: &str,
    server_device_id: &str,
) -> Result<Vec<u8>> {
    let mut info =
        Vec::with_capacity(domain.len() + 1 + 8 + client_device_id.len() + server_device_id.len());
    info.extend_from_slice(domain);
    info.push(0x00);
    append_lp_str(&mut info, client_device_id)?;
    append_lp_str(&mut info, server_device_id)?;
    Ok(info)
}

fn generate_ephemeral_x25519() -> (StaticSecret, [u8; SYNC_KEY_LEN]) {
    let mut raw = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    OsRng.fill_bytes(&mut *raw);
    let secret = StaticSecret::from(*raw);
    let public = PublicKey::from(&secret).to_bytes();
    (secret, public)
}

fn ecdh_x25519(
    secret: &StaticSecret,
    peer_public_bytes: &[u8; SYNC_KEY_LEN],
) -> Result<Zeroizing<[u8; SYNC_KEY_LEN]>> {
    let peer_public = PublicKey::from(*peer_public_bytes);
    let shared = secret.diffie_hellman(&peer_public);
    let shared_bytes = Zeroizing::new(shared.to_bytes());
    let non_zero_acc = shared_bytes.iter().fold(0u8, |acc, &b| acc | b);
    if non_zero_acc == 0 {
        return Err(CoreError::SyncAuthFailed(
            "X25519 shared secret rejected (low-order public key)".to_owned(),
        ));
    }
    Ok(shared_bytes)
}

fn is_valid_handshake_kind(kind: u8) -> bool {
    matches!(
        kind,
        MSG_PAIR_INIT
            | MSG_PAIR_RESPONSE
            | MSG_SYNC_INIT
            | MSG_SYNC_ACCEPT
            | MSG_SIGNAL_INIT
            | MSG_SIGNAL_ACCEPT
            | MSG_HANDSHAKE_ERROR
    )
}

/// Structured handshake error payload serialized inside [`MSG_HANDSHAKE_ERROR`] frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandshakeErrorBody {
    pub code: String,
    pub message: String,
}

/// Standardized acknowledgement payload sent inside [`SyncFrameType::SyncAck`] encrypted frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAckPayload {
    pub protocol_version: u32,
    pub ok: bool,
}

impl SyncAckPayload {
    /// Creates a standard `v1` positive acknowledgement payload.
    pub fn ok() -> Self {
        Self {
            protocol_version: SYNC_PROTOCOL_VERSION,
            ok: true,
        }
    }
}

/// Encrypted push notification sent over an authenticated reverse LAN signaling channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncTriggerPayload {
    pub trigger_id: String,
    pub reason: String,
    pub triggered_at_unix: u64,
}

/// Encodes a handshake control frame as `[1B kind][4B BE len][UTF-8 JSON]`.
pub fn encode_handshake_frame<T: Serialize>(kind: u8, payload: &T) -> Result<Zeroizing<Vec<u8>>> {
    if !is_valid_handshake_kind(kind) {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported handshake message kind: 0x{kind:02x}"
        )));
    }
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, payload)?;
    if counter.0 > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(CoreError::SyncFrameTooLarge {
            size: counter.0,
            max: MAX_HANDSHAKE_FRAME_BYTES,
        });
    }
    let payload_len_u32 = u32::try_from(counter.0).map_err(|_| CoreError::SyncFrameTooLarge {
        size: counter.0,
        max: MAX_HANDSHAKE_FRAME_BYTES,
    })?;

    let mut frame = Zeroizing::new(Vec::with_capacity(HANDSHAKE_HEADER_LEN + counter.0));
    frame.push(kind);
    frame.extend_from_slice(&payload_len_u32.to_be_bytes());
    serde_json::to_writer(&mut *frame, payload)?;
    Ok(frame)
}

/// Decodes and validates a 5-byte handshake header (`[1B kind][4B BE payload_len]`).
pub fn decode_handshake_header(header: [u8; HANDSHAKE_HEADER_LEN]) -> Result<(u8, usize)> {
    let kind = header[0];
    if !is_valid_handshake_kind(kind) {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported handshake message kind: 0x{kind:02x}"
        )));
    }
    let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if len > MAX_HANDSHAKE_FRAME_BYTES {
        return Err(CoreError::SyncFrameTooLarge {
            size: len,
            max: MAX_HANDSHAKE_FRAME_BYTES,
        });
    }
    Ok((kind, len))
}

/// Wire frame type tag inside [`SyncChannelCipher`] frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SyncFrameType {
    SnapshotEnvelope = 1,
    SyncAck = 2,
    SyncError = 3,
    Ping = 4,
    Pong = 5,
    SyncTrigger = 6,
    Bye = 7,
}

impl TryFrom<u8> for SyncFrameType {
    type Error = CoreError;

    fn try_from(value: u8) -> Result<Self> {
        match value {
            1 => Ok(Self::SnapshotEnvelope),
            2 => Ok(Self::SyncAck),
            3 => Ok(Self::SyncError),
            4 => Ok(Self::Ping),
            5 => Ok(Self::Pong),
            6 => Ok(Self::SyncTrigger),
            7 => Ok(Self::Bye),
            other => Err(CoreError::InvalidSyncProtocol(format!(
                "unknown sync frame type: {other}"
            ))),
        }
    }
}

/// Validates a 4-byte big-endian wire frame body length against an explicit `max_bytes` upper bound.
pub fn read_frame_body_len_with_limit(len_prefix: [u8; 4], max_bytes: usize) -> Result<usize> {
    let len = u32::from_be_bytes(len_prefix) as usize;
    if len > max_bytes {
        return Err(CoreError::SyncFrameTooLarge {
            size: len,
            max: max_bytes,
        });
    }
    if len < MIN_FRAME_BODY_LEN {
        return Err(CoreError::CorruptedCiphertext(format!(
            "sync frame body length {len} is smaller than minimum {MIN_FRAME_BODY_LEN} bytes"
        )));
    }
    Ok(len)
}

/// Validates a 4-byte big-endian wire frame body length against [`MAX_SYNC_FRAME_BYTES`].
pub fn read_frame_body_len(len_prefix: [u8; 4]) -> Result<usize> {
    read_frame_body_len_with_limit(len_prefix, MAX_SYNC_FRAME_BYTES)
}

/// Validates a 4-byte big-endian reverse LAN signaling control frame body length against [`MAX_SIGNAL_FRAME_BYTES`].
pub fn read_signal_frame_body_len(len_prefix: [u8; 4]) -> Result<usize> {
    read_frame_body_len_with_limit(len_prefix, MAX_SIGNAL_FRAME_BYTES)
}

/// Full snapshot payload exchanged over an authenticated [`SyncChannelCipher`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncSnapshotEnvelope {
    pub protocol_version: u32,
    pub device_id: String,
    pub sent_at_unix: u64,
    pub db: VaultDb,
    pub meta: SyncMeta,
}

impl Zeroize for SyncSnapshotEnvelope {
    fn zeroize(&mut self) {
        self.db.zeroize();
        self.meta.zeroize();
        self.device_id.zeroize();
    }
}

impl Drop for SyncSnapshotEnvelope {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SyncSnapshotEnvelope {}

fn validate_vclock_map(
    vc: &std::collections::BTreeMap<String, u64>,
    rev: u64,
    label: &str,
) -> Result<()> {
    if rev > MAX_VCLOCK_COUNTER {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "{label} rev exceeds maximum allowed counter"
        )));
    }
    if vc.len() > MAX_VCLOCK_ACTORS {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "{label} vector clock exceeds maximum {MAX_VCLOCK_ACTORS} actors"
        )));
    }
    for (actor, &counter) in vc {
        if actor.is_empty() || actor.len() > MAX_DEVICE_FIELD_LEN {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "{label} vector clock contains invalid actor id"
            )));
        }
        if counter > MAX_VCLOCK_COUNTER {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "{label} vector clock counter exceeds maximum allowed value"
            )));
        }
    }
    Ok(())
}

impl SyncSnapshotEnvelope {
    /// Returns a read-only reference to the contained database.
    pub fn db(&self) -> &VaultDb {
        &self.db
    }

    /// Returns a read-only reference to the contained sync metadata.
    pub fn meta(&self) -> &SyncMeta {
        &self.meta
    }

    /// Validates envelope invariants and serializes directly into a [`Zeroizing<Vec<u8>>`].
    pub fn encode_zeroizing(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.validate()?;
        serialize_zeroizing(self, MAX_SYNC_FRAME_BYTES)
    }

    /// Decodes and validates a [`SyncSnapshotEnvelope`] from plaintext JSON bytes.
    pub fn decode_and_validate(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(CoreError::InvalidSyncProtocol(
                "sync snapshot envelope payload must not be empty".to_owned(),
            ));
        }
        if bytes.len() > MAX_SYNC_FRAME_BYTES {
            return Err(CoreError::SyncFrameTooLarge {
                size: bytes.len(),
                max: MAX_SYNC_FRAME_BYTES,
            });
        }
        let json_str = std::str::from_utf8(bytes)?;
        let envelope: Self = serde_json::from_str(json_str).map_err(|err| {
            CoreError::InvalidSyncProtocol(format!(
                "invalid sync snapshot envelope json ({:?} at line {}, column {})",
                err.classify(),
                err.line(),
                err.column()
            ))
        })?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Validates structural bounds plus timestamp drift bounds relative to `now_unix`.
    pub fn validate_for_merge(&self, now_unix: u64) -> Result<()> {
        self.validate()?;
        let max_allowed = now_unix.saturating_add(MAX_FUTURE_TIMESTAMP_DRIFT_SECS);
        if self.sent_at_unix > max_allowed {
            return Err(CoreError::InvalidSyncProtocol(
                "envelope sent_at_unix exceeds maximum allowed future drift".to_owned(),
            ));
        }
        for state in self.meta.entries.values() {
            if state.updated_at > max_allowed {
                return Err(CoreError::InvalidSyncProtocol(
                    "entry updated_at exceeds maximum allowed future drift".to_owned(),
                ));
            }
        }
        for state in self.meta.groups.values() {
            if state.updated_at > max_allowed {
                return Err(CoreError::InvalidSyncProtocol(
                    "group updated_at exceeds maximum allowed future drift".to_owned(),
                ));
            }
        }
        for tomb in self.meta.tombstones.values() {
            if tomb.deleted_at > max_allowed {
                return Err(CoreError::InvalidSyncProtocol(
                    "tombstone deleted_at exceeds maximum allowed future drift".to_owned(),
                ));
            }
        }
        if let Some(order) = &self.meta.entry_order {
            if order.updated_at > max_allowed {
                return Err(CoreError::InvalidSyncProtocol(
                    "entry_order updated_at exceeds maximum allowed future drift".to_owned(),
                ));
            }
        }
        for bucket in self.meta.folder_orders.values() {
            if bucket.updated_at > max_allowed {
                return Err(CoreError::InvalidSyncProtocol(
                    "folder_orders updated_at exceeds maximum allowed future drift".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<()> {
        if self.protocol_version != SYNC_PROTOCOL_VERSION {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "unsupported sync protocol version: {}",
                self.protocol_version
            )));
        }
        validate_device_field(&self.device_id, "sync snapshot envelope device_id")?;
        if self.meta.device_id != self.device_id {
            return Err(CoreError::InvalidSyncProtocol(
                "sync snapshot envelope meta.device_id does not match envelope device_id".to_owned(),
            ));
        }
        if self.db.version != AEGIS_DB_VERSION {
            return Err(CoreError::UnsupportedDbVersion(self.db.version));
        }
        if self.meta.schema_version != SYNC_META_SCHEMA_VERSION {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "unsupported sync meta schema version: {}",
                self.meta.schema_version
            )));
        }

        if self.db.entries.len() > MAX_VAULT_ENTRIES {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot entry count {} exceeds maximum {MAX_VAULT_ENTRIES}",
                self.db.entries.len()
            )));
        }
        if self.db.groups.len() > MAX_VAULT_GROUPS {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot group count {} exceeds maximum {MAX_VAULT_GROUPS}",
                self.db.groups.len()
            )));
        }
        if self.meta.entries.len() > MAX_VAULT_ENTRIES {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot meta entry count {} exceeds maximum {MAX_VAULT_ENTRIES}",
                self.meta.entries.len()
            )));
        }
        if self.meta.groups.len() > MAX_VAULT_GROUPS {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot meta group count {} exceeds maximum {MAX_VAULT_GROUPS}",
                self.meta.groups.len()
            )));
        }
        if self.meta.tombstones.len() > MAX_SYNC_TOMBSTONES {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot tombstone count {} exceeds maximum {MAX_SYNC_TOMBSTONES}",
                self.meta.tombstones.len()
            )));
        }
        if self.meta.folder_orders.len() > MAX_FOLDER_ORDER_BUCKETS {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "snapshot folder_orders bucket count {} exceeds maximum {MAX_FOLDER_ORDER_BUCKETS}",
                self.meta.folder_orders.len()
            )));
        }
        if let Some(order) = &self.meta.entry_order {
            if order.items.len() > MAX_ORDER_ITEMS {
                return Err(CoreError::InvalidSyncProtocol(format!(
                    "snapshot entry_order exceeds maximum {MAX_ORDER_ITEMS} items"
                )));
            }
        }
        for bucket in self.meta.folder_orders.values() {
            if bucket.items.len() > MAX_ORDER_ITEMS {
                return Err(CoreError::InvalidSyncProtocol(format!(
                    "snapshot folder_orders bucket exceeds maximum {MAX_ORDER_ITEMS} items"
                )));
            }
        }

        let mut seen_entry_uuids: HashSet<&str> = HashSet::with_capacity(self.db.entries.len());
        for entry in &self.db.entries {
            let uuid = entry.uuid.as_str();
            if uuid.trim().is_empty() {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains entry with empty uuid".to_owned(),
                ));
            }
            if !seen_entry_uuids.insert(uuid) {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains duplicate entry uuid".to_owned(),
                ));
            }
            if entry.name.len() > MAX_NAME_ISSUER_BYTES
                || entry.issuer.len() > MAX_NAME_ISSUER_BYTES
                || entry.note.len() > MAX_NOTE_BYTES
                || entry.icon.as_deref().map_or(0, str::len) > MAX_ICON_BYTES
                || entry.info.secret.expose_secret().len() > MAX_BASE32_SECRET_LEN
                || entry.groups.len() > MAX_VAULT_GROUPS
            {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot entry field exceeds maximum allowed length".to_owned(),
                ));
            }
            if self
                .meta
                .tombstones
                .get(uuid)
                .is_some_and(|t| t.entity_kind == SyncEntityKind::Entry)
            {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains active entry colliding with entry tombstone".to_owned(),
                ));
            }
        }

        let max_group_name_bytes = MAX_NAME_ISSUER_BYTES * 16;
        let mut seen_group_uuids: HashSet<&str> = HashSet::with_capacity(self.db.groups.len());
        for group in &self.db.groups {
            let uuid = group.uuid.as_str();
            if uuid.trim().is_empty() {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains group with empty uuid".to_owned(),
                ));
            }
            if !seen_group_uuids.insert(uuid) {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains duplicate group uuid".to_owned(),
                ));
            }
            if group.name.len() > max_group_name_bytes || group_path_depth_exceeds_max(&group.name) {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot group path exceeds maximum allowed length or depth".to_owned(),
                ));
            }
            if self
                .meta
                .tombstones
                .get(uuid)
                .is_some_and(|t| t.entity_kind == SyncEntityKind::Group)
            {
                return Err(CoreError::InvalidSyncProtocol(
                    "snapshot contains active group colliding with group tombstone".to_owned(),
                ));
            }
        }

        for state in self.meta.entries.values() {
            validate_vclock_map(&state.vclock, state.rev, "entry")?;
        }
        for state in self.meta.groups.values() {
            validate_vclock_map(&state.vclock, state.rev, "group")?;
        }
        for tomb in self.meta.tombstones.values() {
            validate_vclock_map(&tomb.vclock, tomb.rev, "tombstone")?;
        }

        Ok(())
    }
}

/// QR-encoded pairing advertisement generated by the pairing host.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    pub protocol_version: u32,
    pub device_id: String,
    pub device_name: String,
    pub hosts: Vec<String>,
    pub port: u16,
    pub pair_token_b64: String,
    pub expires_at_unix: u64,
}

impl fmt::Debug for PairingPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairingPayload")
            .field("protocol_version", &self.protocol_version)
            .field("device_id", &self.device_id)
            .field("device_name", &self.device_name)
            .field("hosts", &self.hosts)
            .field("port", &self.port)
            .field("pair_token_b64", &"[REDACTED]")
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

impl Zeroize for PairingPayload {
    fn zeroize(&mut self) {
        self.pair_token_b64.zeroize();
    }
}

impl Drop for PairingPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PairingPayload {}

impl PairingPayload {
    /// Decodes `pair_token_b64` into an exact 32-byte zeroizing key buffer.
    pub fn decode_pair_token(&self) -> Result<Zeroizing<[u8; SYNC_KEY_LEN]>> {
        let trimmed = self.pair_token_b64.trim();
        let decoded = match URL_SAFE_NO_PAD.decode(trimmed) {
            Ok(bytes) => Zeroizing::new(bytes),
            Err(_) => Zeroizing::new(STANDARD.decode(trimmed).map_err(|e| {
                CoreError::InvalidSyncProtocol(format!("invalid pair_token base64: {e}"))
            })?),
        };
        if decoded.len() != SYNC_KEY_LEN {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "pair_token must decode to {SYNC_KEY_LEN} bytes, got {}",
                decoded.len()
            )));
        }
        let mut out = Zeroizing::new([0u8; SYNC_KEY_LEN]);
        out.copy_from_slice(&decoded);
        Ok(out)
    }

    /// Returns `true` if `now_unix >= self.expires_at_unix`.
    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix >= self.expires_at_unix
    }

    /// Validates this payload and encodes it as `foliokey-pair://v1?data=<base64url-no-pad>`
    /// inside a [`Zeroizing<String>`].
    pub fn to_uri(&self) -> Result<Zeroizing<String>> {
        self.validate()?;
        let json_bytes = serialize_zeroizing(self, MAX_PAIRING_URI_DATA_BYTES)?;
        let encoded_len = json_bytes.len().div_ceil(3) * 4;
        let prefix = format!("{PAIRING_URI_SCHEME}://{PAIRING_URI_HOST}?data=");
        let mut uri = Zeroizing::new(String::with_capacity(prefix.len() + encoded_len));
        uri.push_str(&prefix);
        URL_SAFE_NO_PAD.encode_string(&*json_bytes, &mut uri);
        Ok(uri)
    }

    /// Parses and validates a `foliokey-pair://v1?data=...` URI using zero-copy slice parsing.
    pub fn from_uri(uri: &str) -> Result<Self> {
        if uri.len() > MAX_PAIRING_URI_DATA_BYTES + 128 {
            return Err(CoreError::SyncFrameTooLarge {
                size: uri.len(),
                max: MAX_PAIRING_URI_DATA_BYTES + 128,
            });
        }

        let trimmed = uri.trim();
        let without_fragment = match trimmed.split_once('#') {
            Some((before, _)) => before,
            None => trimmed,
        };
        let (scheme, rest) = without_fragment.split_once("://").ok_or_else(|| {
            CoreError::InvalidSyncProtocol("malformed pairing URI, missing '://'".to_owned())
        })?;
        if !scheme.eq_ignore_ascii_case(PAIRING_URI_SCHEME) {
            return Err(CoreError::InvalidSyncProtocol(
                "unsupported pairing URI scheme".to_owned(),
            ));
        }
        let (authority_and_path, query_str) = rest.split_once('?').ok_or_else(|| {
            CoreError::InvalidSyncProtocol("missing query string in pairing URI".to_owned())
        })?;
        let host = authority_and_path.trim_end_matches('/');
        if host != PAIRING_URI_HOST {
            return Err(CoreError::InvalidSyncProtocol(
                "unsupported pairing URI version host".to_owned(),
            ));
        }

        let data_param = query_str
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .find(|(k, _)| *k == "data")
            .map(|(_, v)| v.trim())
            .ok_or_else(|| {
                CoreError::InvalidSyncProtocol("missing 'data' parameter in pairing URI".to_owned())
            })?;

        if data_param.len() > MAX_PAIRING_URI_DATA_BYTES {
            return Err(CoreError::SyncFrameTooLarge {
                size: data_param.len(),
                max: MAX_PAIRING_URI_DATA_BYTES,
            });
        }

        let json_bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(data_param).map_err(|_| {
            CoreError::InvalidSyncProtocol("invalid base64url in pairing URI".to_owned())
        })?);
        let json_str = std::str::from_utf8(&json_bytes)?;
        let payload: Self = serde_json::from_str(json_str).map_err(|err| {
            CoreError::InvalidSyncProtocol(format!(
                "invalid pairing payload json ({:?} at line {}, column {})",
                err.classify(),
                err.line(),
                err.column()
            ))
        })?;
        payload.validate()?;
        Ok(payload)
    }

    fn validate(&self) -> Result<()> {
        if self.protocol_version != SYNC_PROTOCOL_VERSION {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "unsupported pairing protocol version: {}",
                self.protocol_version
            )));
        }
        validate_device_field(&self.device_id, "pairing device_id")?;
        validate_device_field(&self.device_name, "pairing device_name")?;
        if self.hosts.is_empty() || self.hosts.len() > MAX_PAIRING_HOSTS {
            return Err(CoreError::InvalidSyncProtocol(format!(
                "pairing hosts count must be within 1..={MAX_PAIRING_HOSTS}"
            )));
        }
        for host in &self.hosts {
            if host.is_empty()
                || host.len() > MAX_HOST_LEN
                || host.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(CoreError::InvalidSyncProtocol(
                    "pairing host entry must be 1..=253 bytes with no whitespace or control characters"
                        .to_owned(),
                ));
            }
        }
        if self.port == 0 {
            return Err(CoreError::InvalidSyncProtocol(
                "pairing port must be greater than zero".to_owned(),
            ));
        }
        if self.expires_at_unix == 0 {
            return Err(CoreError::InvalidSyncProtocol(
                "pairing expires_at_unix must be greater than zero".to_owned(),
            ));
        }
        let _ = self.decode_pair_token()?;
        Ok(())
    }
}

/// Outbound half of a split [`SyncChannelCipher`] safe for full-duplex channels.
pub struct SyncChannelSender {
    key: Zeroizing<[u8; SYNC_KEY_LEN]>,
    seq: u64,
    dir: u8,
}

impl fmt::Debug for SyncChannelSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncChannelSender")
            .field("seq", &self.seq)
            .field("dir", &self.dir)
            .finish()
    }
}

impl SyncChannelSender {
    /// Returns the next outbound sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Encrypts `plaintext` into a length-prefixed AEAD wire frame:
    /// `[4B BE body_len][1B frame_type][8B BE seq][ciphertext][16B tag]`.
    pub fn seal_frame(&mut self, frame_type: SyncFrameType, plaintext: &[u8]) -> Result<Vec<u8>> {
        let body_len = FRAME_HEADER_LEN
            .checked_add(plaintext.len())
            .and_then(|v| v.checked_add(SYNC_TAG_LEN))
            .ok_or(CoreError::SyncFrameTooLarge {
                size: usize::MAX,
                max: MAX_SYNC_FRAME_BYTES,
            })?;
        if body_len > MAX_SYNC_FRAME_BYTES {
            return Err(CoreError::SyncFrameTooLarge {
                size: body_len,
                max: MAX_SYNC_FRAME_BYTES,
            });
        }
        let next_seq = self.seq.checked_add(1).ok_or_else(|| {
            CoreError::InvalidSyncProtocol("outbound frame sequence overflow".to_owned())
        })?;
        let body_len_u32 = u32::try_from(body_len).map_err(|_| CoreError::SyncFrameTooLarge {
            size: body_len,
            max: MAX_SYNC_FRAME_BYTES,
        })?;

        let nonce = SyncChannelCipher::build_nonce(self.dir, self.seq);
        let aad = SyncChannelCipher::build_aad(self.dir, frame_type, self.seq);

        let mut cipher_buf = Zeroizing::new(plaintext.to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|e| CoreError::EncryptionFailed(format!("invalid AES-256 key: {e}")))?;
        let tag = cipher
            .encrypt_in_place_detached(&Nonce::from(nonce), &aad, &mut cipher_buf)
            .map_err(|e| CoreError::EncryptionFailed(format!("frame encryption failed: {e}")))?;

        let mut frame = Vec::with_capacity(4 + body_len);
        frame.extend_from_slice(&body_len_u32.to_be_bytes());
        frame.push(frame_type as u8);
        frame.extend_from_slice(&self.seq.to_be_bytes());
        frame.extend_from_slice(&cipher_buf);
        frame.extend_from_slice(tag.as_slice());

        self.seq = next_seq;
        Ok(frame)
    }
}

/// Inbound half of a split [`SyncChannelCipher`] safe for full-duplex channels.
pub struct SyncChannelReceiver {
    key: Zeroizing<[u8; SYNC_KEY_LEN]>,
    seq: u64,
    dir: u8,
}

impl fmt::Debug for SyncChannelReceiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncChannelReceiver")
            .field("seq", &self.seq)
            .field("dir", &self.dir)
            .finish()
    }
}

impl SyncChannelReceiver {
    /// Returns the next expected inbound sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Decrypts and authenticates a wire frame body (excluding the 4-byte length prefix).
    ///
    /// Enforces [`MAX_SYNC_FRAME_BYTES`], exact monotonic `seq == self.seq` (blocking
    /// replays and out-of-order frames), and AEAD tag verification.
    pub fn open_frame(
        &mut self,
        frame_bytes_without_len_prefix: &[u8],
    ) -> Result<(SyncFrameType, Zeroizing<Vec<u8>>)> {
        if frame_bytes_without_len_prefix.len() > MAX_SYNC_FRAME_BYTES {
            return Err(CoreError::SyncFrameTooLarge {
                size: frame_bytes_without_len_prefix.len(),
                max: MAX_SYNC_FRAME_BYTES,
            });
        }
        if frame_bytes_without_len_prefix.len() < MIN_FRAME_BODY_LEN {
            return Err(CoreError::CorruptedCiphertext(format!(
                "sync frame body too short: {} bytes",
                frame_bytes_without_len_prefix.len()
            )));
        }

        let frame_type = SyncFrameType::try_from(frame_bytes_without_len_prefix[0])?;
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame_bytes_without_len_prefix[1..9]);
        let seq = u64::from_be_bytes(seq_bytes);

        if seq != self.seq {
            return Err(CoreError::SyncSequenceMismatch {
                expected: self.seq,
                actual: seq,
            });
        }

        let next_seq = self.seq.checked_add(1).ok_or_else(|| {
            CoreError::InvalidSyncProtocol("inbound frame sequence overflow".to_owned())
        })?;

        let payload_end = frame_bytes_without_len_prefix.len() - SYNC_TAG_LEN;
        let mut tag_bytes = [0u8; SYNC_TAG_LEN];
        tag_bytes.copy_from_slice(&frame_bytes_without_len_prefix[payload_end..]);

        let nonce = SyncChannelCipher::build_nonce(self.dir, seq);
        let aad = SyncChannelCipher::build_aad(self.dir, frame_type, seq);

        let mut plaintext =
            Zeroizing::new(frame_bytes_without_len_prefix[FRAME_HEADER_LEN..payload_end].to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key)
            .map_err(|e| CoreError::CorruptedCiphertext(format!("invalid AES-256 key: {e}")))?;
        cipher
            .decrypt_in_place_detached(
                &Nonce::from(nonce),
                &aad,
                &mut plaintext,
                &Tag::from(tag_bytes),
            )
            .map_err(|_| {
                CoreError::SyncAuthFailed("AES-GCM tag verification failed on sync frame".to_owned())
            })?;

        self.seq = next_seq;
        Ok((frame_type, plaintext))
    }

    /// Decrypts and authenticates a wire frame body in place (zero extra plaintext allocation),
    /// shifting the authenticated plaintext to index `0`, zeroizing the trailing bytes, and
    /// truncating `frame_buf` to the plaintext length.
    ///
    /// On authentication or validation failure, `frame_buf` is zeroized before returning `Err`.
    pub fn open_frame_in_place(
        &mut self,
        frame_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<SyncFrameType> {
        let total_len = frame_buf.len();
        if total_len > MAX_SYNC_FRAME_BYTES {
            frame_buf.zeroize();
            return Err(CoreError::SyncFrameTooLarge {
                size: total_len,
                max: MAX_SYNC_FRAME_BYTES,
            });
        }
        if total_len < MIN_FRAME_BODY_LEN {
            frame_buf.zeroize();
            return Err(CoreError::CorruptedCiphertext(format!(
                "sync frame body too short: {total_len} bytes"
            )));
        }

        let frame_type = match SyncFrameType::try_from(frame_buf[0]) {
            Ok(ft) => ft,
            Err(err) => {
                frame_buf.zeroize();
                return Err(err);
            }
        };
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame_buf[1..9]);
        let seq = u64::from_be_bytes(seq_bytes);

        if seq != self.seq {
            frame_buf.zeroize();
            return Err(CoreError::SyncSequenceMismatch {
                expected: self.seq,
                actual: seq,
            });
        }

        let next_seq = match self.seq.checked_add(1) {
            Some(v) => v,
            None => {
                frame_buf.zeroize();
                return Err(CoreError::InvalidSyncProtocol(
                    "inbound frame sequence overflow".to_owned(),
                ));
            }
        };

        let payload_end = total_len - SYNC_TAG_LEN;
        let mut tag_bytes = [0u8; SYNC_TAG_LEN];
        tag_bytes.copy_from_slice(&frame_buf[payload_end..]);

        let nonce = SyncChannelCipher::build_nonce(self.dir, seq);
        let aad = SyncChannelCipher::build_aad(self.dir, frame_type, seq);

        let cipher = match Aes256Gcm::new_from_slice(&*self.key) {
            Ok(c) => c,
            Err(e) => {
                frame_buf.zeroize();
                return Err(CoreError::CorruptedCiphertext(format!(
                    "invalid AES-256 key: {e}"
                )));
            }
        };

        if cipher
            .decrypt_in_place_detached(
                &Nonce::from(nonce),
                &aad,
                &mut frame_buf[FRAME_HEADER_LEN..payload_end],
                &Tag::from(tag_bytes),
            )
            .is_err()
        {
            frame_buf.zeroize();
            return Err(CoreError::SyncAuthFailed(
                "AES-GCM tag verification failed on sync frame".to_owned(),
            ));
        }

        let plain_len = payload_end - FRAME_HEADER_LEN;
        frame_buf.copy_within(FRAME_HEADER_LEN..payload_end, 0);
        frame_buf[plain_len..].zeroize();
        frame_buf.truncate(plain_len);
        self.seq = next_seq;
        Ok(frame_type)
    }
}

/// Authenticated bidirectional AES-256-GCM frame cipher with monotonic replay protection.
pub struct SyncChannelCipher {
    sender: SyncChannelSender,
    receiver: SyncChannelReceiver,
}

impl fmt::Debug for SyncChannelCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncChannelCipher")
            .field("send_seq", &self.sender.seq)
            .field("recv_seq", &self.receiver.seq)
            .field("send_dir", &self.sender.dir)
            .field("recv_dir", &self.receiver.dir)
            .finish()
    }
}

impl SyncChannelCipher {
    fn new(
        send_key: Zeroizing<[u8; SYNC_KEY_LEN]>,
        recv_key: Zeroizing<[u8; SYNC_KEY_LEN]>,
        send_dir: u8,
        recv_dir: u8,
    ) -> Self {
        Self {
            sender: SyncChannelSender {
                key: send_key,
                seq: 0,
                dir: send_dir,
            },
            receiver: SyncChannelReceiver {
                key: recv_key,
                seq: 0,
                dir: recv_dir,
            },
        }
    }

    fn build_nonce(dir_byte: u8, seq: u64) -> [u8; SYNC_NONCE_LEN] {
        let mut nonce = [0u8; SYNC_NONCE_LEN];
        nonce[0] = dir_byte;
        nonce[4..12].copy_from_slice(&seq.to_be_bytes());
        nonce
    }

    fn build_aad(dir_byte: u8, frame_type: SyncFrameType, seq: u64) -> [u8; 14] {
        let mut aad = [0u8; 14];
        aad[..4].copy_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
        aad[4] = dir_byte;
        aad[5] = frame_type as u8;
        aad[6..14].copy_from_slice(&seq.to_be_bytes());
        aad
    }

    /// Splits this cipher into independent full-duplex send and receive halves.
    pub fn into_split(self) -> (SyncChannelSender, SyncChannelReceiver) {
        (self.sender, self.receiver)
    }

    /// Returns the next outbound sequence number.
    pub fn send_seq(&self) -> u64 {
        self.sender.seq()
    }

    /// Returns the next expected inbound sequence number.
    pub fn recv_seq(&self) -> u64 {
        self.receiver.seq()
    }

    /// Encrypts `plaintext` into a length-prefixed AEAD wire frame:
    /// `[4B BE body_len][1B frame_type][8B BE seq][ciphertext][16B tag]`.
    pub fn seal_frame(&mut self, frame_type: SyncFrameType, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.sender.seal_frame(frame_type, plaintext)
    }

    /// Decrypts and authenticates a wire frame body (excluding the 4-byte length prefix).
    ///
    /// Enforces [`MAX_SYNC_FRAME_BYTES`], exact monotonic `seq == self.recv_seq` (blocking
    /// replays and out-of-order frames), and AEAD tag verification.
    pub fn open_frame(
        &mut self,
        frame_bytes_without_len_prefix: &[u8],
    ) -> Result<(SyncFrameType, Zeroizing<Vec<u8>>)> {
        self.receiver.open_frame(frame_bytes_without_len_prefix)
    }

    /// Decrypts and authenticates a wire frame body in place using [`SyncChannelReceiver::open_frame_in_place`].
    pub fn open_frame_in_place(
        &mut self,
        frame_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<SyncFrameType> {
        self.receiver.open_frame_in_place(frame_buf)
    }
}

/// First pairing handshake message sent by the scanning client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairInitMessage {
    pub protocol_version: u32,
    pub client_device_id: String,
    pub client_device_name: String,
    pub client_nonce_b64: String,
    pub client_pubkey_b64: String,
    pub client_mac_b64: String,
}

/// Encrypted grant payload sent by the server inside [`PairResponseMessage`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairGrantPayload {
    pub link_key_b64: String,
    pub server_device_id: String,
    pub server_device_name: String,
}

impl fmt::Debug for PairGrantPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairGrantPayload")
            .field("link_key_b64", &"[REDACTED]")
            .field("server_device_id", &self.server_device_id)
            .field("server_device_name", &self.server_device_name)
            .finish()
    }
}

impl Zeroize for PairGrantPayload {
    fn zeroize(&mut self) {
        self.link_key_b64.zeroize();
    }
}

impl Drop for PairGrantPayload {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PairGrantPayload {}

/// Server response completing the pairing handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairResponseMessage {
    pub protocol_version: u32,
    pub server_device_id: String,
    pub server_device_name: String,
    pub server_nonce_b64: String,
    pub server_pubkey_b64: String,
    pub grant_nonce_b64: String,
    pub encrypted_grant_b64: String,
    pub server_mac_b64: String,
}

/// Persistent peer credential produced upon successful pairing.
#[derive(Clone, PartialEq, Eq)]
pub struct PairedPeerCredential {
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub link_key: Zeroizing<[u8; SYNC_KEY_LEN]>,
}

impl fmt::Debug for PairedPeerCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedPeerCredential")
            .field("peer_device_id", &self.peer_device_id)
            .field("peer_device_name", &self.peer_device_name)
            .field("link_key", &"[REDACTED]")
            .finish()
    }
}

impl Zeroize for PairedPeerCredential {
    fn zeroize(&mut self) {
        self.link_key.zeroize();
    }
}

impl Drop for PairedPeerCredential {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for PairedPeerCredential {}

/// Ephemeral client-side pairing handshake state.
pub struct ClientPairingState {
    pair_token: Zeroizing<[u8; SYNC_KEY_LEN]>,
    client_secret: StaticSecret,
    client_pubkey: [u8; SYNC_KEY_LEN],
    client_nonce: [u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_device_id: String,
    client_device_name: String,
    expected_server_device_id: String,
    expires_at_unix: u64,
}

impl fmt::Debug for ClientPairingState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPairingState")
            .field("client_device_id", &self.client_device_id)
            .field("expected_server_device_id", &self.expected_server_device_id)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

fn build_pair_init_transcript(
    client_device_id: &str,
    client_device_name: &str,
    expected_server_device_id: &str,
    expires_at_unix: u64,
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_pubkey: &[u8; SYNC_KEY_LEN],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(192);
    buf.extend_from_slice(b"foliokey:pair:init:v1\0");
    buf.extend_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
    append_lp_str(&mut buf, client_device_id)?;
    append_lp_str(&mut buf, client_device_name)?;
    append_lp_str(&mut buf, expected_server_device_id)?;
    buf.extend_from_slice(&expires_at_unix.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(client_pubkey);
    Ok(buf)
}

type DerivedKey = Zeroizing<[u8; SYNC_KEY_LEN]>;
type PairSessionKeys = (DerivedKey, DerivedKey);
type ChannelSessionKeys = (DerivedKey, DerivedKey, DerivedKey);

fn derive_pair_session_keys(
    pair_token: &[u8; SYNC_KEY_LEN],
    dh_shared: &[u8; SYNC_KEY_LEN],
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    server_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_device_id: &str,
    server_device_id: &str,
) -> Result<PairSessionKeys> {
    let mut salt = [0u8; SYNC_HANDSHAKE_NONCE_LEN * 2];
    salt[..SYNC_HANDSHAKE_NONCE_LEN].copy_from_slice(client_nonce);
    salt[SYNC_HANDSHAKE_NONCE_LEN..].copy_from_slice(server_nonce);

    let mut ikm = Zeroizing::new([0u8; SYNC_KEY_LEN * 2]);
    ikm[..SYNC_KEY_LEN].copy_from_slice(pair_token);
    ikm[SYNC_KEY_LEN..].copy_from_slice(dh_shared);

    let prk = hkdf_sha256_extract(&salt, &*ikm);
    let enc_info = build_hkdf_info(b"foliokey:pair:enc:v1", client_device_id, server_device_id)?;
    let mac_info = build_hkdf_info(b"foliokey:pair:mac:v1", client_device_id, server_device_id)?;
    let enc_key = hkdf_sha256_expand_32(&prk, &enc_info)?;
    let mac_key = hkdf_sha256_expand_32(&prk, &mac_info)?;
    Ok((enc_key, mac_key))
}

#[allow(clippy::too_many_arguments)]
fn build_pair_grant_aad(
    client_device_id: &str,
    client_device_name: &str,
    server_device_id: &str,
    expires_at_unix: u64,
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    server_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_pubkey: &[u8; SYNC_KEY_LEN],
    server_pubkey: &[u8; SYNC_KEY_LEN],
) -> Result<Vec<u8>> {
    let mut aad = Vec::with_capacity(256);
    aad.extend_from_slice(b"foliokey:pair:grant:v1\0");
    aad.extend_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
    append_lp_str(&mut aad, client_device_id)?;
    append_lp_str(&mut aad, client_device_name)?;
    append_lp_str(&mut aad, server_device_id)?;
    aad.extend_from_slice(&expires_at_unix.to_be_bytes());
    aad.extend_from_slice(client_nonce);
    aad.extend_from_slice(server_nonce);
    aad.extend_from_slice(client_pubkey);
    aad.extend_from_slice(server_pubkey);
    Ok(aad)
}

fn build_pair_response_transcript(
    aad: &[u8],
    server_device_name: &str,
    grant_nonce: &[u8; SYNC_NONCE_LEN],
    encrypted_grant: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(aad.len() + encrypted_grant.len() + 64);
    buf.extend_from_slice(b"foliokey:pair:resp:v1\0");
    buf.extend_from_slice(aad);
    append_lp_str(&mut buf, server_device_name)?;
    buf.extend_from_slice(grant_nonce);
    append_lp_bytes(&mut buf, encrypted_grant)?;
    Ok(buf)
}

/// Step 1 of Pairing (Client): validates [`PairingPayload`] and builds [`PairInitMessage`].
pub fn client_build_pair_init(
    payload: &PairingPayload,
    client_device_id: &str,
    client_device_name: &str,
    now_unix: u64,
) -> Result<(PairInitMessage, ClientPairingState)> {
    payload.validate()?;
    if payload.is_expired(now_unix) {
        return Err(CoreError::PairingExpired);
    }
    validate_device_field(client_device_id, "client_device_id")?;
    validate_device_field(client_device_name, "client_device_name")?;

    let pair_token = payload.decode_pair_token()?;
    let (client_secret, client_pubkey) = generate_ephemeral_x25519();
    let mut client_nonce = [0u8; SYNC_HANDSHAKE_NONCE_LEN];
    OsRng.fill_bytes(&mut client_nonce);

    let transcript = build_pair_init_transcript(
        client_device_id,
        client_device_name,
        &payload.device_id,
        payload.expires_at_unix,
        &client_nonce,
        &client_pubkey,
    )?;
    let client_mac = compute_hmac_sha256(&*pair_token, &transcript)?;

    let init = PairInitMessage {
        protocol_version: SYNC_PROTOCOL_VERSION,
        client_device_id: client_device_id.to_owned(),
        client_device_name: client_device_name.to_owned(),
        client_nonce_b64: STANDARD.encode(client_nonce),
        client_pubkey_b64: STANDARD.encode(client_pubkey),
        client_mac_b64: STANDARD.encode(client_mac),
    };
    let state = ClientPairingState {
        pair_token,
        client_secret,
        client_pubkey,
        client_nonce,
        client_device_id: client_device_id.to_owned(),
        client_device_name: client_device_name.to_owned(),
        expected_server_device_id: payload.device_id.clone(),
        expires_at_unix: payload.expires_at_unix,
    };
    Ok((init, state))
}

/// Step 2 of Pairing (Server): verifies `PairInitMessage`, issues a fresh 32-byte `link_key`,
/// encrypts [`PairGrantPayload`], and returns `(PairResponseMessage, PairedPeerCredential)`.
pub fn server_handle_pair_init(
    init: &PairInitMessage,
    expected_pair_token: &[u8; SYNC_KEY_LEN],
    expires_at_unix: u64,
    server_device_id: &str,
    server_device_name: &str,
    now_unix: u64,
) -> Result<(PairResponseMessage, PairedPeerCredential)> {
    if expires_at_unix == 0 {
        return Err(CoreError::InvalidSyncProtocol(
            "pairing expires_at_unix must be greater than zero".to_owned(),
        ));
    }
    if now_unix >= expires_at_unix {
        return Err(CoreError::PairingExpired);
    }
    if init.protocol_version != SYNC_PROTOCOL_VERSION {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported pairing protocol version: {}",
            init.protocol_version
        )));
    }
    validate_device_field(&init.client_device_id, "client_device_id")?;
    validate_device_field(&init.client_device_name, "client_device_name")?;
    validate_device_field(server_device_id, "server_device_id")?;
    validate_device_field(server_device_name, "server_device_name")?;

    let client_nonce =
        decode_fixed_b64::<SYNC_HANDSHAKE_NONCE_LEN>(&init.client_nonce_b64, "client_nonce_b64")?;
    let client_pubkey =
        decode_fixed_b64::<SYNC_KEY_LEN>(&init.client_pubkey_b64, "client_pubkey_b64")?;
    let client_mac = decode_fixed_b64::<SYNC_MAC_LEN>(&init.client_mac_b64, "client_mac_b64")?;

    let init_transcript = build_pair_init_transcript(
        &init.client_device_id,
        &init.client_device_name,
        server_device_id,
        expires_at_unix,
        &client_nonce,
        &client_pubkey,
    )?;
    verify_hmac_sha256(expected_pair_token, &init_transcript, &client_mac)?;

    let (server_secret, server_pubkey) = generate_ephemeral_x25519();
    let dh_shared = ecdh_x25519(&server_secret, &client_pubkey)?;

    let mut server_nonce = [0u8; SYNC_HANDSHAKE_NONCE_LEN];
    let mut grant_nonce = [0u8; SYNC_NONCE_LEN];
    let mut link_key = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    OsRng.fill_bytes(&mut server_nonce);
    OsRng.fill_bytes(&mut grant_nonce);
    OsRng.fill_bytes(&mut *link_key);

    let (enc_key, mac_key) = derive_pair_session_keys(
        expected_pair_token,
        &dh_shared,
        &client_nonce,
        &server_nonce,
        &init.client_device_id,
        server_device_id,
    )?;

    let link_key_b64 = Zeroizing::new(STANDARD.encode(*link_key));
    let grant = PairGrantPayload {
        link_key_b64: link_key_b64.as_str().to_owned(),
        server_device_id: server_device_id.to_owned(),
        server_device_name: server_device_name.to_owned(),
    };
    let mut grant_buf = serialize_zeroizing(&grant, MAX_PAIRING_URI_DATA_BYTES)?;

    let aad = build_pair_grant_aad(
        &init.client_device_id,
        &init.client_device_name,
        server_device_id,
        expires_at_unix,
        &client_nonce,
        &server_nonce,
        &client_pubkey,
        &server_pubkey,
    )?;

    let cipher = Aes256Gcm::new_from_slice(&*enc_key)
        .map_err(|e| CoreError::EncryptionFailed(format!("invalid AES-256 key: {e}")))?;
    let tag = cipher
        .encrypt_in_place_detached(&Nonce::from(grant_nonce), &aad, &mut grant_buf)
        .map_err(|e| CoreError::EncryptionFailed(format!("grant encryption failed: {e}")))?;

    let mut encrypted_grant = Vec::with_capacity(grant_buf.len() + SYNC_TAG_LEN);
    encrypted_grant.extend_from_slice(&grant_buf);
    encrypted_grant.extend_from_slice(tag.as_slice());

    let resp_transcript =
        build_pair_response_transcript(&aad, server_device_name, &grant_nonce, &encrypted_grant)?;
    let server_mac = compute_hmac_sha256(&*mac_key, &resp_transcript)?;

    let response = PairResponseMessage {
        protocol_version: SYNC_PROTOCOL_VERSION,
        server_device_id: server_device_id.to_owned(),
        server_device_name: server_device_name.to_owned(),
        server_nonce_b64: STANDARD.encode(server_nonce),
        server_pubkey_b64: STANDARD.encode(server_pubkey),
        grant_nonce_b64: STANDARD.encode(grant_nonce),
        encrypted_grant_b64: STANDARD.encode(encrypted_grant),
        server_mac_b64: STANDARD.encode(server_mac),
    };

    let credential = PairedPeerCredential {
        peer_device_id: init.client_device_id.clone(),
        peer_device_name: init.client_device_name.clone(),
        link_key,
    };
    Ok((response, credential))
}

/// Step 3 of Pairing (Client): verifies `server_mac`, decrypts [`PairGrantPayload`], binds all
/// expected server identities, and returns [`PairedPeerCredential`].
pub fn client_finish_pairing(
    state: ClientPairingState,
    resp: &PairResponseMessage,
) -> Result<PairedPeerCredential> {
    if resp.protocol_version != SYNC_PROTOCOL_VERSION {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported pairing response version: {}",
            resp.protocol_version
        )));
    }
    if resp.server_device_id != state.expected_server_device_id {
        return Err(CoreError::SyncAuthFailed(format!(
            "server_device_id mismatch: expected '{}', got '{}'",
            state.expected_server_device_id, resp.server_device_id
        )));
    }
    validate_device_field(&resp.server_device_name, "server_device_name")?;

    let server_nonce =
        decode_fixed_b64::<SYNC_HANDSHAKE_NONCE_LEN>(&resp.server_nonce_b64, "server_nonce_b64")?;
    let server_pubkey =
        decode_fixed_b64::<SYNC_KEY_LEN>(&resp.server_pubkey_b64, "server_pubkey_b64")?;
    let grant_nonce = decode_fixed_b64::<SYNC_NONCE_LEN>(&resp.grant_nonce_b64, "grant_nonce_b64")?;
    let server_mac = decode_fixed_b64::<SYNC_MAC_LEN>(&resp.server_mac_b64, "server_mac_b64")?;

    let encrypted_grant = STANDARD.decode(resp.encrypted_grant_b64.trim()).map_err(|e| {
        CoreError::InvalidSyncProtocol(format!("invalid base64 in encrypted_grant_b64: {e}"))
    })?;
    if encrypted_grant.len() < SYNC_TAG_LEN || encrypted_grant.len() > MAX_PAIRING_URI_DATA_BYTES {
        return Err(CoreError::CorruptedCiphertext(
            "encrypted_grant length out of valid range".to_owned(),
        ));
    }

    let dh_shared = ecdh_x25519(&state.client_secret, &server_pubkey)?;
    let (enc_key, mac_key) = derive_pair_session_keys(
        &state.pair_token,
        &dh_shared,
        &state.client_nonce,
        &server_nonce,
        &state.client_device_id,
        &state.expected_server_device_id,
    )?;

    let aad = build_pair_grant_aad(
        &state.client_device_id,
        &state.client_device_name,
        &state.expected_server_device_id,
        state.expires_at_unix,
        &state.client_nonce,
        &server_nonce,
        &state.client_pubkey,
        &server_pubkey,
    )?;
    let resp_transcript = build_pair_response_transcript(
        &aad,
        &resp.server_device_name,
        &grant_nonce,
        &encrypted_grant,
    )?;
    verify_hmac_sha256(&*mac_key, &resp_transcript, &server_mac)?;

    let tag_start = encrypted_grant.len() - SYNC_TAG_LEN;
    let mut tag_bytes = [0u8; SYNC_TAG_LEN];
    tag_bytes.copy_from_slice(&encrypted_grant[tag_start..]);
    let mut grant_buf = Zeroizing::new(encrypted_grant[..tag_start].to_vec());

    let cipher = Aes256Gcm::new_from_slice(&*enc_key)
        .map_err(|e| CoreError::CorruptedCiphertext(format!("invalid AES-256 key: {e}")))?;
    cipher
        .decrypt_in_place_detached(
            &Nonce::from(grant_nonce),
            &aad,
            &mut grant_buf,
            &Tag::from(tag_bytes),
        )
        .map_err(|_| {
            CoreError::SyncAuthFailed("AES-GCM verification failed on PairGrantPayload".to_owned())
        })?;

    let grant_str = std::str::from_utf8(&grant_buf)?;
    let grant: PairGrantPayload = serde_json::from_str(grant_str)?;
    if grant.server_device_id != resp.server_device_id
        || grant.server_device_id != state.expected_server_device_id
    {
        return Err(CoreError::SyncAuthFailed(
            "grant server_device_id did not match expected response identity".to_owned(),
        ));
    }
    if grant.server_device_name != resp.server_device_name {
        return Err(CoreError::SyncAuthFailed(
            "grant server_device_name did not match response".to_owned(),
        ));
    }

    let link_key = decode_fixed_b64_zeroizing::<SYNC_KEY_LEN>(&grant.link_key_b64, "link_key_b64")?;
    Ok(PairedPeerCredential {
        peer_device_id: resp.server_device_id.clone(),
        peer_device_name: grant.server_device_name.clone(),
        link_key,
    })
}

/// Routine sync session handshake initiation sent by a paired client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncInitMessage {
    pub protocol_version: u32,
    pub client_device_id: String,
    pub sent_at_unix: u64,
    pub client_nonce_b64: String,
    pub client_pubkey_b64: String,
    pub client_mac_b64: String,
}

/// Routine sync session handshake acceptance sent by a paired server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncAcceptMessage {
    pub protocol_version: u32,
    pub server_device_id: String,
    pub sent_at_unix: u64,
    pub server_nonce_b64: String,
    pub server_pubkey_b64: String,
    pub server_mac_b64: String,
}

/// Ephemeral client-side routine sync handshake state.
pub struct ClientSyncHandshakeState {
    link_key: Zeroizing<[u8; SYNC_KEY_LEN]>,
    client_secret: StaticSecret,
    client_pubkey: [u8; SYNC_KEY_LEN],
    client_nonce: [u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_device_id: String,
    expected_server_device_id: String,
    client_sent_at_unix: u64,
}

impl fmt::Debug for ClientSyncHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSyncHandshakeState")
            .field("client_device_id", &self.client_device_id)
            .field("expected_server_device_id", &self.expected_server_device_id)
            .field("client_sent_at_unix", &self.client_sent_at_unix)
            .finish()
    }
}

/// Ephemeral client-side reverse LAN signaling handshake state (domain-separated from routine sync).
pub struct ClientSignalHandshakeState {
    inner: ClientSyncHandshakeState,
}

impl fmt::Debug for ClientSignalHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSignalHandshakeState")
            .field("client_device_id", &self.inner.client_device_id)
            .field(
                "expected_server_device_id",
                &self.inner.expected_server_device_id,
            )
            .field("client_sent_at_unix", &self.inner.client_sent_at_unix)
            .finish()
    }
}

struct ChannelHandshakeDomain {
    init_prefix: &'static [u8],
    accept_prefix: &'static [u8],
    c2s_info: &'static [u8],
    s2c_info: &'static [u8],
    auth_info: &'static [u8],
}

const SYNC_DOMAIN: ChannelHandshakeDomain = ChannelHandshakeDomain {
    init_prefix: b"foliokey:sync:init:v1\0",
    accept_prefix: b"foliokey:sync:accept:v1\0",
    c2s_info: b"foliokey:sync:c2s:v1",
    s2c_info: b"foliokey:sync:s2c:v1",
    auth_info: b"foliokey:sync:auth:v1",
};

const SIGNAL_DOMAIN: ChannelHandshakeDomain = ChannelHandshakeDomain {
    init_prefix: b"foliokey:signal:init:v1\0",
    accept_prefix: b"foliokey:signal:accept:v1\0",
    c2s_info: b"foliokey:signal:c2s:v1",
    s2c_info: b"foliokey:signal:s2c:v1",
    auth_info: b"foliokey:signal:auth:v1",
};

fn build_channel_init_transcript(
    domain: &ChannelHandshakeDomain,
    client_device_id: &str,
    server_device_id: &str,
    sent_at_unix: u64,
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_pubkey: &[u8; SYNC_KEY_LEN],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(144);
    buf.extend_from_slice(domain.init_prefix);
    buf.extend_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
    append_lp_str(&mut buf, client_device_id)?;
    append_lp_str(&mut buf, server_device_id)?;
    buf.extend_from_slice(&sent_at_unix.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(client_pubkey);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn build_channel_accept_transcript(
    domain: &ChannelHandshakeDomain,
    client_device_id: &str,
    server_device_id: &str,
    client_sent_at_unix: u64,
    server_sent_at_unix: u64,
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    server_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_pubkey: &[u8; SYNC_KEY_LEN],
    server_pubkey: &[u8; SYNC_KEY_LEN],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(224);
    buf.extend_from_slice(domain.accept_prefix);
    buf.extend_from_slice(&SYNC_PROTOCOL_VERSION.to_be_bytes());
    append_lp_str(&mut buf, client_device_id)?;
    append_lp_str(&mut buf, server_device_id)?;
    buf.extend_from_slice(&client_sent_at_unix.to_be_bytes());
    buf.extend_from_slice(&server_sent_at_unix.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_nonce);
    buf.extend_from_slice(client_pubkey);
    buf.extend_from_slice(server_pubkey);
    Ok(buf)
}

fn derive_domain_channel_keys(
    domain: &ChannelHandshakeDomain,
    link_key: &[u8; SYNC_KEY_LEN],
    dh_shared: &[u8; SYNC_KEY_LEN],
    client_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    server_nonce: &[u8; SYNC_HANDSHAKE_NONCE_LEN],
    client_device_id: &str,
    server_device_id: &str,
) -> Result<ChannelSessionKeys> {
    let mut salt = [0u8; SYNC_HANDSHAKE_NONCE_LEN * 2];
    salt[..SYNC_HANDSHAKE_NONCE_LEN].copy_from_slice(client_nonce);
    salt[SYNC_HANDSHAKE_NONCE_LEN..].copy_from_slice(server_nonce);

    let mut ikm = Zeroizing::new([0u8; SYNC_KEY_LEN * 2]);
    ikm[..SYNC_KEY_LEN].copy_from_slice(link_key);
    ikm[SYNC_KEY_LEN..].copy_from_slice(dh_shared);

    let prk = hkdf_sha256_extract(&salt, &*ikm);
    let c2s_info = build_hkdf_info(domain.c2s_info, client_device_id, server_device_id)?;
    let s2c_info = build_hkdf_info(domain.s2c_info, client_device_id, server_device_id)?;
    let auth_info = build_hkdf_info(domain.auth_info, client_device_id, server_device_id)?;

    let c2s_key = hkdf_sha256_expand_32(&prk, &c2s_info)?;
    let s2c_key = hkdf_sha256_expand_32(&prk, &s2c_info)?;
    let auth_key = hkdf_sha256_expand_32(&prk, &auth_info)?;
    Ok((c2s_key, s2c_key, auth_key))
}

fn build_channel_init_with_domain(
    domain: &ChannelHandshakeDomain,
    link_key: &[u8; SYNC_KEY_LEN],
    client_device_id: &str,
    expected_server_device_id: &str,
    now_unix: u64,
) -> Result<(SyncInitMessage, ClientSyncHandshakeState)> {
    validate_device_field(client_device_id, "client_device_id")?;
    validate_device_field(expected_server_device_id, "expected_server_device_id")?;

    let (client_secret, client_pubkey) = generate_ephemeral_x25519();
    let mut client_nonce = [0u8; SYNC_HANDSHAKE_NONCE_LEN];
    OsRng.fill_bytes(&mut client_nonce);

    let transcript = build_channel_init_transcript(
        domain,
        client_device_id,
        expected_server_device_id,
        now_unix,
        &client_nonce,
        &client_pubkey,
    )?;
    let client_mac = compute_hmac_sha256(link_key, &transcript)?;

    let init = SyncInitMessage {
        protocol_version: SYNC_PROTOCOL_VERSION,
        client_device_id: client_device_id.to_owned(),
        sent_at_unix: now_unix,
        client_nonce_b64: STANDARD.encode(client_nonce),
        client_pubkey_b64: STANDARD.encode(client_pubkey),
        client_mac_b64: STANDARD.encode(client_mac),
    };
    let state = ClientSyncHandshakeState {
        link_key: Zeroizing::new(*link_key),
        client_secret,
        client_pubkey,
        client_nonce,
        client_device_id: client_device_id.to_owned(),
        expected_server_device_id: expected_server_device_id.to_owned(),
        client_sent_at_unix: now_unix,
    };
    Ok((init, state))
}

fn accept_channel_with_domain(
    domain: &ChannelHandshakeDomain,
    init: &SyncInitMessage,
    link_key: &[u8; SYNC_KEY_LEN],
    server_device_id: &str,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<(SyncAcceptMessage, SyncChannelCipher)> {
    if init.protocol_version != SYNC_PROTOCOL_VERSION {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported handshake init protocol version: {}",
            init.protocol_version
        )));
    }
    validate_device_field(&init.client_device_id, "client_device_id")?;
    validate_device_field(server_device_id, "server_device_id")?;

    let _ = check_clock_skew(now_unix, init.sent_at_unix, max_clock_skew_secs)?;

    let client_nonce =
        decode_fixed_b64::<SYNC_HANDSHAKE_NONCE_LEN>(&init.client_nonce_b64, "client_nonce_b64")?;
    let client_pubkey =
        decode_fixed_b64::<SYNC_KEY_LEN>(&init.client_pubkey_b64, "client_pubkey_b64")?;
    let client_mac = decode_fixed_b64::<SYNC_MAC_LEN>(&init.client_mac_b64, "client_mac_b64")?;

    let init_transcript = build_channel_init_transcript(
        domain,
        &init.client_device_id,
        server_device_id,
        init.sent_at_unix,
        &client_nonce,
        &client_pubkey,
    )?;
    verify_hmac_sha256(link_key, &init_transcript, &client_mac)?;

    let (server_secret, server_pubkey) = generate_ephemeral_x25519();
    let dh_shared = ecdh_x25519(&server_secret, &client_pubkey)?;

    let mut server_nonce = [0u8; SYNC_HANDSHAKE_NONCE_LEN];
    OsRng.fill_bytes(&mut server_nonce);

    let (c2s_key, s2c_key, auth_key) = derive_domain_channel_keys(
        domain,
        link_key,
        &dh_shared,
        &client_nonce,
        &server_nonce,
        &init.client_device_id,
        server_device_id,
    )?;

    let accept_transcript = build_channel_accept_transcript(
        domain,
        &init.client_device_id,
        server_device_id,
        init.sent_at_unix,
        now_unix,
        &client_nonce,
        &server_nonce,
        &client_pubkey,
        &server_pubkey,
    )?;
    let server_mac = compute_hmac_sha256(&*auth_key, &accept_transcript)?;

    let accept = SyncAcceptMessage {
        protocol_version: SYNC_PROTOCOL_VERSION,
        server_device_id: server_device_id.to_owned(),
        sent_at_unix: now_unix,
        server_nonce_b64: STANDARD.encode(server_nonce),
        server_pubkey_b64: STANDARD.encode(server_pubkey),
        server_mac_b64: STANDARD.encode(server_mac),
    };
    let cipher = SyncChannelCipher::new(s2c_key, c2s_key, DIR_SERVER_TO_CLIENT, DIR_CLIENT_TO_SERVER);

    Ok((accept, cipher))
}

fn finish_channel_with_domain(
    domain: &ChannelHandshakeDomain,
    state: ClientSyncHandshakeState,
    accept: &SyncAcceptMessage,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<SyncChannelCipher> {
    if accept.protocol_version != SYNC_PROTOCOL_VERSION {
        return Err(CoreError::InvalidSyncProtocol(format!(
            "unsupported handshake accept protocol version: {}",
            accept.protocol_version
        )));
    }
    if accept.server_device_id != state.expected_server_device_id {
        return Err(CoreError::SyncAuthFailed(format!(
            "server_device_id mismatch: expected '{}', got '{}'",
            state.expected_server_device_id, accept.server_device_id
        )));
    }

    let _ = check_clock_skew(now_unix, accept.sent_at_unix, max_clock_skew_secs)?;

    let server_nonce =
        decode_fixed_b64::<SYNC_HANDSHAKE_NONCE_LEN>(&accept.server_nonce_b64, "server_nonce_b64")?;
    let server_pubkey =
        decode_fixed_b64::<SYNC_KEY_LEN>(&accept.server_pubkey_b64, "server_pubkey_b64")?;
    let server_mac = decode_fixed_b64::<SYNC_MAC_LEN>(&accept.server_mac_b64, "server_mac_b64")?;

    let dh_shared = ecdh_x25519(&state.client_secret, &server_pubkey)?;
    let (c2s_key, s2c_key, auth_key) = derive_domain_channel_keys(
        domain,
        &state.link_key,
        &dh_shared,
        &state.client_nonce,
        &server_nonce,
        &state.client_device_id,
        &state.expected_server_device_id,
    )?;

    let accept_transcript = build_channel_accept_transcript(
        domain,
        &state.client_device_id,
        &accept.server_device_id,
        state.client_sent_at_unix,
        accept.sent_at_unix,
        &state.client_nonce,
        &server_nonce,
        &state.client_pubkey,
        &server_pubkey,
    )?;
    verify_hmac_sha256(&*auth_key, &accept_transcript, &server_mac)?;

    Ok(SyncChannelCipher::new(
        c2s_key,
        s2c_key,
        DIR_CLIENT_TO_SERVER,
        DIR_SERVER_TO_CLIENT,
    ))
}

/// Step 1 of Routine Sync (Client): builds [`SyncInitMessage`] authenticated with `link_key`.
pub fn client_build_sync_init(
    link_key: &[u8; SYNC_KEY_LEN],
    client_device_id: &str,
    expected_server_device_id: &str,
    now_unix: u64,
) -> Result<(SyncInitMessage, ClientSyncHandshakeState)> {
    build_channel_init_with_domain(
        &SYNC_DOMAIN,
        link_key,
        client_device_id,
        expected_server_device_id,
        now_unix,
    )
}

/// Step 2 of Routine Sync (Server): verifies `client_mac` and clock skew, completes forward-secret
/// X25519 ECDH, and returns `(SyncAcceptMessage, SyncChannelCipher)`.
pub fn server_accept_sync(
    init: &SyncInitMessage,
    link_key: &[u8; SYNC_KEY_LEN],
    server_device_id: &str,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<(SyncAcceptMessage, SyncChannelCipher)> {
    accept_channel_with_domain(
        &SYNC_DOMAIN,
        init,
        link_key,
        server_device_id,
        now_unix,
        max_clock_skew_secs,
    )
}

/// Step 3 of Routine Sync (Client): verifies `server_mac` and clock skew, completes X25519 ECDH,
/// and returns the paired [`SyncChannelCipher`].
pub fn client_finish_sync_handshake(
    state: ClientSyncHandshakeState,
    accept: &SyncAcceptMessage,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<SyncChannelCipher> {
    finish_channel_with_domain(
        &SYNC_DOMAIN,
        state,
        accept,
        now_unix,
        max_clock_skew_secs,
    )
}

/// Step 1 of reverse LAN signaling channel (Client): builds domain-separated [`SyncInitMessage`].
pub fn client_build_signal_init(
    link_key: &[u8; SYNC_KEY_LEN],
    client_device_id: &str,
    expected_server_device_id: &str,
    now_unix: u64,
) -> Result<(SyncInitMessage, ClientSignalHandshakeState)> {
    let (init, inner) = build_channel_init_with_domain(
        &SIGNAL_DOMAIN,
        link_key,
        client_device_id,
        expected_server_device_id,
        now_unix,
    )?;
    Ok((init, ClientSignalHandshakeState { inner }))
}

/// Step 2 of reverse LAN signaling channel (Server): verifies domain-separated `client_mac`, completes
/// X25519 ECDH under `foliokey:signal:*` keys, and returns `(SyncAcceptMessage, SyncChannelCipher)`.
pub fn server_accept_signal(
    init: &SyncInitMessage,
    link_key: &[u8; SYNC_KEY_LEN],
    server_device_id: &str,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<(SyncAcceptMessage, SyncChannelCipher)> {
    accept_channel_with_domain(
        &SIGNAL_DOMAIN,
        init,
        link_key,
        server_device_id,
        now_unix,
        max_clock_skew_secs,
    )
}

/// Step 3 of reverse LAN signaling channel (Client): verifies domain-separated `server_mac` and returns
/// the forward-secret [`SyncChannelCipher`].
pub fn client_finish_signal_handshake(
    state: ClientSignalHandshakeState,
    accept: &SyncAcceptMessage,
    now_unix: u64,
    max_clock_skew_secs: u64,
) -> Result<SyncChannelCipher> {
    finish_channel_with_domain(
        &SIGNAL_DOMAIN,
        state.inner,
        accept,
        now_unix,
        max_clock_skew_secs,
    )
}
