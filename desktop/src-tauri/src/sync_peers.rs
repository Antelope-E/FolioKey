use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use foliokey_core::SYNC_KEY_LEN;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::dpapi;
use crate::error::{AppError, AppResult};
use crate::storage::{atomic_write, read_file_bounded_io, BoundedReadError};

pub const SYNC_PEERS_FILE: &str = "sync_peers.dpapi";
pub const MAX_TRUSTED_PEERS: usize = 32;
const MAX_SYNC_PEERS_FILE_BYTES: u64 = 1024 * 1024;
const SYNC_PEERS_DPAPI_ENTROPY: &[u8] = b"FolioKey.SyncPeers.v1";
const SYNC_PEERS_SCHEMA_VERSION: u32 = 1;

fn sync_peers_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SYNC_PEERS_FILE)
}

/// In-memory and DPAPI-persisted record for a paired trusted LAN peer.
#[derive(Clone)]
pub struct TrustedPeerRecord {
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub link_key: Zeroizing<[u8; SYNC_KEY_LEN]>,
    pub paired_at_unix: u64,
    pub last_synced_at_unix: Option<u64>,
}

impl fmt::Debug for TrustedPeerRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedPeerRecord")
            .field("peer_device_id", &self.peer_device_id)
            .field("peer_device_name", &self.peer_device_name)
            .field("link_key", &"[REDACTED]")
            .field("paired_at_unix", &self.paired_at_unix)
            .field("last_synced_at_unix", &self.last_synced_at_unix)
            .finish()
    }
}

impl Zeroize for TrustedPeerRecord {
    fn zeroize(&mut self) {
        self.link_key.zeroize();
    }
}

impl Drop for TrustedPeerRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Redacted DTO exposed to the frontend. Never contains `link_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedPeerDto {
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub paired_at_unix: u64,
    pub last_synced_at_unix: Option<u64>,
    #[serde(default)]
    pub online: bool,
}

impl From<&TrustedPeerRecord> for TrustedPeerDto {
    fn from(rec: &TrustedPeerRecord) -> Self {
        Self {
            peer_device_id: rec.peer_device_id.clone(),
            peer_device_name: rec.peer_device_name.clone(),
            paired_at_unix: rec.paired_at_unix,
            last_synced_at_unix: rec.last_synced_at_unix,
            online: false,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct StoredPeerEntry {
    peer_device_id: String,
    peer_device_name: String,
    link_key: [u8; SYNC_KEY_LEN],
    paired_at_unix: u64,
    #[serde(default)]
    last_synced_at_unix: Option<u64>,
}

impl Zeroize for StoredPeerEntry {
    fn zeroize(&mut self) {
        self.link_key.zeroize();
    }
}

impl Drop for StoredPeerEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Serialize, Deserialize)]
struct StoredPeersEnvelope {
    version: u32,
    peers: Vec<StoredPeerEntry>,
}

impl Default for StoredPeersEnvelope {
    fn default() -> Self {
        Self {
            version: SYNC_PEERS_SCHEMA_VERSION,
            peers: Vec::new(),
        }
    }
}

fn archive_corrupt_peers_file(path: &Path, reason: &str) {
    eprintln!(
        "FolioKey warning: {SYNC_PEERS_FILE} {}; archiving corrupt file",
        crate::sanitize_crash_text(reason)
    );
    let ts = crate::state::now_unix();
    let Some(parent) = path.parent() else {
        let _ = fs::remove_file(path);
        return;
    };

    let mut corrupt_path = parent.join(format!("{SYNC_PEERS_FILE}.corrupt.{ts}"));
    if corrupt_path.exists() {
        for suffix in 1u32..=99 {
            let candidate = parent.join(format!("{SYNC_PEERS_FILE}.corrupt.{ts}.{suffix}"));
            if !candidate.exists() {
                corrupt_path = candidate;
                break;
            }
        }
        if corrupt_path.exists() {
            let _ = fs::remove_file(&corrupt_path);
        }
    }

    if fs::rename(path, &corrupt_path).is_err() {
        let _ = fs::remove_file(path);
    }
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Loads paired peer records from `sync_peers.dpapi`.
///
/// Transient filesystem I/O errors (such as `PermissionDenied` or antivirus file locks) are
/// returned directly as `Err` without archiving or overwriting the original file. Only actual
/// ciphertext/JSON/schema corruption triggers archival recovery.
pub fn load_peers(data_dir: &Path) -> AppResult<Vec<TrustedPeerRecord>> {
    let path = sync_peers_path(data_dir);
    let cipher = match read_file_bounded_io(&path, MAX_SYNC_PEERS_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(BoundedReadError::NotFound) => return Ok(Vec::new()),
        Err(BoundedReadError::TooLarge) => {
            archive_corrupt_peers_file(&path, "exceeds 1 MiB limit");
            return Ok(Vec::new());
        }
        Err(BoundedReadError::NotAFile) => {
            return Err(AppError::Io("可信设备文件异常".to_owned()));
        }
        Err(BoundedReadError::Io(err)) => return Err(err.into()),
    };
    if cipher.is_empty() {
        archive_corrupt_peers_file(&path, "is empty");
        return Ok(Vec::new());
    }
    let plain = match dpapi::unprotect_bytes_with_entropy(&cipher, SYNC_PEERS_DPAPI_ENTROPY) {
        Ok(p) => p,
        Err(err) => {
            archive_corrupt_peers_file(&path, &format!("DPAPI decrypt failed: {err}"));
            return Ok(Vec::new());
        }
    };
    let envelope: StoredPeersEnvelope = match serde_json::from_slice(&plain) {
        Ok(env) => env,
        Err(err) => {
            archive_corrupt_peers_file(&path, &format!("JSON parse failed: {err}"));
            return Ok(Vec::new());
        }
    };
    if envelope.version != SYNC_PEERS_SCHEMA_VERSION {
        archive_corrupt_peers_file(&path, &format!("unsupported version {}", envelope.version));
        return Ok(Vec::new());
    }
    Ok(envelope
        .peers
        .iter()
        .map(|entry| TrustedPeerRecord {
            peer_device_id: entry.peer_device_id.clone(),
            peer_device_name: entry.peer_device_name.clone(),
            link_key: Zeroizing::new(entry.link_key),
            paired_at_unix: entry.paired_at_unix,
            last_synced_at_unix: entry.last_synced_at_unix,
        })
        .collect())
}

pub fn save_peers(data_dir: &Path, peers: &[TrustedPeerRecord]) -> AppResult<()> {
    let envelope = StoredPeersEnvelope {
        version: SYNC_PEERS_SCHEMA_VERSION,
        peers: peers
            .iter()
            .map(|p| StoredPeerEntry {
                peer_device_id: p.peer_device_id.clone(),
                peer_device_name: p.peer_device_name.clone(),
                link_key: *p.link_key,
                paired_at_unix: p.paired_at_unix,
                last_synced_at_unix: p.last_synced_at_unix,
            })
            .collect(),
    };
    let mut counter = CountingWriter(0);
    serde_json::to_writer(&mut counter, &envelope)?;
    let mut plain = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *plain, &envelope)?;
    let encrypted = dpapi::protect_bytes_with_entropy(&plain, SYNC_PEERS_DPAPI_ENTROPY)?;
    atomic_write(&sync_peers_path(data_dir), &encrypted)
}

pub fn find_peer_by_id<'a>(
    peers: &'a [TrustedPeerRecord],
    peer_device_id: &str,
) -> Option<&'a TrustedPeerRecord> {
    peers.iter().find(|p| p.peer_device_id == peer_device_id)
}

pub fn upsert_peer_in_list(
    peers: &mut Vec<TrustedPeerRecord>,
    record: TrustedPeerRecord,
) -> AppResult<bool> {
    if let Some(existing) = peers
        .iter_mut()
        .find(|p| p.peer_device_id == record.peer_device_id)
    {
        *existing = record;
        Ok(true)
    } else {
        if peers.len() >= MAX_TRUSTED_PEERS {
            return Err(AppError::InvalidInput(format!(
                "已配对设备数量已达上限（最多 {MAX_TRUSTED_PEERS} 台）"
            )));
        }
        peers.push(record);
        Ok(false)
    }
}

pub fn upsert_peer(
    data_dir: &Path,
    record: TrustedPeerRecord,
) -> AppResult<(bool, Vec<TrustedPeerRecord>)> {
    let mut peers = load_peers(data_dir)?;
    let repaired = upsert_peer_in_list(&mut peers, record)?;
    save_peers(data_dir, &peers)?;
    Ok((repaired, peers))
}

pub fn update_last_synced(
    data_dir: &Path,
    peer_device_id: &str,
    synced_at_unix: u64,
) -> AppResult<Option<TrustedPeerDto>> {
    let mut peers = load_peers(data_dir)?;
    let mut updated_dto = None;
    for peer in &mut peers {
        if peer.peer_device_id == peer_device_id {
            peer.last_synced_at_unix = Some(synced_at_unix);
            updated_dto = Some(TrustedPeerDto::from(&*peer));
            break;
        }
    }
    if updated_dto.is_some() {
        save_peers(data_dir, &peers)?;
    }
    Ok(updated_dto)
}

pub fn remove_peer(
    data_dir: &Path,
    peer_device_id: &str,
) -> AppResult<(bool, Vec<TrustedPeerRecord>)> {
    let mut peers = load_peers(data_dir)?;
    let before = peers.len();
    peers.retain(|p| p.peer_device_id != peer_device_id);
    let removed = peers.len() != before;
    if removed {
        save_peers(data_dir, &peers)?;
    }
    Ok((removed, peers))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    fn sample_peer(id: &str, name: &str, key_byte: u8, ts: u64) -> TrustedPeerRecord {
        TrustedPeerRecord {
            peer_device_id: id.to_owned(),
            peer_device_name: name.to_owned(),
            link_key: Zeroizing::new([key_byte; SYNC_KEY_LEN]),
            paired_at_unix: ts,
            last_synced_at_unix: None,
        }
    }

    #[test]
    fn dpapi_sync_peers_round_trip_upsert_sync_ts_and_revoke() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_sync_peers_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;

        assert!(load_peers(&temp_dir)?.is_empty());

        let (repaired1, _) = upsert_peer(&temp_dir, sample_peer("mob-1", "Pixel 9", 0x11, 1000))?;
        assert!(!repaired1);
        let (repaired2, _) = upsert_peer(&temp_dir, sample_peer("mob-2", "iPhone", 0x22, 1010))?;
        assert!(!repaired2);

        let disk_cipher = fs::read(sync_peers_path(&temp_dir))?;
        assert!(dpapi::unprotect_bytes(&disk_cipher).is_err());
        assert!(!disk_cipher.windows(5).any(|w| w == b"Pixel"));

        let (repaired3, _) =
            upsert_peer(&temp_dir, sample_peer("mob-1", "Pixel 9 Pro", 0x33, 1050))?;
        assert!(repaired3);
        let loaded = load_peers(&temp_dir)?;
        assert_eq!(loaded.len(), 2);
        let p1 = find_peer_by_id(&loaded, "mob-1")
            .ok_or_else(|| AppError::InvalidInput("missing mob-1".to_owned()))?;
        assert_eq!(p1.peer_device_name, "Pixel 9 Pro");
        assert_eq!(*p1.link_key, [0x33; SYNC_KEY_LEN]);

        let dto_json = serde_json::to_string(&TrustedPeerDto::from(p1))?;
        assert!(!dto_json.contains("link_key"));

        let updated = update_last_synced(&temp_dir, "mob-1", 2000)?;
        assert_eq!(updated.and_then(|d| d.last_synced_at_unix), Some(2000));

        let (removed, remaining) = remove_peer(&temp_dir, "mob-2")?;
        assert!(removed);
        assert_eq!(remaining.len(), 1);
        assert!(find_peer_by_id(&load_peers(&temp_dir)?, "mob-2").is_none());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn corrupt_sync_peers_file_archives_and_recovers_cleanly() -> AppResult<()> {
        let temp_dir = std::env::temp_dir().join(format!(
            "foliokey_sync_peers_corrupt_{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&temp_dir)?;

        let path = sync_peers_path(&temp_dir);
        fs::write(&path, b"corrupt-non-dpapi-bytes")?;

        let loaded = load_peers(&temp_dir)?;
        assert!(loaded.is_empty());
        assert!(!path.exists());

        let archived_count = fs::read_dir(&temp_dir)?
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("sync_peers.dpapi.corrupt.")
            })
            .count();
        assert_eq!(archived_count, 1);

        let (repaired, peers) =
            upsert_peer(&temp_dir, sample_peer("mob-recover", "Pixel", 0x44, 3000))?;
        assert!(!repaired);
        assert_eq!(peers.len(), 1);
        assert_eq!(load_peers(&temp_dir)?.len(), 1);

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn load_peers_preserves_file_on_transient_io_error() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_sync_peers_io_{}", uuid::Uuid::new_v4()));
        // Creating a directory at `sync_peers.dpapi` causes `fs::read` to fail with a non-NotFound I/O error.
        let path = sync_peers_path(&temp_dir);
        fs::create_dir_all(&path)?;

        assert!(load_peers(&temp_dir).is_err());
        assert!(path.exists());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn upsert_peer_enforces_max_trusted_peers_limit() -> AppResult<()> {
        let mut peers = Vec::new();
        for i in 0..MAX_TRUSTED_PEERS {
            let repaired = upsert_peer_in_list(
                &mut peers,
                sample_peer(&format!("peer-{i}"), "Phone", i as u8, 1000),
            )?;
            assert!(!repaired);
        }
        assert_eq!(peers.len(), MAX_TRUSTED_PEERS);

        // Adding a 33rd unique device must fail.
        assert!(upsert_peer_in_list(&mut peers, sample_peer("peer-overflow", "Extra", 0xFF, 2000))
            .is_err());

        // Re-pairing an existing peer must still succeed.
        assert!(upsert_peer_in_list(&mut peers, sample_peer("peer-0", "Phone Updated", 0x99, 2001))?);
        Ok(())
    }
}
