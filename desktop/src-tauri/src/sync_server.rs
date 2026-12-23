use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use foliokey_core::{
    check_clock_skew, decode_handshake_header, decode_handshake_nonce_b64, encode_handshake_frame,
    encrypt_aegis_vault_with_key_material, encrypt_sync_meta, read_frame_body_len,
    read_signal_frame_body_len, server_accept_signal, server_accept_sync, server_handle_pair_init,
    CoreError, HandshakeErrorBody, PairInitMessage, PairingPayload, SyncAcceptMessage,
    SyncAckPayload, SyncChannelCipher, SyncChannelReceiver, SyncChannelSender, SyncFrameType,
    SyncInitMessage, SyncSnapshotEnvelope, SyncTriggerPayload, DEFAULT_MAX_CLOCK_SKEW_SECS,
    HANDSHAKE_HEADER_LEN, MAX_PAIRING_HOSTS, MAX_SIGNAL_FRAME_BYTES, MAX_SYNC_FRAME_BYTES,
    MDNS_SERVICE_TYPE, MSG_HANDSHAKE_ERROR, MSG_PAIR_INIT, MSG_PAIR_RESPONSE, MSG_SIGNAL_ACCEPT,
    MSG_SIGNAL_INIT, MSG_SYNC_ACCEPT, MSG_SYNC_INIT, SYNC_HANDSHAKE_NONCE_LEN, SYNC_KEY_LEN,
    SYNC_PROTOCOL_VERSION,
};
use mdns_sd::{ServiceDaemon, ServiceInfo};
use qrcode::{Color, QrCode};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::QrMatrixDto;
use crate::error::{AppError, AppResult};
use crate::state::{now_unix, UnlockedVault};
use crate::storage::{
    commit_vault_and_meta_atomically, sanitize_sync_device_name, validate_sync_port, AppSettings,
};
use crate::sync_peers::{self, TrustedPeerRecord};

pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const HANDSHAKE_WALL_TIMEOUT: Duration = Duration::from_secs(3);
pub const SYNC_SESSION_WALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const PAIR_SESSION_WALL_TIMEOUT: Duration = Duration::from_secs(30);
const PAIR_RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const SIGNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(65);
const SIGNAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_BYE_TIMEOUT: Duration = Duration::from_millis(200);
const SIGNAL_OUTBOUND_QUEUE_CAP: usize = 32;
const PROGRESSIVE_READ_CHUNK_BYTES: usize = 64 * 1024;
const VAULT_CHANGE_DEBOUNCE: Duration = Duration::from_millis(2500);

pub const MAX_HANDSHAKE_CONNS: usize = 16;
pub const MAX_HANDSHAKE_CONNS_PER_IP: usize = 2;
pub const MAX_ACTIVE_SYNC_CONNS: usize = 4;
pub const MAX_PAIRING_FAILED_ATTEMPTS: u8 = 5;
pub const REPLAY_CACHE_WINDOW: Duration = Duration::from_secs(20);
pub const REPLAY_CACHE_MAX_ENTRIES: usize = 4096;
pub const PAIRING_TTL_SECS: u64 = 180;

const VIRTUAL_NIC_KEYWORDS: &[&str] = &[
    "wsl",
    "hyper-v",
    "vethernet",
    "docker",
    "vmware",
    "virtualbox",
    "tailscale",
    "zerotier",
    "wireguard",
    "nordlynx",
    "mihomo",
    "sing-box",
    "meta",
    "clash",
    "wintun",
    "utun",
    "tun",
    "tap",
    "vpn",
    "hamachi",
    "radmin",
    "loopback",
    "virtual",
    "bridge",
    "flannel",
    "cni",
];

#[derive(Debug, Clone, Serialize)]
pub struct SyncStatusDto {
    pub running: bool,
    pub port: Option<u16>,
    pub configured_port: Option<u16>,
    pub hosts: Vec<String>,
    pub device_id: String,
    pub device_name: String,
    pub mdns_active: bool,
    pub mdns_warning: Option<String>,
    pub pairing_active: bool,
    pub pairing_expires_at_unix: Option<u64>,
    pub trusted_peer_count: usize,
    pub last_sync_at_unix: Option<u64>,
    pub last_sync_peer_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairingSessionDto {
    pub session_id: String,
    pub qr: QrMatrixDto,
    pub hosts: Vec<String>,
    pub port: u16,
    pub expires_at_unix: u64,
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncPeerPairedEvent {
    pub session_id: String,
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub repaired: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultSyncedEvent {
    pub peer_device_id: String,
    pub peer_device_name: String,
    pub synced_at_unix: u64,
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_deleted: usize,
    pub entries_updated_uuids: Vec<String>,
    pub entries_deleted_uuids: Vec<String>,
    pub groups_added: usize,
    pub groups_updated: usize,
    pub groups_deleted: usize,
    pub conflict_copies: usize,
}

/// Ephemeral single-use pairing session kept strictly in memory with brute-force circuit breaker.
pub struct ActivePairingSession {
    pub session_id: String,
    pub pair_token: Zeroizing<[u8; SYNC_KEY_LEN]>,
    pub expires_at_unix: u64,
    pub hosts: Vec<String>,
    pub port: u16,
    pub device_id: String,
    pub device_name: String,
    pub failed_attempts: u8,
}

impl Zeroize for ActivePairingSession {
    fn zeroize(&mut self) {
        self.session_id.zeroize();
        self.pair_token.zeroize();
        self.expires_at_unix = 0;
        self.hosts.clear();
        self.port = 0;
        self.device_id.zeroize();
        self.device_name.zeroize();
        self.failed_attempts = 0;
    }
}

impl Drop for ActivePairingSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone)]
pub struct CachedPeer {
    pub record: TrustedPeerRecord,
    pub epoch: u64,
}

impl Zeroize for CachedPeer {
    fn zeroize(&mut self) {
        self.record.zeroize();
        self.epoch = 0;
    }
}

impl Drop for CachedPeer {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// In-memory trusted peer cache with monotonic per-peer epochs to avoid disk/DPAPI work on
/// unauthenticated handshakes and prevent TOCTOU races during revocation or re-pairing.
#[derive(Default)]
pub struct TrustedPeerCache {
    initialized: bool,
    peers: HashMap<String, CachedPeer>,
}

impl Zeroize for TrustedPeerCache {
    fn zeroize(&mut self) {
        let drained = std::mem::take(&mut self.peers);
        for (_, mut entry) in drained {
            entry.zeroize();
        }
        self.initialized = false;
    }
}

impl Drop for TrustedPeerCache {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl TrustedPeerCache {
    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn lookup(&self, peer_device_id: &str) -> Option<CachedPeer> {
        self.peers.get(peer_device_id).cloned()
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    pub fn replace_from_disk(&mut self, records: &[TrustedPeerRecord], next_epoch: &AtomicU64) {
        let mut next = HashMap::with_capacity(records.len());
        for rec in records {
            let epoch = match self.peers.get(&rec.peer_device_id) {
                Some(existing) if *existing.record.link_key == *rec.link_key => existing.epoch,
                _ => next_epoch.fetch_add(1, Ordering::SeqCst),
            };
            next.insert(
                rec.peer_device_id.clone(),
                CachedPeer {
                    record: rec.clone(),
                    epoch,
                },
            );
        }
        self.peers = next;
        self.initialized = true;
    }

    pub fn upsert(&mut self, record: TrustedPeerRecord, epoch: u64) {
        self.peers
            .insert(record.peer_device_id.clone(), CachedPeer { record, epoch });
    }

    pub fn remove(&mut self, peer_device_id: &str) -> Option<CachedPeer> {
        self.peers.remove(peer_device_id)
    }

    pub fn verify_still_trusted(
        &self,
        peer_device_id: &str,
        expected_epoch: u64,
        expected_key: &[u8; SYNC_KEY_LEN],
    ) -> bool {
        self.peers.get(peer_device_id).is_some_and(|entry| {
            entry.epoch == expected_epoch && *entry.record.link_key == *expected_key
        })
    }
}

/// Bounded 20-second sliding-window replay cache keyed on canonical decoded nonce bytes
/// `(channel_kind, client_device_id, [u8; 32])` to reject whitespace-mutated replays.
#[derive(Default)]
pub struct NonceReplayCache {
    entries: HashMap<(u8, String, [u8; SYNC_HANDSHAKE_NONCE_LEN]), Instant>,
}

impl NonceReplayCache {
    /// Returns `true` if `(channel_kind, client_device_id, decoded_nonce)` was NOT seen in the
    /// active window and records it; returns `false` on invalid Base64/whitespace or replay.
    pub fn check_and_insert(
        &mut self,
        channel_kind: u8,
        client_device_id: &str,
        client_nonce_b64: &str,
        now: Instant,
    ) -> bool {
        let Ok(nonce_bytes) = decode_handshake_nonce_b64(client_nonce_b64) else {
            return false;
        };
        self.entries
            .retain(|_, seen_at| now.saturating_duration_since(*seen_at) <= REPLAY_CACHE_WINDOW);

        let key = (channel_kind, client_device_id.to_owned(), nonce_bytes);
        if self.entries.contains_key(&key) {
            return false;
        }
        if self.entries.len() >= REPLAY_CACHE_MAX_ENTRIES {
            if let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.entries.remove(&oldest_key);
            }
        }
        self.entries.insert(key, now);
        true
    }
}

fn normalize_limiter_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

#[derive(Clone, Default)]
struct PerIpHandshakeLimiter {
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl PerIpHandshakeLimiter {
    fn try_acquire(&self, ip: IpAddr, max_per_ip: usize) -> Option<PerIpHandshakeGuard> {
        let normalized = normalize_limiter_ip(ip);
        let mut guard = self.counts.lock().ok()?;
        let count = guard.entry(normalized).or_insert(0);
        if *count >= max_per_ip {
            return None;
        }
        *count += 1;
        Some(PerIpHandshakeGuard {
            ip: normalized,
            counts: Arc::clone(&self.counts),
        })
    }
}

struct PerIpHandshakeGuard {
    ip: IpAddr,
    counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for PerIpHandshakeGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.counts.lock() {
            if let Some(count) = guard.get_mut(&self.ip) {
                if *count <= 1 {
                    guard.remove(&self.ip);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

struct MdnsAdvertiserHandle {
    daemon: ServiceDaemon,
    fullname: String,
}

#[derive(Default)]
pub struct SyncRuntime {
    pub running: bool,
    pub bound_port: Option<u16>,
    pub started_configured_port: Option<u16>,
    pub started_device_name: Option<String>,
    pub hosts: Vec<String>,
    pub mdns_active: bool,
    pub mdns_warning: Option<String>,
    pub last_sync_at_unix: Option<u64>,
    pub last_sync_peer_name: Option<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_stop_tx: Option<watch::Sender<bool>>,
    accept_task: Option<JoinHandle<()>>,
    mdns: Option<MdnsAdvertiserHandle>,
}

#[derive(Debug, Clone)]
pub enum SignalOutbound {
    SyncTrigger(SyncTriggerPayload),
    Pong,
}

pub struct ActiveSignalPeer {
    pub conn_id: u64,
    pub tx: mpsc::Sender<SignalOutbound>,
    pub cancel: watch::Sender<bool>,
}

pub type ActiveSyncCancelMap =
    Arc<tokio::sync::Mutex<HashMap<String, Vec<(u64, watch::Sender<bool>)>>>>;

struct HandshakeGuards {
    _permit: OwnedSemaphorePermit,
    _ip_guard: PerIpHandshakeGuard,
}

/// Shared synchronization handle decoupled from Tauri's `State` wrapper for background tasks & tests.
#[derive(Clone)]
pub struct SyncBackendHandle {
    pub data_dir: PathBuf,
    pub sync_lifecycle_mutex: Arc<tokio::sync::Mutex<()>>,
    pub io_mutex: Arc<Mutex<()>>,
    pub unlocked: Arc<Mutex<Option<UnlockedVault>>>,
    pub settings: Arc<Mutex<AppSettings>>,
    pub sync_runtime: Arc<tokio::sync::Mutex<SyncRuntime>>,
    pub active_pairing: Arc<Mutex<Option<ActivePairingSession>>>,
    pub online_peers: Arc<tokio::sync::Mutex<HashMap<String, ActiveSignalPeer>>>,
    pub trusted_peers_cache: Arc<RwLock<TrustedPeerCache>>,
    pub next_peer_epoch: Arc<AtomicU64>,
    pub active_sync_cancels: ActiveSyncCancelMap,
    pub next_sync_session_id: Arc<AtomicU64>,
    pub replay_cache: Arc<Mutex<NonceReplayCache>>,
    pub next_signal_conn_id: Arc<AtomicU64>,
    pub change_notify_seq: Arc<AtomicU64>,
}

impl SyncBackendHandle {
    pub fn lock_io(&self) -> std::sync::MutexGuard<'_, ()> {
        self.io_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn is_unlocked(&self) -> AppResult<bool> {
        let guard = self.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        Ok(guard.is_some())
    }
}

pub fn sync_peer_cache_from_disk(backend: &SyncBackendHandle, records: &[TrustedPeerRecord]) {
    let mut cache = match backend.trusted_peers_cache.write() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    cache.replace_from_disk(records, &backend.next_peer_epoch);
}

pub fn remove_peer_from_cache(backend: &SyncBackendHandle, peer_device_id: &str) {
    let mut cache = match backend.trusted_peers_cache.write() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let _ = cache.remove(peer_device_id);
}

fn verify_peer_still_trusted(
    backend: &SyncBackendHandle,
    peer_device_id: &str,
    expected_epoch: u64,
    expected_key: &[u8; SYNC_KEY_LEN],
) -> bool {
    let cache = match backend.trusted_peers_cache.read() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    cache.verify_still_trusted(peer_device_id, expected_epoch, expected_key)
}

async fn ensure_peer_cache_loaded(backend: &SyncBackendHandle) -> AppResult<()> {
    let initialized = {
        let cache = match backend.trusted_peers_cache.read() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        cache.is_initialized()
    };
    if initialized {
        return Ok(());
    }
    let backend_io = backend.clone();
    let records = tokio::task::spawn_blocking(move || -> AppResult<Vec<TrustedPeerRecord>> {
        let _io_guard = backend_io.lock_io();
        sync_peers::load_peers(&backend_io.data_dir)
    })
    .await
    .map_err(|_| AppError::Io("加载可信设备缓存失败".to_owned()))??;
    sync_peer_cache_from_disk(backend, &records);
    Ok(())
}

async fn lookup_cached_peer(
    backend: &SyncBackendHandle,
    peer_device_id: &str,
) -> AppResult<Option<CachedPeer>> {
    ensure_peer_cache_loaded(backend).await?;
    let cache = match backend.trusted_peers_cache.read() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    Ok(cache.lookup(peer_device_id))
}

struct ActiveSyncCancelGuard {
    map: ActiveSyncCancelMap,
    peer_id: String,
    session_id: u64,
}

impl Drop for ActiveSyncCancelGuard {
    fn drop(&mut self) {
        let map = Arc::clone(&self.map);
        let peer_id = std::mem::take(&mut self.peer_id);
        let session_id = self.session_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut guard = map.lock().await;
                if let Some(list) = guard.get_mut(&peer_id) {
                    list.retain(|(id, _)| *id != session_id);
                    if list.is_empty() {
                        guard.remove(&peer_id);
                    }
                }
            });
        }
    }
}

pub async fn cancel_active_syncs_for_peer(backend: &SyncBackendHandle, peer_device_id: &str) {
    let drained = {
        let mut guard = backend.active_sync_cancels.lock().await;
        guard.remove(peer_device_id).unwrap_or_default()
    };
    for (_, tx) in drained {
        let _ = tx.send(true);
    }
}

pub trait SyncEventSink: Send + Sync + 'static {
    fn emit_sync_status_changed(&self);
    fn emit_peer_paired(&self, event: SyncPeerPairedEvent);
    fn emit_vault_synced(&self, event: VaultSyncedEvent);
    fn emit_peer_presence_changed(&self);
}

#[derive(Clone)]
pub struct TauriSyncEventSink {
    app: AppHandle,
}

impl TauriSyncEventSink {
    pub fn new(app: AppHandle) -> Self {
        Self { app }
    }
}

impl SyncEventSink for TauriSyncEventSink {
    fn emit_sync_status_changed(&self) {
        let _ = self.app.emit("sync-status-changed", ());
    }

    fn emit_peer_paired(&self, event: SyncPeerPairedEvent) {
        let _ = self.app.emit("sync-peer-paired", event);
    }

    fn emit_vault_synced(&self, event: VaultSyncedEvent) {
        let _ = self.app.emit("vault-synced", event);
    }

    fn emit_peer_presence_changed(&self) {
        let _ = self.app.emit("sync-peer-presence-changed", ());
    }
}

fn encode_base64url_no_pad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n = (u32::from(bytes[i]) << 16)
            | (u32::from(bytes[i + 1]) << 8)
            | u32::from(bytes[i + 2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
        i += 3;
    }
    match bytes.len() - i {
        1 => {
            let n = u32::from(bytes[i]);
            out.push(TABLE[((n >> 2) & 0x3F) as usize] as char);
            out.push(TABLE[((n << 4) & 0x3F) as usize] as char);
        }
        2 => {
            let n = (u32::from(bytes[i]) << 8) | u32::from(bytes[i + 1]);
            out.push(TABLE[((n >> 10) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 4) & 0x3F) as usize] as char);
            out.push(TABLE[((n << 2) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

fn is_virtual_interface_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    VIRTUAL_NIC_KEYWORDS.iter().any(|kw| lower.contains(kw))
}

fn is_virtual_subnet(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    // 198.18.0.0/15 (proxy TUN fake-IP) or 100.64.0.0/10 (CGNAT / Tailscale)
    (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
}

fn is_rfc1918_private_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
}

pub(crate) fn is_allowed_sync_peer_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || is_rfc1918_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || is_rfc1918_private_ipv4(mapped);
            }
            false
        }
    }
}

/// Filters strictly to physical RFC-1918 private LAN IPv4 addresses (`192.168/16`, `10/8`,
/// `172.16/12`), excluding public, CGNAT/Tailscale, TUN, and virtual adapters.
pub(crate) fn rank_and_filter_ipv4_candidates(ifaces: Vec<(String, IpAddr)>) -> Vec<String> {
    let mut best_by_ip: HashMap<Ipv4Addr, u8> = HashMap::new();

    for (iface_name, ip) in ifaces {
        let IpAddr::V4(v4) = ip else {
            continue;
        };
        if v4.is_loopback()
            || v4.is_link_local()
            || v4.is_unspecified()
            || v4.is_multicast()
            || v4.is_broadcast()
            || is_virtual_interface_name(&iface_name)
            || is_virtual_subnet(v4)
            || !is_rfc1918_private_ipv4(v4)
        {
            continue;
        }

        let octets = v4.octets();
        let rank = if octets[0] == 192 && octets[1] == 168 {
            0u8
        } else if octets[0] == 10 {
            1u8
        } else {
            2u8
        };

        best_by_ip
            .entry(v4)
            .and_modify(|existing| {
                if rank < *existing {
                    *existing = rank;
                }
            })
            .or_insert(rank);
    }

    let mut ranked: Vec<(u8, String)> = best_by_ip
        .into_iter()
        .map(|(v4, rank)| (rank, v4.to_string()))
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(MAX_PAIRING_HOSTS);
    ranked.into_iter().map(|(_, ip)| ip).collect()
}

/// Collects usable physical RFC-1918 LAN IPv4 addresses sorted by subnet priority.
pub fn collect_lan_ipv4_hosts() -> Vec<String> {
    let Ok(ifaces) = local_ip_address::list_afinet_netifas() else {
        return Vec::new();
    };
    rank_and_filter_ipv4_candidates(ifaces)
}

fn start_mdns_advertisement(
    device_id: &str,
    device_name: &str,
    port: u16,
    hosts: &[String],
) -> std::result::Result<MdnsAdvertiserHandle, String> {
    if hosts.is_empty() {
        return Err("未检测到可用的局域网 IPv4 地址，跳过 mDNS 广播".to_owned());
    }

    let daemon = ServiceDaemon::new().map_err(|e| format!("初始化 mDNS 守护进程失败: {e}"))?;
    let sanitized_name = sanitize_sync_device_name(device_name);
    let short_id: String = device_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(12)
        .collect();
    let instance_name = if short_id.is_empty() {
        "FolioKey".to_owned()
    } else {
        format!("FolioKey-{short_id}")
    };
    let host_label: String = device_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(32)
        .collect();
    let host_name = if host_label.is_empty() {
        "foliokey.local.".to_owned()
    } else {
        format!("foliokey-{host_label}.local.")
    };

    let ips_param: Vec<&str> = hosts.iter().map(String::as_str).collect();
    let props = [
        ("ver", "1"),
        ("id", device_id),
        ("name", sanitized_name.as_str()),
    ];

    let service_info = ServiceInfo::new(
        MDNS_SERVICE_TYPE,
        &instance_name,
        &host_name,
        ips_param.as_slice(),
        port,
        &props[..],
    )
    .map_err(|e| format!("构造 mDNS 服务信息失败: {e}"))?;

    let fullname = service_info.get_fullname().to_owned();
    if let Err(err) = daemon.register(service_info) {
        let _ = daemon.shutdown();
        return Err(format!("注册 mDNS 服务失败: {err}"));
    }

    Ok(MdnsAdvertiserHandle { daemon, fullname })
}

fn stop_mdns_advertisement(handle: MdnsAdvertiserHandle) {
    if let Ok(rx) = handle.daemon.unregister(&handle.fullname) {
        let _ = rx.recv_timeout(Duration::from_millis(250));
    }
    let _ = handle.daemon.shutdown();
}

fn static_handshake_error_message(code: &str) -> &'static str {
    match code {
        "PAIRING_EXPIRED" => "Pairing session expired",
        "PAIRING_INACTIVE" => "No active pairing session",
        "AUTH_FAILED" => "Authentication failed",
        "CLOCK_SKEW_EXCEEDED" => "Clock skew exceeded",
        "VAULT_LOCKED" => "Vault is locked",
        "FRAME_TOO_LARGE" => "Frame exceeds size limit",
        "INVALID_PROTOCOL" => "Invalid protocol message",
        "INVALID_HANDSHAKE" => "Invalid handshake",
        "INVALID_FRAME" => "Invalid frame",
        "SYNC_FRAME_ERROR" => "Sync frame error",
        "UNEXPECTED_MESSAGE" => "Unexpected message type",
        "PEER_LIMIT_REACHED" => "Trusted peer limit reached",
        "REVOKED" => "Peer access revoked",
        _ => "Sync error",
    }
}

fn map_core_error_code(err: &CoreError) -> &'static str {
    match err {
        CoreError::PairingExpired => "PAIRING_EXPIRED",
        CoreError::SyncAuthFailed(_) => "AUTH_FAILED",
        CoreError::ClockSkewExceeded { .. } => "CLOCK_SKEW_EXCEEDED",
        CoreError::SyncFrameTooLarge { .. } => "FRAME_TOO_LARGE",
        CoreError::InvalidSyncProtocol(_) => "INVALID_PROTOCOL",
        _ => "SYNC_ERROR",
    }
}

#[cfg(test)]
pub async fn read_handshake_frame(stream: &mut TcpStream) -> AppResult<(u8, Vec<u8>)> {
    read_handshake_frame_with_timeout(stream, IO_TIMEOUT).await
}

async fn read_handshake_frame_with_timeout(
    stream: &mut TcpStream,
    timeout: Duration,
) -> AppResult<(u8, Vec<u8>)> {
    let mut header = [0u8; HANDSHAKE_HEADER_LEN];
    tokio::time::timeout(timeout, stream.read_exact(&mut header))
        .await
        .map_err(|_| AppError::Io("handshake read timeout".to_owned()))??;

    let (kind, len) = decode_handshake_header(header)?;
    let mut body = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(timeout, stream.read_exact(&mut body))
            .await
            .map_err(|_| AppError::Io("handshake body read timeout".to_owned()))??;
    }
    Ok((kind, body))
}

pub async fn write_handshake_frame_with_timeout<T: Serialize>(
    stream: &mut TcpStream,
    kind: u8,
    payload: &T,
    timeout: Duration,
) -> AppResult<()> {
    let frame = encode_handshake_frame(kind, payload)?;
    tokio::time::timeout(timeout, stream.write_all(&frame))
        .await
        .map_err(|_| AppError::Io("handshake write timeout".to_owned()))??;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| AppError::Io("handshake flush timeout".to_owned()))??;
    Ok(())
}

pub async fn write_handshake_frame<T: Serialize>(
    stream: &mut TcpStream,
    kind: u8,
    payload: &T,
) -> AppResult<()> {
    write_handshake_frame_with_timeout(stream, kind, payload, IO_TIMEOUT).await
}

async fn send_handshake_error(stream: &mut TcpStream, code: &str) {
    let body = HandshakeErrorBody {
        code: code.to_owned(),
        message: static_handshake_error_message(code).to_owned(),
    };
    let _ = write_handshake_frame(stream, MSG_HANDSHAKE_ERROR, &body).await;
}

async fn send_encrypted_sync_error(stream: &mut TcpStream, cipher: &mut SyncChannelCipher, code: &str) {
    if let Ok(bytes) = serde_json::to_vec(&HandshakeErrorBody {
        code: code.to_owned(),
        message: static_handshake_error_message(code).to_owned(),
    }) {
        let _ = write_encrypted_sync_frame(stream, cipher, SyncFrameType::SyncError, &bytes).await;
    }
}

pub async fn write_encrypted_sync_frame_with_sender<W: AsyncWrite + Unpin>(
    writer: &mut W,
    sender: &mut SyncChannelSender,
    frame_type: SyncFrameType,
    plaintext: &[u8],
    timeout: Duration,
) -> AppResult<()> {
    let frame = sender.seal_frame(frame_type, plaintext)?;
    tokio::time::timeout(timeout, writer.write_all(&frame))
        .await
        .map_err(|_| AppError::Io("sync frame write timeout".to_owned()))??;
    tokio::time::timeout(timeout, writer.flush())
        .await
        .map_err(|_| AppError::Io("sync frame flush timeout".to_owned()))??;
    Ok(())
}

pub async fn write_encrypted_sync_frame(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
    frame_type: SyncFrameType,
    plaintext: &[u8],
) -> AppResult<()> {
    let frame = cipher.seal_frame(frame_type, plaintext)?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| AppError::Io("sync frame write timeout".to_owned()))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| AppError::Io("sync frame flush timeout".to_owned()))??;
    Ok(())
}

/// Progressively reads an AEAD frame in 64 KiB chunks into a `Zeroizing<Vec<u8>>` and decrypts
/// it in place so malicious oversized length prefixes cannot force a single upfront huge allocation.
async fn read_encrypted_frame_progressive<R: AsyncRead + Unpin>(
    reader: &mut R,
    receiver: &mut SyncChannelReceiver,
    max_body_bytes: usize,
    timeout: Duration,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    let mut len_prefix = [0u8; 4];
    tokio::time::timeout(timeout, reader.read_exact(&mut len_prefix))
        .await
        .map_err(|_| AppError::Io("frame header read timeout".to_owned()))??;

    let body_len = if max_body_bytes <= MAX_SIGNAL_FRAME_BYTES {
        read_signal_frame_body_len(len_prefix)?
    } else {
        let len = read_frame_body_len(len_prefix)?;
        if len > max_body_bytes {
            return Err(AppError::InvalidInput("frame exceeds limit".to_owned()));
        }
        len
    };

    let initial_cap = body_len.min(PROGRESSIVE_READ_CHUNK_BYTES);
    let mut body = Zeroizing::new(Vec::with_capacity(initial_cap));
    let mut remaining = body_len;
    while remaining > 0 {
        let chunk_len = remaining.min(PROGRESSIVE_READ_CHUNK_BYTES);
        let start = body.len();
        body.resize(start + chunk_len, 0);
        let slice = match body.get_mut(start..start + chunk_len) {
            Some(s) => s,
            None => return Err(AppError::Io("frame buffer error".to_owned())),
        };
        tokio::time::timeout(timeout, reader.read_exact(slice))
            .await
            .map_err(|_| AppError::Io("frame body read timeout".to_owned()))??;
        remaining -= chunk_len;
    }

    let frame_type = receiver.open_frame_in_place(&mut body)?;
    Ok((frame_type, body))
}

pub async fn read_encrypted_sync_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    receiver: &mut SyncChannelReceiver,
    timeout: Duration,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    read_encrypted_frame_progressive(reader, receiver, MAX_SIGNAL_FRAME_BYTES, timeout).await
}

async fn read_encrypted_sync_frame_in_place(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
    max_body_bytes: usize,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    let mut len_prefix = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut len_prefix))
        .await
        .map_err(|_| AppError::Io("frame header read timeout".to_owned()))??;
    let body_len = if max_body_bytes <= MAX_SIGNAL_FRAME_BYTES {
        read_signal_frame_body_len(len_prefix)?
    } else {
        let len = read_frame_body_len(len_prefix)?;
        if len > max_body_bytes {
            return Err(AppError::InvalidInput("frame exceeds limit".to_owned()));
        }
        len
    };

    let mut body = Zeroizing::new(Vec::with_capacity(body_len.min(PROGRESSIVE_READ_CHUNK_BYTES)));
    let mut remaining = body_len;
    while remaining > 0 {
        let chunk_len = remaining.min(PROGRESSIVE_READ_CHUNK_BYTES);
        let start = body.len();
        body.resize(start + chunk_len, 0);
        let slice = match body.get_mut(start..start + chunk_len) {
            Some(s) => s,
            None => return Err(AppError::Io("frame buffer error".to_owned())),
        };
        tokio::time::timeout(IO_TIMEOUT, stream.read_exact(slice))
            .await
            .map_err(|_| AppError::Io("frame body read timeout".to_owned()))??;
        remaining -= chunk_len;
    }

    let frame_type = cipher.open_frame_in_place(&mut body)?;
    Ok((frame_type, body))
}

#[cfg(test)]
pub async fn read_encrypted_sync_frame(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    read_encrypted_sync_frame_in_place(stream, cipher, MAX_SYNC_FRAME_BYTES).await
}

fn parse_handshake_json<T: DeserializeOwned>(body: &[u8]) -> AppResult<T> {
    Ok(serde_json::from_slice(body)?)
}

async fn handle_pair_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let init: PairInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(_) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL").await;
            return;
        }
    };

    let (server_device_id, server_device_name) = {
        let res = backend
            .settings
            .lock()
            .map(|s| {
                (
                    s.device_id.clone(),
                    sanitize_sync_device_name(&s.sync_device_name),
                )
            })
            .map_err(|_| "INTERNAL_ERROR");
        match res {
            Ok(v) => v,
            Err(code) => {
                send_handshake_error(&mut stream, code).await;
                return;
            }
        }
    };

    // Validate + consume single-use pairing session atomically while enforcing `active_pairing -> unlocked`.
    let consumed = {
        match backend.active_pairing.lock() {
            Err(_) => Err(("INTERNAL_ERROR", false)),
            Ok(mut pairing_guard) => {
                if !backend.is_unlocked().unwrap_or(false) {
                    let _ = pairing_guard.take();
                    Err(("PAIRING_INACTIVE", true))
                } else {
                    match pairing_guard.as_mut() {
                        None => Err(("PAIRING_INACTIVE", false)),
                        Some(active) => {
                            let now = now_unix();
                            match server_handle_pair_init(
                                &init,
                                &active.pair_token,
                                active.expires_at_unix,
                                &server_device_id,
                                &server_device_name,
                                now,
                            ) {
                                Ok((resp, cred)) => {
                                    let session_id = active.session_id.clone();
                                    let _ = pairing_guard.take();
                                    Ok((session_id, resp, cred, now))
                                }
                                Err(err) => {
                                    let code = map_core_error_code(&err);
                                    if matches!(err, CoreError::PairingExpired) {
                                        let _ = pairing_guard.take();
                                        Err((code, true))
                                    } else {
                                        active.failed_attempts =
                                            active.failed_attempts.saturating_add(1);
                                        if active.failed_attempts >= MAX_PAIRING_FAILED_ATTEMPTS {
                                            let _ = pairing_guard.take();
                                            Err((code, true))
                                        } else {
                                            Err((code, false))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };

    let (session_id, resp, cred, now) = match consumed {
        Ok(v) => v,
        Err((code, session_terminated)) => {
            send_handshake_error(&mut stream, code).await;
            if session_terminated {
                sink.emit_sync_status_changed();
            }
            return;
        }
    };

    let peer_record = TrustedPeerRecord {
        peer_device_id: cred.peer_device_id.clone(),
        peer_device_name: cred.peer_device_name.clone(),
        link_key: Zeroizing::new(*cred.link_key),
        paired_at_unix: now,
        last_synced_at_unix: None,
    };

    let backend_io = backend.clone();
    let rec_for_persist = peer_record.clone();
    let persist_res = tokio::task::spawn_blocking(
        move || -> AppResult<(bool, Option<TrustedPeerRecord>)> {
            let _io_guard = backend_io.lock_io();
            let existing = sync_peers::load_peers(&backend_io.data_dir)?;
            let previous_peer =
                sync_peers::find_peer_by_id(&existing, &rec_for_persist.peer_device_id).cloned();
            let (repaired, _peers) =
                sync_peers::upsert_peer(&backend_io.data_dir, rec_for_persist)?;
            Ok((repaired, previous_peer))
        },
    )
    .await;

    let (repaired, previous_peer) = match persist_res {
        Ok(Ok(v)) => v,
        Ok(Err(AppError::InvalidInput(_))) => {
            send_handshake_error(&mut stream, "PEER_LIMIT_REACHED").await;
            sink.emit_sync_status_changed();
            return;
        }
        _ => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR").await;
            sink.emit_sync_status_changed();
            return;
        }
    };

    let new_epoch = backend.next_peer_epoch.fetch_add(1, Ordering::SeqCst);
    {
        let mut cache = match backend.trusted_peers_cache.write() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        cache.upsert(peer_record.clone(), new_epoch);
    }

    if write_handshake_frame_with_timeout(
        &mut stream,
        MSG_PAIR_RESPONSE,
        &resp,
        PAIR_RESPONSE_WRITE_TIMEOUT,
    )
    .await
    .is_err()
    {
        // Roll back persisted peer & cache so failed response delivery never leaves a phantom paired device.
        let backend_rb = backend.clone();
        let peer_id_rb = cred.peer_device_id.clone();
        let prev_rb = previous_peer.clone();
        let _ = tokio::task::spawn_blocking(move || -> AppResult<()> {
            let _io_guard = backend_rb.lock_io();
            if let Some(prev) = prev_rb {
                let _ = sync_peers::upsert_peer(&backend_rb.data_dir, prev)?;
            } else {
                let _ = sync_peers::remove_peer(&backend_rb.data_dir, &peer_id_rb)?;
            }
            Ok(())
        })
        .await;
        {
            let mut cache = match backend.trusted_peers_cache.write() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            if let Some(prev) = previous_peer {
                let rb_epoch = backend.next_peer_epoch.fetch_add(1, Ordering::SeqCst);
                cache.upsert(prev, rb_epoch);
            } else {
                let _ = cache.remove(&cred.peer_device_id);
            }
        }
        sink.emit_sync_status_changed();
        return;
    }

    if repaired {
        cancel_active_syncs_for_peer(&backend, &cred.peer_device_id).await;
        disconnect_online_peer(&backend, Some(&*sink), &cred.peer_device_id).await;
    }

    sink.emit_peer_paired(SyncPeerPairedEvent {
        session_id,
        peer_device_id: cred.peer_device_id.clone(),
        peer_device_name: cred.peer_device_name.clone(),
        repaired,
    });
    sink.emit_sync_status_changed();
}

/// Verifies HMAC authenticity BEFORE checking replay, clock skew, or vault lock state so
/// unauthenticated callers cannot probe lock status or system clock state.
fn authenticate_channel_init_no_oracle(
    backend: &SyncBackendHandle,
    kind: u8,
    init: &SyncInitMessage,
    peer_key: &[u8; SYNC_KEY_LEN],
    server_device_id: &str,
) -> std::result::Result<(SyncAcceptMessage, SyncChannelCipher), &'static str> {
    let now = now_unix();
    let probe = if kind == MSG_SIGNAL_INIT {
        server_accept_signal(init, peer_key, server_device_id, init.sent_at_unix, u64::MAX)
    } else {
        server_accept_sync(init, peer_key, server_device_id, init.sent_at_unix, u64::MAX)
    };
    if probe.is_err() {
        return Err("AUTH_FAILED");
    }

    // Check 20s replay cache AFTER HMAC passes so attackers cannot pollute the cache.
    let fresh = {
        let mut cache = match backend.replay_cache.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        cache.check_and_insert(
            kind,
            &init.client_device_id,
            &init.client_nonce_b64,
            Instant::now(),
        )
    };
    if !fresh {
        return Err("AUTH_FAILED");
    }

    if check_clock_skew(now, init.sent_at_unix, DEFAULT_MAX_CLOCK_SKEW_SECS).is_err() {
        return Err("CLOCK_SKEW_EXCEEDED");
    }

    if kind == MSG_SYNC_INIT {
        match backend.is_unlocked() {
            Ok(true) => {}
            Ok(false) => return Err("VAULT_LOCKED"),
            Err(_) => return Err("INTERNAL_ERROR"),
        }
    }

    let real_accept = if kind == MSG_SIGNAL_INIT {
        server_accept_signal(init, peer_key, server_device_id, now, DEFAULT_MAX_CLOCK_SKEW_SECS)
    } else {
        server_accept_sync(init, peer_key, server_device_id, now, DEFAULT_MAX_CLOCK_SKEW_SECS)
    };
    real_accept.map_err(|err| map_core_error_code(&err))
}

async fn wait_either_cancelled(
    cancel_rx: &mut watch::Receiver<bool>,
    server_stop_rx: &mut watch::Receiver<bool>,
) {
    if *cancel_rx.borrow() || *server_stop_rx.borrow() {
        return;
    }
    let _ = race_biased(cancel_rx.changed(), server_stop_rx.changed()).await;
}

async fn handle_sync_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
    active_sync_semaphore: Arc<Semaphore>,
    mut server_stop_rx: watch::Receiver<bool>,
    handshake_guards: HandshakeGuards,
) {
    let init: SyncInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(_) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL").await;
            return;
        }
    };

    let server_device_id = {
        let res = backend
            .settings
            .lock()
            .map(|s| s.device_id.clone())
            .map_err(|_| "INTERNAL_ERROR");
        match res {
            Ok(id) => id,
            Err(code) => {
                send_handshake_error(&mut stream, code).await;
                return;
            }
        }
    };

    let cached_peer = match lookup_cached_peer(&backend, &init.client_device_id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            send_handshake_error(&mut stream, "AUTH_FAILED").await;
            return;
        }
        Err(_) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR").await;
            return;
        }
    };

    let (accept_msg, mut cipher) = match authenticate_channel_init_no_oracle(
        &backend,
        MSG_SYNC_INIT,
        &init,
        &cached_peer.record.link_key,
        &server_device_id,
    ) {
        Ok(pair) => pair,
        Err(code) => {
            send_handshake_error(&mut stream, code).await;
            return;
        }
    };

    let Ok(_sync_permit) = active_sync_semaphore.try_acquire_owned() else {
        send_handshake_error(&mut stream, "INTERNAL_ERROR").await;
        return;
    };

    // Handshake authenticated and active sync slot acquired; release handshake slot immediately.
    drop(handshake_guards);

    let peer_id = cached_peer.record.peer_device_id.clone();
    let peer_name = cached_peer.record.peer_device_name.clone();
    let peer_epoch = cached_peer.epoch;
    let peer_key = Zeroizing::new(*cached_peer.record.link_key);

    let sync_session_id = backend.next_sync_session_id.fetch_add(1, Ordering::SeqCst);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    {
        let mut cancels = backend.active_sync_cancels.lock().await;
        if *server_stop_rx.borrow() {
            return;
        }
        cancels
            .entry(peer_id.clone())
            .or_default()
            .push((sync_session_id, cancel_tx));
    }
    let _cancel_guard = ActiveSyncCancelGuard {
        map: Arc::clone(&backend.active_sync_cancels),
        peer_id: peer_id.clone(),
        session_id: sync_session_id,
    };

    let _ = tokio::time::timeout(SYNC_SESSION_WALL_TIMEOUT, async {
        if write_handshake_frame(&mut stream, MSG_SYNC_ACCEPT, &accept_msg)
            .await
            .is_err()
        {
            return;
        }

        let (frame_type, client_plain) = match race_biased(
            wait_either_cancelled(&mut cancel_rx, &mut server_stop_rx),
            read_encrypted_sync_frame_in_place(&mut stream, &mut cipher, MAX_SYNC_FRAME_BYTES),
        )
        .await
        {
            Race2::First(()) => {
                send_encrypted_sync_error(&mut stream, &mut cipher, "REVOKED").await;
                return;
            }
            Race2::Second(Ok(v)) => v,
            Race2::Second(Err(_)) => {
                send_encrypted_sync_error(&mut stream, &mut cipher, "SYNC_FRAME_ERROR").await;
                return;
            }
        };

        if frame_type != SyncFrameType::SnapshotEnvelope {
            send_encrypted_sync_error(&mut stream, &mut cipher, "INVALID_FRAME").await;
            return;
        }

        let remote_envelope = match SyncSnapshotEnvelope::decode_and_validate(&client_plain) {
            Ok(env) => env,
            Err(err) => {
                send_encrypted_sync_error(&mut stream, &mut cipher, map_core_error_code(&err)).await;
                return;
            }
        };
        drop(client_plain);

        let merge_now = now_unix();
        if let Err(err) = remote_envelope.validate_for_merge(merge_now) {
            send_encrypted_sync_error(&mut stream, &mut cipher, map_core_error_code(&err)).await;
            return;
        }
        if remote_envelope.device_id != peer_id {
            send_encrypted_sync_error(&mut stream, &mut cipher, "AUTH_FAILED").await;
            return;
        }

        let backend_merge = backend.clone();
        let peer_id_merge = peer_id.clone();
        let peer_key_merge = Zeroizing::new(*peer_key);
        let cancel_rx_merge = cancel_rx.clone();
        let stop_rx_merge = server_stop_rx.clone();
        let merge_result = tokio::task::spawn_blocking(
            move || -> std::result::Result<(foliokey_core::SyncMergeReport, Zeroizing<Vec<u8>>), &'static str> {
                let _io_guard = backend_merge.lock_io();

                // Re-verify trust, epoch, and server liveness inside `io_mutex` before mutating.
                if *cancel_rx_merge.borrow()
                    || *stop_rx_merge.borrow()
                    || !verify_peer_still_trusted(
                        &backend_merge,
                        &peer_id_merge,
                        peer_epoch,
                        &peer_key_merge,
                    )
                {
                    return Err("REVOKED");
                }

                // Perform CoW merge off the `unlocked` lock so failed persistence never mutates memory.
                let (mut tx_session, km) = {
                    let guard = backend_merge
                        .unlocked
                        .lock()
                        .map_err(|_| "INTERNAL_ERROR")?;
                    let vault = guard.as_ref().ok_or("VAULT_LOCKED")?;
                    (vault.session.clone_for_tx(), vault.key_material.clone())
                };

                let report = tx_session.apply_remote_sync(
                    remote_envelope.db(),
                    remote_envelope.meta(),
                    merge_now,
                );
                let converged = tx_session
                    .export_sync_envelope(&server_device_id, merge_now)
                    .map_err(|_| "INTERNAL_ERROR")?;
                let response_bytes = converged
                    .encode_zeroizing()
                    .map_err(|_| "INTERNAL_ERROR")?;

                let vault_bytes = if tx_session.is_vault_dirty() {
                    Some(
                        encrypt_aegis_vault_with_key_material(tx_session.db(), &km)
                            .map_err(|_| "INTERNAL_ERROR")?,
                    )
                } else {
                    None
                };
                let meta_bytes = if tx_session.is_meta_dirty() {
                    Some(
                        encrypt_sync_meta(tx_session.sync_meta(), km.master_key())
                            .map_err(|_| "INTERNAL_ERROR")?,
                    )
                } else {
                    None
                };

                let has_entry_order = tx_session.sync_meta().entry_order.is_some();
                let synced_entry_order = tx_session.get_entry_order();
                let has_folder_orders = !tx_session.sync_meta().folder_orders.is_empty();
                let synced_folder_orders = tx_session.get_folder_orders();

                if vault_bytes.is_some() || meta_bytes.is_some() {
                    if *cancel_rx_merge.borrow()
                        || *stop_rx_merge.borrow()
                        || !verify_peer_still_trusted(
                            &backend_merge,
                            &peer_id_merge,
                            peer_epoch,
                            &peer_key_merge,
                        )
                    {
                        return Err("REVOKED");
                    }
                    if !backend_merge.is_unlocked().map_err(|_| "INTERNAL_ERROR")? {
                        return Err("VAULT_LOCKED");
                    }

                    commit_vault_and_meta_atomically(
                        &backend_merge.data_dir,
                        vault_bytes.as_deref().map(Vec::as_slice),
                        meta_bytes.as_deref(),
                        vault_bytes.is_some(),
                    )
                    .map_err(|_| "INTERNAL_ERROR")?;

                    if vault_bytes.is_some() {
                        tx_session.mark_vault_saved();
                    }
                    if meta_bytes.is_some() {
                        tx_session.mark_meta_saved();
                    }

                    let mut guard = backend_merge
                        .unlocked
                        .lock()
                        .map_err(|_| "INTERNAL_ERROR")?;
                    if let Some(vault) = guard.as_mut() {
                        vault.session = tx_session;
                    } else {
                        return Err("VAULT_LOCKED");
                    }
                }

                let local_changed = !report.entries_added.is_empty()
                    || !report.entries_updated.is_empty()
                    || !report.entries_deleted.is_empty()
                    || !report.groups_added.is_empty()
                    || !report.groups_updated.is_empty()
                    || !report.groups_deleted.is_empty()
                    || !report.conflict_copy_uuids.is_empty()
                    || report.order_changed;

                if local_changed {
                    let settings_snap = backend_merge.settings.lock().ok().and_then(|mut settings| {
                        let mut dirty = false;
                        if (has_entry_order
                            || report.order_changed
                            || !report.entries_deleted.is_empty())
                            && settings.entry_order != synced_entry_order
                        {
                            settings.entry_order = synced_entry_order;
                            dirty = true;
                        }
                        if (has_folder_orders
                            || report.order_changed
                            || !report.groups_deleted.is_empty())
                            && settings.folder_order != synced_folder_orders
                        {
                            settings.folder_order = synced_folder_orders;
                            dirty = true;
                        }
                        if dirty {
                            Some(settings.clone())
                        } else {
                            None
                        }
                    });
                    if let Some(snap) = settings_snap {
                        if let Err(err) = crate::storage::save_settings(&backend_merge.data_dir, &snap)
                        {
                            eprintln!(
                                "FolioKey warning: failed to mirror synced order into settings.json: {}",
                                crate::sanitize_crash_text(&err.to_string())
                            );
                        }
                    }
                }

                // Intentionally do NOT call `touch_activity()` so passive remote sync cannot
                // defeat the desktop inactivity auto-lock timer.
                Ok((report, response_bytes))
            },
        )
        .await;

        let (report, response_bytes) = match merge_result {
            Ok(Ok(v)) => v,
            Ok(Err(code)) => {
                send_encrypted_sync_error(&mut stream, &mut cipher, code).await;
                return;
            }
            Err(_) => {
                send_encrypted_sync_error(&mut stream, &mut cipher, "INTERNAL_ERROR").await;
                return;
            }
        };

        let mut synced_at = merge_now;
        let send_ok = write_encrypted_sync_frame(
            &mut stream,
            &mut cipher,
            SyncFrameType::SnapshotEnvelope,
            &response_bytes,
        )
        .await
        .is_ok();
        drop(response_bytes);

        let mut ack_ok = false;
        if send_ok {
            if let Ok((SyncFrameType::SyncAck, ack_plain)) =
                read_encrypted_sync_frame_in_place(&mut stream, &mut cipher, MAX_SIGNAL_FRAME_BYTES)
                    .await
            {
                if let Ok(ack) = serde_json::from_slice::<SyncAckPayload>(&ack_plain) {
                    ack_ok = ack.ok && ack.protocol_version == SYNC_PROTOCOL_VERSION;
                }
            }
        }

        if ack_ok {
            synced_at = now_unix();
            let peer_id_for_ts = peer_id.clone();
            let peer_key_for_ts = Zeroizing::new(*peer_key);
            let backend_ts = backend.clone();
            let _ = tokio::task::spawn_blocking(move || -> AppResult<()> {
                let _io_guard = backend_ts.lock_io();
                if verify_peer_still_trusted(&backend_ts, &peer_id_for_ts, peer_epoch, &peer_key_for_ts)
                {
                    let _ = sync_peers::update_last_synced(
                        &backend_ts.data_dir,
                        &peer_id_for_ts,
                        synced_at,
                    )?;
                }
                Ok(())
            })
            .await;

            {
                let mut rt = backend.sync_runtime.lock().await;
                rt.last_sync_at_unix = Some(synced_at);
                rt.last_sync_peer_name = Some(peer_name.clone());
            }
        }

        let entries_updated_count = report.entries_updated.len();
        let entries_deleted_count = report.entries_deleted.len();
        sink.emit_vault_synced(VaultSyncedEvent {
            peer_device_id: peer_id.clone(),
            peer_device_name: peer_name.clone(),
            synced_at_unix: synced_at,
            entries_added: report.entries_added.len(),
            entries_updated: entries_updated_count,
            entries_deleted: entries_deleted_count,
            entries_updated_uuids: report.entries_updated,
            entries_deleted_uuids: report.entries_deleted,
            groups_added: report.groups_added.len(),
            groups_updated: report.groups_updated.len(),
            groups_deleted: report.groups_deleted.len(),
            conflict_copies: report.conflict_copy_uuids.len(),
        });
        sink.emit_sync_status_changed();
    })
    .await;
}

async fn handle_signal_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    server_stop_rx: watch::Receiver<bool>,
    handshake_permit: OwnedSemaphorePermit,
    ip_guard: PerIpHandshakeGuard,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let init: SyncInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(_) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL").await;
            return;
        }
    };

    let server_device_id = {
        let res = backend
            .settings
            .lock()
            .map(|s| s.device_id.clone())
            .map_err(|_| "INTERNAL_ERROR");
        match res {
            Ok(id) => id,
            Err(code) => {
                send_handshake_error(&mut stream, code).await;
                return;
            }
        }
    };

    let cached_peer = match lookup_cached_peer(&backend, &init.client_device_id).await {
        Ok(Some(p)) => p,
        Ok(None) => {
            send_handshake_error(&mut stream, "AUTH_FAILED").await;
            return;
        }
        Err(_) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR").await;
            return;
        }
    };

    let (accept_msg, cipher) = match authenticate_channel_init_no_oracle(
        &backend,
        MSG_SIGNAL_INIT,
        &init,
        &cached_peer.record.link_key,
        &server_device_id,
    ) {
        Ok(pair) => pair,
        Err(code) => {
            send_handshake_error(&mut stream, code).await;
            return;
        }
    };

    if write_handshake_frame(&mut stream, MSG_SIGNAL_ACCEPT, &accept_msg)
        .await
        .is_err()
    {
        return;
    }

    let peer_device_id = cached_peer.record.peer_device_id.clone();
    let peer_epoch = cached_peer.epoch;
    let peer_key = Zeroizing::new(*cached_peer.record.link_key);

    // Re-verify trust & epoch before inserting into online_peers (blocks TOCTOU revocation race).
    if !verify_peer_still_trusted(&backend, &peer_device_id, peer_epoch, &peer_key) {
        return;
    }

    let my_conn_id = backend.next_signal_conn_id.fetch_add(1, Ordering::SeqCst);
    let (tx, mut rx) = mpsc::channel::<SignalOutbound>(SIGNAL_OUTBOUND_QUEUE_CAP);
    let (cancel_tx, mut cancel_rx_writer) = watch::channel(false);
    let mut cancel_rx_reader = cancel_rx_writer.clone();
    let mut stop_rx_writer = server_stop_rx.clone();
    let mut stop_rx_reader = server_stop_rx;

    let prev_peer = {
        let mut peers = backend.online_peers.lock().await;
        if *stop_rx_reader.borrow()
            || !verify_peer_still_trusted(&backend, &peer_device_id, peer_epoch, &peer_key)
        {
            return;
        }
        peers.insert(
            peer_device_id.clone(),
            ActiveSignalPeer {
                conn_id: my_conn_id,
                tx: tx.clone(),
                cancel: cancel_tx.clone(),
            },
        )
    };
    if let Some(prev) = prev_peer {
        let _ = prev.cancel.send(true);
    }

    // Release handshake permits before entering long keepalive loop.
    drop(handshake_permit);
    drop(ip_guard);
    sink.emit_peer_presence_changed();

    let (mut read_half, mut write_half) = stream.into_split();
    let (mut cipher_tx, mut cipher_rx) = cipher.into_split();
    let (writer_done_tx, writer_done_rx) = oneshot::channel::<()>();

    let mut writer_handle = tokio::spawn(async move {
        loop {
            match race_biased(
                wait_either_cancelled(&mut cancel_rx_writer, &mut stop_rx_writer),
                rx.recv(),
            )
            .await
            {
                Race2::First(()) => {
                    let _ = write_encrypted_sync_frame_with_sender(
                        &mut write_half,
                        &mut cipher_tx,
                        SyncFrameType::Bye,
                        &[],
                        SIGNAL_BYE_TIMEOUT,
                    )
                    .await;
                    break;
                }
                Race2::Second(Some(SignalOutbound::Pong)) => {
                    if write_encrypted_sync_frame_with_sender(
                        &mut write_half,
                        &mut cipher_tx,
                        SyncFrameType::Pong,
                        &[],
                        SIGNAL_WRITE_TIMEOUT,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                Race2::Second(Some(SignalOutbound::SyncTrigger(payload))) => {
                    let Ok(bytes) = serde_json::to_vec(&payload) else {
                        break;
                    };
                    if write_encrypted_sync_frame_with_sender(
                        &mut write_half,
                        &mut cipher_tx,
                        SyncFrameType::SyncTrigger,
                        &bytes,
                        SIGNAL_WRITE_TIMEOUT,
                    )
                    .await
                    .is_err()
                    {
                        break;
                    }
                }
                Race2::Second(None) => break,
            }
        }
        let _ = write_half.shutdown().await;
        let _ = writer_done_tx.send(());
    });

    {
        let mut writer_done_rx = std::pin::pin!(writer_done_rx);
        loop {
            match race3_biased(
                wait_either_cancelled(&mut cancel_rx_reader, &mut stop_rx_reader),
                &mut writer_done_rx,
                read_encrypted_sync_frame_with_timeout(
                    &mut read_half,
                    &mut cipher_rx,
                    SIGNAL_IDLE_TIMEOUT,
                ),
            )
            .await
            {
                Race3::First(()) | Race3::Second(_) => break,
                Race3::Third(outcome) => match outcome {
                    Ok((SyncFrameType::Ping, _)) => {
                        if tx.try_send(SignalOutbound::Pong).is_err() {
                            break;
                        }
                    }
                    Ok((SyncFrameType::Pong, _)) => {}
                    Ok((SyncFrameType::Bye, _)) => break,
                    Ok(_) | Err(_) => break,
                },
            }
        }
    }

    let _ = cancel_tx.send(true);
    if tokio::time::timeout(Duration::from_millis(500), &mut writer_handle)
        .await
        .is_err()
    {
        writer_handle.abort();
        let _ = writer_handle.await;
    }

    // CAS cleanup: only remove this entry if it still belongs to `my_conn_id`.
    let removed = {
        let mut peers = backend.online_peers.lock().await;
        if peers
            .get(&peer_device_id)
            .is_some_and(|entry| entry.conn_id == my_conn_id)
        {
            peers.remove(&peer_device_id);
            true
        } else {
            false
        }
    };
    if removed {
        sink.emit_peer_presence_changed();
    }
}

enum Race2<A, B> {
    First(A),
    Second(B),
}

async fn race_biased<FA, FB>(a: FA, b: FB) -> Race2<FA::Output, FB::Output>
where
    FA: std::future::Future,
    FB: std::future::Future,
{
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(v) = a.as_mut().poll(cx) {
            return std::task::Poll::Ready(Race2::First(v));
        }
        if let std::task::Poll::Ready(v) = b.as_mut().poll(cx) {
            return std::task::Poll::Ready(Race2::Second(v));
        }
        std::task::Poll::Pending
    })
    .await
}

enum Race3<A, B, C> {
    First(A),
    Second(B),
    Third(C),
}

async fn race3_biased<FA, FB, FC>(a: FA, b: FB, c: FC) -> Race3<FA::Output, FB::Output, FC::Output>
where
    FA: std::future::Future,
    FB: std::future::Future,
    FC: std::future::Future,
{
    let mut a = std::pin::pin!(a);
    let mut b = std::pin::pin!(b);
    let mut c = std::pin::pin!(c);
    std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(v) = a.as_mut().poll(cx) {
            return std::task::Poll::Ready(Race3::First(v));
        }
        if let std::task::Poll::Ready(v) = b.as_mut().poll(cx) {
            return std::task::Poll::Ready(Race3::Second(v));
        }
        if let std::task::Poll::Ready(v) = c.as_mut().poll(cx) {
            return std::task::Poll::Ready(Race3::Third(v));
        }
        std::task::Poll::Pending
    })
    .await
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    handshake_permit: OwnedSemaphorePermit,
    ip_guard: PerIpHandshakeGuard,
    active_sync_semaphore: Arc<Semaphore>,
    server_stop_rx: watch::Receiver<bool>,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let (kind, body) = match read_handshake_frame_with_timeout(&mut stream, HANDSHAKE_WALL_TIMEOUT).await
    {
        Ok(v) => v,
        Err(_) => {
            send_handshake_error(&mut stream, "INVALID_HANDSHAKE").await;
            return;
        }
    };

    match kind {
        MSG_PAIR_INIT => {
            let _ = tokio::time::timeout(
                PAIR_SESSION_WALL_TIMEOUT,
                handle_pair_init_connection(stream, body, backend, sink),
            )
            .await;
            drop(handshake_permit);
            drop(ip_guard);
        }
        MSG_SYNC_INIT => {
            handle_sync_init_connection(
                stream,
                body,
                backend,
                sink,
                active_sync_semaphore,
                server_stop_rx,
                HandshakeGuards {
                    _permit: handshake_permit,
                    _ip_guard: ip_guard,
                },
            )
            .await;
        }
        MSG_SIGNAL_INIT => {
            handle_signal_init_connection(
                stream,
                body,
                server_stop_rx,
                handshake_permit,
                ip_guard,
                backend,
                sink,
            )
            .await;
        }
        _ => {
            send_handshake_error(&mut stream, "UNEXPECTED_MESSAGE").await;
        }
    }
}

pub async fn get_sync_status(backend: &SyncBackendHandle) -> AppResult<SyncStatusDto> {
    let (device_id, live_device_name) = {
        let settings = backend
            .settings
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        (
            settings.device_id.clone(),
            sanitize_sync_device_name(&settings.sync_device_name),
        )
    };

    let rt_snap = {
        let rt = backend.sync_runtime.lock().await;
        (
            rt.running,
            rt.bound_port,
            rt.started_configured_port,
            rt.started_device_name.clone(),
            rt.hosts.clone(),
            rt.mdns_active,
            rt.mdns_warning.clone(),
            rt.last_sync_at_unix,
            rt.last_sync_peer_name.clone(),
        )
    };

    let (pairing_active, pairing_expires_at_unix) = {
        let mut pairing_guard = backend
            .active_pairing
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        if let Some(active) = pairing_guard.as_ref() {
            if now_unix() >= active.expires_at_unix {
                let _ = pairing_guard.take();
                (false, None)
            } else {
                (true, Some(active.expires_at_unix))
            }
        } else {
            (false, None)
        }
    };

    let _ = ensure_peer_cache_loaded(backend).await;
    let trusted_peer_count = match backend.trusted_peers_cache.read() {
        Ok(g) => g.len(),
        Err(p) => p.into_inner().len(),
    };

    let running = rt_snap.0;
    let device_name = if running {
        rt_snap.3.unwrap_or(live_device_name)
    } else {
        live_device_name
    };
    let configured_port = if running { rt_snap.2 } else { None };

    Ok(SyncStatusDto {
        running,
        port: rt_snap.1,
        configured_port,
        hosts: rt_snap.4,
        device_id,
        device_name,
        mdns_active: rt_snap.5,
        mdns_warning: rt_snap.6,
        pairing_active,
        pairing_expires_at_unix,
        trusted_peer_count,
        last_sync_at_unix: rt_snap.7,
        last_sync_peer_name: rt_snap.8,
    })
}

pub async fn start_sync_server_with_options(
    backend: &SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
    bind_addr_override: Option<SocketAddr>,
    enable_mdns: bool,
) -> AppResult<SyncStatusDto> {
    let _lifecycle_guard = backend.sync_lifecycle_mutex.lock().await;
    {
        let rt = backend.sync_runtime.lock().await;
        if rt.running {
            drop(rt);
            drop(_lifecycle_guard);
            return get_sync_status(backend).await;
        }
    }

    ensure_peer_cache_loaded(backend).await?;

    let (device_id, device_name, configured_port) = {
        let settings = backend
            .settings
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let port = validate_sync_port(settings.sync_port)?;
        (
            settings.device_id.clone(),
            sanitize_sync_device_name(&settings.sync_device_name),
            port,
        )
    };

    let bind_addr =
        bind_addr_override.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], configured_port)));
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let port = local_addr.port();

    let hosts = if local_addr.ip().is_loopback() {
        vec![local_addr.ip().to_string()]
    } else {
        tokio::task::spawn_blocking(collect_lan_ipv4_hosts)
            .await
            .unwrap_or_default()
    };

    let (mdns_handle, mdns_active, mdns_warning) = if enable_mdns {
        let mdns_device_id = device_id.clone();
        let mdns_device_name = device_name.clone();
        let mdns_hosts = hosts.clone();
        match tokio::task::spawn_blocking(move || {
            start_mdns_advertisement(&mdns_device_id, &mdns_device_name, port, &mdns_hosts)
        })
        .await
        {
            Ok(Ok(handle)) => (Some(handle), true, None),
            Ok(Err(warn)) => (None, false, Some(warn)),
            Err(err) => (None, false, Some(format!("mDNS 启动任务异常: {err}"))),
        }
    } else {
        (None, false, None)
    };

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let (server_stop_tx, server_stop_rx) = watch::channel(false);
    let handshake_semaphore = Arc::new(Semaphore::new(MAX_HANDSHAKE_CONNS));
    let active_sync_semaphore = Arc::new(Semaphore::new(MAX_ACTIVE_SYNC_CONNS));
    let ip_limiter = PerIpHandshakeLimiter::default();
    let task_backend = backend.clone();
    let task_sink = Arc::clone(&sink);
    let accept_stop_rx = server_stop_rx;

    let accept_task = tokio::spawn(async move {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Poll;

        loop {
            let next_accept = std::future::poll_fn(|cx| {
                if Pin::new(&mut shutdown_rx).poll(cx).is_ready() || *accept_stop_rx.borrow() {
                    return Poll::Ready(None);
                }
                match listener.poll_accept(cx) {
                    Poll::Ready(res) => Poll::Ready(Some(res)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;

            match next_accept {
                None => break,
                Some(Ok((stream, peer_addr))) => {
                    // Drop non-loopback, non-RFC1918 connections silently with zero bytes written.
                    if !is_allowed_sync_peer_ip(peer_addr.ip()) {
                        drop(stream);
                        continue;
                    }
                    let Some(ip_guard) =
                        ip_limiter.try_acquire(peer_addr.ip(), MAX_HANDSHAKE_CONNS_PER_IP)
                    else {
                        drop(stream);
                        continue;
                    };
                    let Ok(permit) = Arc::clone(&handshake_semaphore).try_acquire_owned() else {
                        drop(ip_guard);
                        drop(stream);
                        continue;
                    };
                    let conn_backend = task_backend.clone();
                    let conn_sink = Arc::clone(&task_sink);
                    let sync_sem = Arc::clone(&active_sync_semaphore);
                    let conn_stop_rx = accept_stop_rx.clone();
                    tokio::spawn(async move {
                        handle_tcp_connection(
                            stream,
                            permit,
                            ip_guard,
                            sync_sem,
                            conn_stop_rx,
                            conn_backend,
                            conn_sink,
                        )
                        .await;
                    });
                }
                Some(Err(_)) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    });

    {
        let mut rt = backend.sync_runtime.lock().await;
        rt.running = true;
        rt.bound_port = Some(port);
        rt.started_configured_port = Some(configured_port);
        rt.started_device_name = Some(device_name);
        rt.hosts = hosts;
        rt.mdns_active = mdns_active;
        rt.mdns_warning = mdns_warning;
        rt.shutdown_tx = Some(shutdown_tx);
        rt.server_stop_tx = Some(server_stop_tx);
        rt.accept_task = Some(accept_task);
        rt.mdns = mdns_handle;
    }
    drop(_lifecycle_guard);

    sink.emit_sync_status_changed();
    get_sync_status(backend).await
}

pub async fn start_sync_server(
    backend: &SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) -> AppResult<SyncStatusDto> {
    start_sync_server_with_options(backend, sink, None, true).await
}

pub async fn online_peer_ids(backend: &SyncBackendHandle) -> HashSet<String> {
    let peers = backend.online_peers.lock().await;
    peers.keys().cloned().collect()
}

pub async fn disconnect_online_peer(
    backend: &SyncBackendHandle,
    sink: Option<&dyn SyncEventSink>,
    peer_device_id: &str,
) {
    let removed = {
        let mut peers = backend.online_peers.lock().await;
        peers.remove(peer_device_id)
    };
    if let Some(peer) = removed {
        let _ = peer.cancel.send(true);
        if let Some(s) = sink {
            s.emit_peer_presence_changed();
        }
    }
}

pub async fn disconnect_all_online_peers(backend: &SyncBackendHandle) -> bool {
    let drained: Vec<ActiveSignalPeer> = {
        let mut peers = backend.online_peers.lock().await;
        peers.drain().map(|(_, v)| v).collect()
    };
    let had_any = !drained.is_empty();
    for peer in drained {
        let _ = peer.cancel.send(true);
    }
    had_any
}

pub async fn trigger_peer_sync(backend: &SyncBackendHandle, peer_device_id: &str) -> AppResult<()> {
    if !backend.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }
    let tx = {
        let peers = backend.online_peers.lock().await;
        peers.get(peer_device_id).map(|p| p.tx.clone())
    };
    let Some(tx) = tx else {
        return Err(AppError::InvalidInput(
            "设备当前不在线，请在手机上打开并解锁 FolioKey 后重试".to_owned(),
        ));
    };

    let payload = SyncTriggerPayload {
        trigger_id: uuid::Uuid::new_v4().to_string(),
        reason: "manual".to_owned(),
        triggered_at_unix: now_unix(),
    };

    match tx.try_send(SignalOutbound::SyncTrigger(payload)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(AppError::InvalidInput(
            "设备当前不在线，请在手机上打开并解锁 FolioKey 后重试".to_owned(),
        )),
        Err(mpsc::error::TrySendError::Full(_)) => Err(AppError::Io(
            "同步指令发送队列繁忙，请稍后重试".to_owned(),
        )),
    }
}

pub fn schedule_vault_changed_notify(backend: SyncBackendHandle) {
    let my_seq = backend
        .change_notify_seq
        .fetch_add(1, Ordering::SeqCst)
        .saturating_add(1);
    let fut = async move {
        tokio::time::sleep(VAULT_CHANGE_DEBOUNCE).await;
        if backend.change_notify_seq.load(Ordering::SeqCst) != my_seq {
            return;
        }
        if !backend.is_unlocked().unwrap_or(false) {
            return;
        }
        let targets: Vec<mpsc::Sender<SignalOutbound>> = {
            let peers = backend.online_peers.lock().await;
            peers.values().map(|p| p.tx.clone()).collect()
        };
        if targets.is_empty() {
            return;
        }
        let payload = SyncTriggerPayload {
            trigger_id: uuid::Uuid::new_v4().to_string(),
            reason: "vault_changed".to_owned(),
            triggered_at_unix: now_unix(),
        };
        for tx in targets {
            let _ = tx.try_send(SignalOutbound::SyncTrigger(payload.clone()));
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut);
    } else {
        drop(tauri::async_runtime::spawn(fut));
    }
}

async fn stop_sync_server_inner(backend: &SyncBackendHandle) -> bool {
    let _lifecycle_guard = backend.sync_lifecycle_mutex.lock().await;
    // Broadcast server stop FIRST so concurrent in-flight handshakes cannot register zombie peers.
    let (shutdown_tx, server_stop_tx, accept_task, mdns_handle) = {
        let mut rt = backend.sync_runtime.lock().await;
        rt.running = false;
        rt.bound_port = None;
        rt.started_configured_port = None;
        rt.started_device_name = None;
        rt.hosts.clear();
        rt.mdns_active = false;
        rt.mdns_warning = None;
        (
            rt.shutdown_tx.take(),
            rt.server_stop_tx.take(),
            rt.accept_task.take(),
            rt.mdns.take(),
        )
    };
    if let Some(stop_tx) = server_stop_tx {
        let _ = stop_tx.send(true);
    }
    if let Some(tx) = shutdown_tx {
        let _ = tx.send(());
    }

    if let Ok(mut pairing_guard) = backend.active_pairing.lock() {
        let _ = pairing_guard.take();
    }
    let all_syncs: Vec<watch::Sender<bool>> = {
        let mut guard = backend.active_sync_cancels.lock().await;
        guard
            .drain()
            .flat_map(|(_, list)| list.into_iter().map(|(_, tx)| tx))
            .collect()
    };
    for tx in all_syncs {
        let _ = tx.send(true);
    }
    let had_online = disconnect_all_online_peers(backend).await;

    if let Some(mut handle) = accept_task {
        if tokio::time::timeout(Duration::from_secs(2), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
    if let Some(mdns) = mdns_handle {
        let _ = tokio::task::spawn_blocking(move || stop_mdns_advertisement(mdns)).await;
    }
    had_online
}

pub async fn stop_sync_server(
    backend: &SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) -> AppResult<SyncStatusDto> {
    let had_online = stop_sync_server_inner(backend).await;
    if had_online {
        sink.emit_peer_presence_changed();
    }
    sink.emit_sync_status_changed();
    get_sync_status(backend).await
}

/// Lightweight shutdown teardown invoked from `RunEvent::Exit` without DPAPI reads or WebView events.
pub async fn stop_sync_server_for_shutdown(backend: &SyncBackendHandle) {
    let _ = stop_sync_server_inner(backend).await;
}

pub async fn start_pairing_session_with_options(
    backend: &SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
    bind_addr_override: Option<SocketAddr>,
    enable_mdns: bool,
) -> AppResult<(PairingSessionDto, Zeroizing<[u8; SYNC_KEY_LEN]>)> {
    if !backend.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }

    let status =
        start_sync_server_with_options(backend, Arc::clone(&sink), bind_addr_override, enable_mdns)
            .await?;
    let port = status
        .port
        .ok_or_else(|| AppError::Io("同步服务端口未就绪".to_owned()))?;
    if status.hosts.is_empty() {
        return Err(AppError::Io("未检测到可用的局域网 IPv4 地址".to_owned()));
    }

    let session_id = uuid::Uuid::new_v4().to_string();
    let mut pair_token = Zeroizing::new([0u8; SYNC_KEY_LEN]);
    OsRng.fill_bytes(&mut *pair_token);
    let expires_at_unix = now_unix().saturating_add(PAIRING_TTL_SECS);
    let pair_token_b64 = Zeroizing::new(encode_base64url_no_pad(&*pair_token));

    let payload = PairingPayload {
        protocol_version: SYNC_PROTOCOL_VERSION,
        device_id: status.device_id.clone(),
        device_name: status.device_name.clone(),
        hosts: status.hosts.clone(),
        port,
        pair_token_b64: pair_token_b64.as_str().to_owned(),
        expires_at_unix,
    };
    let manual_uri = payload.to_uri()?;

    let qr = build_uri_qr_matrix(manual_uri.as_bytes())?;

    {
        let mut pairing_guard = backend
            .active_pairing
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        // Strict lock order: `active_pairing` -> `unlocked` to close lock-during-start TOCTOU.
        if !backend.is_unlocked()? {
            let _ = pairing_guard.take();
            return Err(AppError::VaultLocked);
        }
        *pairing_guard = Some(ActivePairingSession {
            session_id: session_id.clone(),
            pair_token: Zeroizing::new(*pair_token),
            expires_at_unix,
            hosts: status.hosts.clone(),
            port,
            device_id: status.device_id,
            device_name: status.device_name.clone(),
            failed_attempts: 0,
        });
    }

    sink.emit_sync_status_changed();
    Ok((
        PairingSessionDto {
            session_id,
            qr,
            hosts: status.hosts,
            port,
            expires_at_unix,
            device_name: status.device_name,
        },
        pair_token,
    ))
}

pub fn build_active_pairing_uri(backend: &SyncBackendHandle) -> AppResult<Zeroizing<String>> {
    if !backend.is_unlocked()? {
        return Err(AppError::VaultLocked);
    }

    let payload = {
        let mut pairing_guard = backend
            .active_pairing
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let active = pairing_guard
            .as_ref()
            .ok_or_else(|| AppError::InvalidInput("当前没有活跃的配对会话".to_owned()))?;
        if now_unix() >= active.expires_at_unix {
            let _ = pairing_guard.take();
            return Err(AppError::InvalidInput(
                "当前配对会话已过期，请重新生成".to_owned(),
            ));
        }

        let pair_token_b64 = Zeroizing::new(encode_base64url_no_pad(&*active.pair_token));
        PairingPayload {
            protocol_version: SYNC_PROTOCOL_VERSION,
            device_id: active.device_id.clone(),
            device_name: active.device_name.clone(),
            hosts: active.hosts.clone(),
            port: active.port,
            pair_token_b64: pair_token_b64.as_str().to_owned(),
            expires_at_unix: active.expires_at_unix,
        }
    };

    Ok(payload.to_uri()?)
}

pub async fn cancel_pairing_session(
    backend: &SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) -> AppResult<()> {
    {
        let mut pairing_guard = backend
            .active_pairing
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let _ = pairing_guard.take();
    }
    sink.emit_sync_status_changed();
    Ok(())
}

fn build_uri_qr_matrix(data: &[u8]) -> AppResult<QrMatrixDto> {
    let code = QrCode::new(data)
        .map_err(|err| AppError::InvalidInput(format!("无法生成配对二维码矩阵: {err}")))?;
    let width = code.width();
    let size = u32::try_from(width)
        .map_err(|_| AppError::InvalidInput("配对二维码尺寸超出范围".to_owned()))?;
    let modules = code
        .into_colors()
        .into_iter()
        .map(|c| match c {
            Color::Dark => 1u8,
            Color::Light => 0u8,
        })
        .collect();
    Ok(QrMatrixDto { size, modules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use foliokey_core::{
        client_build_pair_init, client_build_signal_init, client_build_sync_init,
        client_finish_pairing, client_finish_signal_handshake, client_finish_sync_handshake,
        create_vault_key_material, OtpInfo, OtpSecret, PairResponseMessage, VaultEntry,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use std::sync::atomic::AtomicUsize;
    use tokio::sync::Mutex as TokioMutex;

    struct NoopSyncEventSink;
    impl SyncEventSink for NoopSyncEventSink {
        fn emit_sync_status_changed(&self) {}
        fn emit_peer_paired(&self, _event: SyncPeerPairedEvent) {}
        fn emit_vault_synced(&self, _event: VaultSyncedEvent) {}
        fn emit_peer_presence_changed(&self) {}
    }

    struct CountingEventSink {
        status_events: Arc<AtomicUsize>,
        paired_events: Arc<AtomicUsize>,
    }
    impl SyncEventSink for CountingEventSink {
        fn emit_sync_status_changed(&self) {
            self.status_events.fetch_add(1, Ordering::SeqCst);
        }
        fn emit_peer_paired(&self, _event: SyncPeerPairedEvent) {
            self.paired_events.fetch_add(1, Ordering::SeqCst);
        }
        fn emit_vault_synced(&self, _event: VaultSyncedEvent) {}
        fn emit_peer_presence_changed(&self) {}
    }

    fn make_entry(uuid: &str, issuer: &str) -> VaultEntry {
        VaultEntry {
            entry_type: "totp".to_owned(),
            uuid: uuid.to_owned(),
            name: format!("user@{issuer}.com"),
            issuer: issuer.to_owned(),
            note: String::new(),
            favorite: false,
            icon: None,
            icon_mime: None,
            info: OtpInfo {
                secret: OtpSecret::new("JBSWY3DPEHPK3PXP"),
                algo: "SHA1".to_owned(),
                digits: 6,
                period: Some(30),
                counter: None,
                pin: None,
                extra: BTreeMap::new(),
            },
            groups: Vec::new(),
            extra: BTreeMap::new(),
        }
    }

    fn set_test_unlocked(
        backend: &SyncBackendHandle,
        session: foliokey_core::VaultSession,
        key_material: foliokey_core::VaultKeyMaterial,
    ) -> AppResult<()> {
        let mut guard = backend.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        *guard = Some(UnlockedVault {
            session,
            key_material,
        });
        Ok(())
    }

    fn set_test_unlocked_default(
        backend: &SyncBackendHandle,
        device_id: &str,
    ) -> AppResult<()> {
        let km = create_vault_key_material("TestPass!123")?;
        set_test_unlocked(
            backend,
            foliokey_core::VaultSession::new_empty(device_id),
            km,
        )
    }

    fn make_test_backend(temp_dir: PathBuf, device_id: &str) -> SyncBackendHandle {
        let settings = AppSettings {
            device_id: device_id.to_owned(),
            sync_device_name: "Test Desktop".to_owned(),
            ..Default::default()
        };

        SyncBackendHandle {
            data_dir: temp_dir,
            sync_lifecycle_mutex: Arc::new(TokioMutex::new(())),
            io_mutex: Arc::new(Mutex::new(())),
            unlocked: Arc::new(Mutex::new(None)),
            settings: Arc::new(Mutex::new(settings)),
            sync_runtime: Arc::new(TokioMutex::new(SyncRuntime::default())),
            active_pairing: Arc::new(Mutex::new(None)),
            online_peers: Arc::new(TokioMutex::new(HashMap::new())),
            trusted_peers_cache: Arc::new(RwLock::new(TrustedPeerCache::default())),
            next_peer_epoch: Arc::new(AtomicU64::new(1)),
            active_sync_cancels: Arc::new(TokioMutex::new(HashMap::new())),
            next_sync_session_id: Arc::new(AtomicU64::new(1)),
            replay_cache: Arc::new(Mutex::new(NonceReplayCache::default())),
            next_signal_conn_id: Arc::new(AtomicU64::new(1)),
            change_notify_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    async fn client_pair_once(
        addr: SocketAddr,
        payload: &PairingPayload,
        client_id: &str,
        client_name: &str,
    ) -> std::result::Result<foliokey_core::PairedPeerCredential, HandshakeErrorBody> {
        let now = now_unix();
        let (pair_init, client_state) =
            client_build_pair_init(payload, client_id, client_name, now).map_err(|e| {
                HandshakeErrorBody {
                    code: "CLIENT_ERR".to_owned(),
                    message: e.to_string(),
                }
            })?;

        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| HandshakeErrorBody {
                code: "IO_ERR".to_owned(),
                message: e.to_string(),
            })?;
        write_handshake_frame(&mut stream, MSG_PAIR_INIT, &pair_init)
            .await
            .map_err(|e| HandshakeErrorBody {
                code: "IO_ERR".to_owned(),
                message: e.to_string(),
            })?;

        let (kind, body) = read_handshake_frame(&mut stream)
            .await
            .map_err(|e| HandshakeErrorBody {
                code: "IO_ERR".to_owned(),
                message: e.to_string(),
            })?;
        if kind == MSG_HANDSHAKE_ERROR {
            let err: HandshakeErrorBody =
                serde_json::from_slice(&body).unwrap_or(HandshakeErrorBody {
                    code: "DECODE".to_owned(),
                    message: "invalid error body".to_owned(),
                });
            return Err(err);
        }
        assert_eq!(kind, MSG_PAIR_RESPONSE);
        let resp: PairResponseMessage =
            serde_json::from_slice(&body).map_err(|e| HandshakeErrorBody {
                code: "DECODE".to_owned(),
                message: e.to_string(),
            })?;
        client_finish_pairing(client_state, &resp).map_err(|e| HandshakeErrorBody {
            code: "CLIENT_ERR".to_owned(),
            message: e.to_string(),
        })
    }

    fn run_async_test<F: std::future::Future<Output = AppResult<()>>>(fut: F) -> AppResult<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(fut)
    }

    #[cfg(windows)]
    #[test]
    fn tcp_loopback_pairing_is_single_use_and_persists_peer() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_tcp_pair_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-pair-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            set_test_unlocked_default(&backend, "srv-pair-1")?;

            let (pairing_dto, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let pairing_uri = build_active_pairing_uri(&backend)?;
            let payload = PairingPayload::from_uri(&pairing_uri)?;
            let addr = SocketAddr::from(([127, 0, 0, 1], pairing_dto.port));

            let cred = client_pair_once(addr, &payload, "mob-1", "Pixel 9")
                .await
                .map_err(|e| AppError::InvalidInput(format!("{}: {}", e.code, e.message)))?;
            assert_eq!(cred.peer_device_id, "srv-pair-1");

            let status = get_sync_status(&backend).await?;
            assert!(!status.pairing_active);
            assert_eq!(status.trusted_peer_count, 1);

            let second_err = client_pair_once(addr, &payload, "mob-2", "Rogue")
                .await
                .err()
                .ok_or_else(|| {
                    AppError::InvalidInput("expected second pairing to fail".to_owned())
                })?;
            assert_eq!(second_err.code, "PAIRING_INACTIVE");

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn tcp_loopback_bidirectional_sync_converges_and_enforces_lock() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_tcp_sync_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-sync-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let now = now_unix();
            let km = create_vault_key_material("SyncPass!123")?;
            let mut server_session = foliokey_core::VaultSession::new_empty("srv-sync-1");
            server_session.upsert_entry(make_entry("srv-entry-1", "GitHub"), now)?;
            set_test_unlocked(&backend, server_session, km)?;

            let (pairing_dto, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let pairing_uri = build_active_pairing_uri(&backend)?;
            let payload = PairingPayload::from_uri(&pairing_uri)?;
            let addr = SocketAddr::from(([127, 0, 0, 1], pairing_dto.port));
            let cred = client_pair_once(addr, &payload, "mob-sync-1", "Pixel")
                .await
                .map_err(|e| AppError::InvalidInput(format!("{}: {}", e.code, e.message)))?;

            let mut client_session = foliokey_core::VaultSession::new_empty("mob-sync-1");
            client_session.upsert_entry(make_entry("mob-entry-1", "Cloudflare"), now)?;

            let (sync_init, hs_state) =
                client_build_sync_init(&cred.link_key, "mob-sync-1", "srv-sync-1", now_unix())?;
            let mut stream = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut stream, MSG_SYNC_INIT, &sync_init).await?;

            let (kind, body) = read_handshake_frame(&mut stream).await?;
            assert_eq!(kind, MSG_SYNC_ACCEPT);
            let accept: SyncAcceptMessage = serde_json::from_slice(&body)?;
            let mut cipher = client_finish_sync_handshake(
                hs_state,
                &accept,
                now_unix(),
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            )?;

            let client_env = client_session.export_sync_envelope("mob-sync-1", now_unix())?;
            let client_env_bytes = client_env.encode_zeroizing()?;
            write_encrypted_sync_frame(
                &mut stream,
                &mut cipher,
                SyncFrameType::SnapshotEnvelope,
                &client_env_bytes,
            )
            .await?;

            let (resp_type, resp_plain) =
                read_encrypted_sync_frame(&mut stream, &mut cipher).await?;
            assert_eq!(resp_type, SyncFrameType::SnapshotEnvelope);
            let converged_env = SyncSnapshotEnvelope::decode_and_validate(&resp_plain)?;
            client_session.apply_remote_sync(converged_env.db(), converged_env.meta(), now_unix());

            let ack_bytes = serde_json::to_vec(&SyncAckPayload::ok())?;
            write_encrypted_sync_frame(
                &mut stream,
                &mut cipher,
                SyncFrameType::SyncAck,
                &ack_bytes,
            )
            .await?;
            drop(stream);

            tokio::time::sleep(Duration::from_millis(80)).await;

            assert_eq!(client_session.db().entries.len(), 2);
            {
                let guard = backend.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
                let srv = guard.as_ref().ok_or(AppError::VaultLocked)?;
                assert_eq!(srv.session.db().entries.len(), 2);
            }
            let peers = sync_peers::load_peers(&temp_dir)?;
            assert!(peers[0].last_synced_at_unix.is_some());

            // Lock vault: valid authenticated client receives VAULT_LOCKED; unauthenticated receives AUTH_FAILED.
            {
                let mut guard = backend.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
                if let Some(vault) = guard.take() {
                    vault.lock();
                }
            }
            let (sync_init_locked, _) =
                client_build_sync_init(&cred.link_key, "mob-sync-1", "srv-sync-1", now_unix())?;
            let mut locked_stream = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut locked_stream, MSG_SYNC_INIT, &sync_init_locked).await?;
            let (locked_kind, locked_body) = read_handshake_frame(&mut locked_stream).await?;
            assert_eq!(locked_kind, MSG_HANDSHAKE_ERROR);
            let err: HandshakeErrorBody = serde_json::from_slice(&locked_body)?;
            assert_eq!(err.code, "VAULT_LOCKED");

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn unauthenticated_sync_init_does_not_leak_vault_locked_or_clock_skew() -> AppResult<()> {
        run_async_test(async {
            let temp_dir = std::env::temp_dir().join(format!(
                "foliokey_tcp_oracle_{}",
                uuid::Uuid::new_v4()
            ));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-oracle-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let key = [0x33u8; SYNC_KEY_LEN];
            sync_peers::upsert_peer(
                &temp_dir,
                TrustedPeerRecord {
                    peer_device_id: "known-mob".to_owned(),
                    peer_device_name: "Known".to_owned(),
                    link_key: Zeroizing::new(key),
                    paired_at_unix: now_unix(),
                    last_synced_at_unix: None,
                },
            )?;
            // Leave vault LOCKED!
            let status = start_sync_server_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let port = status.port.ok_or_else(|| AppError::Io("missing port".to_owned()))?;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));

            // 1) Unknown peer while vault locked -> static AUTH_FAILED.
            let fake_key = [0x42u8; SYNC_KEY_LEN];
            let (unknown_init, _) =
                client_build_sync_init(&fake_key, "unknown-mob", "srv-oracle-1", now_unix())?;
            let mut s1 = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut s1, MSG_SYNC_INIT, &unknown_init).await?;
            let (_, b1) = read_handshake_frame(&mut s1).await?;
            let e1: HandshakeErrorBody = serde_json::from_slice(&b1)?;
            assert_eq!(e1.code, "AUTH_FAILED");

            // 2) Known device ID, wrong key, AND huge clock skew while locked -> still AUTH_FAILED.
            let mut bad_key = key;
            bad_key[0] ^= 0xFF;
            let (bad_init, _) =
                client_build_sync_init(&bad_key, "known-mob", "srv-oracle-1", 100)?;
            let mut s2 = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut s2, MSG_SYNC_INIT, &bad_init).await?;
            let (_, b2) = read_handshake_frame(&mut s2).await?;
            let e2: HandshakeErrorBody = serde_json::from_slice(&b2)?;
            assert_eq!(e2.code, "AUTH_FAILED");

            // 3) Replay of valid init rejected as AUTH_FAILED.
            let (valid_init, _) =
                client_build_sync_init(&key, "known-mob", "srv-oracle-1", now_unix())?;
            let mut s3 = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut s3, MSG_SYNC_INIT, &valid_init).await?;
            let (_, b3) = read_handshake_frame(&mut s3).await?;
            let e3: HandshakeErrorBody = serde_json::from_slice(&b3)?;
            assert_eq!(e3.code, "VAULT_LOCKED");

            let mut s4 = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut s4, MSG_SYNC_INIT, &valid_init).await?;
            let (_, b4) = read_handshake_frame(&mut s4).await?;
            let e4: HandshakeErrorBody = serde_json::from_slice(&b4)?;
            assert_eq!(e4.code, "AUTH_FAILED");

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[test]
    fn lan_ipv4_ranking_excludes_public_vpn_and_virtual_adapters() {
        let input = vec![
            (
                "Loopback Pseudo-Interface 1".to_owned(),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            ),
            (
                "Ethernet LinkLocal".to_owned(),
                IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
            ),
            (
                "vEthernet (WSL)".to_owned(),
                IpAddr::V4(Ipv4Addr::new(172, 25, 0, 1)),
            ),
            (
                "Tailscale".to_owned(),
                IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2)),
            ),
            (
                "Ethernet 4".to_owned(),
                IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            ),
            (
                "Ethernet 3".to_owned(),
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)),
            ),
            (
                "Ethernet 2".to_owned(),
                IpAddr::V4(Ipv4Addr::new(172, 16, 2, 3)),
            ),
            (
                "Ethernet".to_owned(),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            ),
            (
                "Wi-Fi".to_owned(),
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            ),
        ];

        let sorted = rank_and_filter_ipv4_candidates(input);
        assert_eq!(sorted, vec!["192.168.1.10", "10.0.0.5", "172.16.2.3"]);
    }

    #[test]
    fn source_ip_gate_rejects_public_and_cgnat_allows_loopback_and_rfc1918() {
        assert!(is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))));
        assert!(is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert!(is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 4))));
        assert!(!is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))));
        assert!(!is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!is_allowed_sync_peer_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
    }

    #[test]
    fn per_ip_handshake_limiter_caps_at_two_and_releases_on_drop() {
        let limiter = PerIpHandshakeLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50));
        let g1 = limiter.try_acquire(ip, MAX_HANDSHAKE_CONNS_PER_IP);
        let g2 = limiter.try_acquire(ip, MAX_HANDSHAKE_CONNS_PER_IP);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(limiter.try_acquire(ip, MAX_HANDSHAKE_CONNS_PER_IP).is_none());
        drop(g1);
        assert!(limiter.try_acquire(ip, MAX_HANDSHAKE_CONNS_PER_IP).is_some());
    }

    #[test]
    fn nonce_replay_cache_rejects_replayed_sync_and_signal_init() {
        let mut cache = NonceReplayCache::default();
        let t0 = Instant::now();
        let nonce_a = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(cache.check_and_insert(MSG_SYNC_INIT, "mob-1", nonce_a, t0));
        assert!(!cache.check_and_insert(MSG_SYNC_INIT, "mob-1", nonce_a, t0 + Duration::from_secs(5)));
        assert!(cache.check_and_insert(MSG_SIGNAL_INIT, "mob-1", nonce_a, t0 + Duration::from_secs(5)));
        assert!(cache.check_and_insert(MSG_SYNC_INIT, "mob-1", nonce_a, t0 + Duration::from_secs(21)));
    }

    #[test]
    fn nonce_replay_cache_rejects_whitespace_variants() {
        let mut cache = NonceReplayCache::default();
        let t0 = Instant::now();
        let canonical = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        assert!(cache.check_and_insert(MSG_SYNC_INIT, "mob-1", canonical, t0));
        for variant in [
            " AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\t",
            "AQEBAQEBAQEBAQEBAQEBA\nQEBAQEBAQEBAQEBAQEBAQE=",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE= ",
        ] {
            assert!(!cache.check_and_insert(MSG_SYNC_INIT, "mob-1", variant, t0));
            assert!(!cache.check_and_insert(MSG_SIGNAL_INIT, "mob-1", variant, t0));
        }
    }

    #[test]
    fn per_ip_handshake_limiter_shares_quota_across_ipv4_and_ipv4_mapped_v6() {
        let limiter = PerIpHandshakeLimiter::default();
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
        let v6_mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 1, 5).to_ipv6_mapped());
        let g1 = limiter.try_acquire(v4, MAX_HANDSHAKE_CONNS_PER_IP);
        let g2 = limiter.try_acquire(v6_mapped, MAX_HANDSHAKE_CONNS_PER_IP);
        assert!(g1.is_some());
        assert!(g2.is_some());
        assert!(limiter.try_acquire(v4, MAX_HANDSHAKE_CONNS_PER_IP).is_none());
        assert!(limiter
            .try_acquire(v6_mapped, MAX_HANDSHAKE_CONNS_PER_IP)
            .is_none());
        drop(g2);
        assert!(limiter
            .try_acquire(v6_mapped, MAX_HANDSHAKE_CONNS_PER_IP)
            .is_some());
    }

    #[cfg(windows)]
    #[test]
    fn pairing_circuit_breaker_destroys_session_after_five_failures() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_pair_cb_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-cb-1");
            let status_events = Arc::new(AtomicUsize::new(0));
            let sink: Arc<dyn SyncEventSink> = Arc::new(CountingEventSink {
                status_events: Arc::clone(&status_events),
                paired_events: Arc::new(AtomicUsize::new(0)),
            });

            set_test_unlocked_default(&backend, "srv-cb-1")?;

            let (pairing_dto, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let addr = SocketAddr::from(([127, 0, 0, 1], pairing_dto.port));
            let events_before = status_events.load(Ordering::SeqCst);

            let wrong_payload = PairingPayload {
                protocol_version: SYNC_PROTOCOL_VERSION,
                device_id: "srv-cb-1".to_owned(),
                device_name: "Wrong".to_owned(),
                hosts: vec!["127.0.0.1".to_owned()],
                port: pairing_dto.port,
                pair_token_b64: encode_base64url_no_pad(&[0xEE; SYNC_KEY_LEN]),
                expires_at_unix: pairing_dto.expires_at_unix,
            };

            for attempt in 1..=MAX_PAIRING_FAILED_ATTEMPTS {
                let err = client_pair_once(addr, &wrong_payload, "attacker", "Attacker").await;
                assert!(err.is_err());
                if attempt < MAX_PAIRING_FAILED_ATTEMPTS {
                    assert_eq!(status_events.load(Ordering::SeqCst), events_before);
                }
            }

            // 5th failure must destroy the session and emit status change exactly once.
            assert!(status_events.load(Ordering::SeqCst) > events_before);
            assert!(!get_sync_status(&backend).await?.pairing_active);

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn pair_response_write_failure_rolls_back_peer_and_skips_paired_event() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_pair_rb_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-rb-1");
            let paired_events = Arc::new(AtomicUsize::new(0));
            let sink: Arc<dyn SyncEventSink> = Arc::new(CountingEventSink {
                status_events: Arc::new(AtomicUsize::new(0)),
                paired_events: Arc::clone(&paired_events),
            });

            set_test_unlocked_default(&backend, "srv-rb-1")?;

            let (pairing_dto, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let pairing_uri = build_active_pairing_uri(&backend)?;
            let payload = PairingPayload::from_uri(&pairing_uri)?;
            let addr = SocketAddr::from(([127, 0, 0, 1], pairing_dto.port));

            let (pair_init, _) = client_build_pair_init(&payload, "mob-rb", "Pixel", now_unix())?;
            let mut stream = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut stream, MSG_PAIR_INIT, &pair_init).await?;
            // Close immediately with RST (linger 0) so server write of MSG_PAIR_RESPONSE fails.
            #[allow(deprecated)]
            let _ = stream.set_linger(Some(Duration::from_secs(0)));
            drop(stream);

            tokio::time::sleep(Duration::from_millis(120)).await;
            assert_eq!(paired_events.load(Ordering::SeqCst), 0);
            assert!(sync_peers::load_peers(&temp_dir)?.is_empty());

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    async fn client_connect_signal(
        addr: SocketAddr,
        link_key: &[u8; SYNC_KEY_LEN],
        client_id: &str,
        server_id: &str,
    ) -> AppResult<(TcpStream, SyncChannelCipher)> {
        let (init, hs_state) =
            client_build_signal_init(link_key, client_id, server_id, now_unix())?;
        let mut stream = TcpStream::connect(addr).await?;
        write_handshake_frame(&mut stream, MSG_SIGNAL_INIT, &init).await?;
        let (kind, body) = read_handshake_frame(&mut stream).await?;
        assert_eq!(kind, MSG_SIGNAL_ACCEPT);
        let accept: SyncAcceptMessage = serde_json::from_slice(&body)?;
        let cipher = client_finish_signal_handshake(
            hs_state,
            &accept,
            now_unix(),
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        Ok((stream, cipher))
    }

    #[cfg(windows)]
    #[test]
    fn signal_full_queue_revocation_disconnects_immediately_via_oob_cancel() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_sig_oob_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-oob-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let key = [0x77u8; SYNC_KEY_LEN];
            sync_peers::upsert_peer(
                &temp_dir,
                TrustedPeerRecord {
                    peer_device_id: "mob-oob".to_owned(),
                    peer_device_name: "Pixel".to_owned(),
                    link_key: Zeroizing::new(key),
                    paired_at_unix: now_unix(),
                    last_synced_at_unix: None,
                },
            )?;
            let status = start_sync_server_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let port = status.port.ok_or_else(|| AppError::Io("missing port".to_owned()))?;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));

            let (mut stream, cipher) =
                client_connect_signal(addr, &key, "mob-oob", "srv-oob-1").await?;
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Flood outbound mpsc queue to capacity.
            {
                let peers = backend.online_peers.lock().await;
                let entry = peers
                    .get("mob-oob")
                    .ok_or_else(|| AppError::InvalidInput("missing mob-oob".to_owned()))?;
                for _ in 0..SIGNAL_OUTBOUND_QUEUE_CAP {
                    let _ = entry.tx.try_send(SignalOutbound::Pong);
                }
            }

            // Revoke via OOB watch cancel must succeed instantly even with a full mpsc queue!
            remove_peer_from_cache(&backend, "mob-oob");
            disconnect_online_peer(&backend, Some(&*sink), "mob-oob").await;

            tokio::time::sleep(Duration::from_millis(120)).await;
            // Drain any buffered Pong frames until Bye or EOF arrives quickly.
            let (_sig_tx, mut sig_rx) = cipher.into_split();
            let mut disconnected = false;
            for _ in 0..(SIGNAL_OUTBOUND_QUEUE_CAP + 4) {
                match read_encrypted_sync_frame_with_timeout(
                    &mut stream,
                    &mut sig_rx,
                    Duration::from_millis(300),
                )
                .await
                {
                    Err(_) | Ok((SyncFrameType::Bye, _)) => {
                        disconnected = true;
                        break;
                    }
                    Ok(_) => continue,
                }
            }
            assert!(disconnected);
            assert!(online_peer_ids(&backend).await.is_empty());

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn in_flight_sync_aborts_when_peer_revoked_before_merge() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_inflight_rev_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-rev-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let key = [0x88u8; SYNC_KEY_LEN];
            sync_peers::upsert_peer(
                &temp_dir,
                TrustedPeerRecord {
                    peer_device_id: "mob-rev".to_owned(),
                    peer_device_name: "Pixel".to_owned(),
                    link_key: Zeroizing::new(key),
                    paired_at_unix: now_unix(),
                    last_synced_at_unix: None,
                },
            )?;
            let km = create_vault_key_material("RevPass!123")?;
            set_test_unlocked(
                &backend,
                foliokey_core::VaultSession::new_empty("srv-rev-1"),
                km,
            )?;

            let status = start_sync_server_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let port = status.port.ok_or_else(|| AppError::Io("missing port".to_owned()))?;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));

            let (init, hs_state) =
                client_build_sync_init(&key, "mob-rev", "srv-rev-1", now_unix())?;
            let mut stream = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut stream, MSG_SYNC_INIT, &init).await?;
            let (kind, body) = read_handshake_frame(&mut stream).await?;
            assert_eq!(kind, MSG_SYNC_ACCEPT);
            let accept: SyncAcceptMessage = serde_json::from_slice(&body)?;
            let mut cipher = client_finish_sync_handshake(
                hs_state,
                &accept,
                now_unix(),
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            )?;

            // Revoke peer mid-handshake BEFORE sending SnapshotEnvelope!
            remove_peer_from_cache(&backend, "mob-rev");
            cancel_active_syncs_for_peer(&backend, "mob-rev").await;

            let mut client_sess = foliokey_core::VaultSession::new_empty("mob-rev");
            client_sess.upsert_entry(make_entry("mob-rev-e1", "EvilCorp"), now_unix())?;
            let env_bytes = client_sess
                .export_sync_envelope("mob-rev", now_unix())?
                .encode_zeroizing()?;
            let _ = write_encrypted_sync_frame(
                &mut stream,
                &mut cipher,
                SyncFrameType::SnapshotEnvelope,
                &env_bytes,
            )
            .await;

            if let Ok((ft, plain)) = read_encrypted_sync_frame(&mut stream, &mut cipher).await {
                assert_eq!(ft, SyncFrameType::SyncError);
                let err_body: HandshakeErrorBody = serde_json::from_slice(&plain)?;
                assert_eq!(err_body.code, "REVOKED");
            }

            // Server vault must NOT have merged the revoked peer's entry.
            {
                let guard = backend.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
                let srv = guard.as_ref().ok_or(AppError::VaultLocked)?;
                assert!(srv.session.db().entries.is_empty());
            }

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn re_pairing_kicks_old_signal_connection() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_repair_kick_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-rp-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            set_test_unlocked_default(&backend, "srv-rp-1")?;

            let (p1, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let uri1 = build_active_pairing_uri(&backend)?;
            let payload1 = PairingPayload::from_uri(&uri1)?;
            let addr = SocketAddr::from(([127, 0, 0, 1], p1.port));
            let cred1 = client_pair_once(addr, &payload1, "mob-rp", "Pixel")
                .await
                .map_err(|e| AppError::InvalidInput(e.code))?;

            let (mut sig1, mut cipher1) =
                client_connect_signal(addr, &cred1.link_key, "mob-rp", "srv-rp-1").await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            assert_eq!(online_peer_ids(&backend).await.len(), 1);

            // Re-pair same device ID -> must kick old signal connection.
            let (_p2, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let uri2 = build_active_pairing_uri(&backend)?;
            let payload2 = PairingPayload::from_uri(&uri2)?;
            let _cred2 = client_pair_once(addr, &payload2, "mob-rp", "Pixel")
                .await
                .map_err(|e| AppError::InvalidInput(e.code))?;

            match read_encrypted_sync_frame(&mut sig1, &mut cipher1).await {
                Ok((SyncFrameType::Bye, _)) | Err(_) => {}
                Ok((other, _)) => {
                    return Err(AppError::InvalidInput(format!("expected Bye, got {other:?}")));
                }
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
            assert!(online_peer_ids(&backend).await.is_empty());

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn signal_five_persistent_peers_do_not_starve_concurrent_routine_sync() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_sig5_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-sig-5");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let mut creds = Vec::new();
            for i in 1..=5u8 {
                let id = format!("android-peer-{i}");
                let mut key = [0u8; SYNC_KEY_LEN];
                key[0] = i;
                key[1] = 0xA5;
                sync_peers::upsert_peer(
                    &temp_dir,
                    TrustedPeerRecord {
                        peer_device_id: id.clone(),
                        peer_device_name: format!("Phone {i}"),
                        link_key: Zeroizing::new(key),
                        paired_at_unix: now_unix(),
                        last_synced_at_unix: None,
                    },
                )?;
                creds.push((id, key));
            }

            let status = start_sync_server_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let port = status.port.ok_or_else(|| AppError::Io("missing port".to_owned()))?;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));

            let mut conns = Vec::new();
            for (id, key) in &creds {
                let (mut stream, mut cipher) =
                    client_connect_signal(addr, key, id, "srv-sig-5").await?;
                write_encrypted_sync_frame(&mut stream, &mut cipher, SyncFrameType::Ping, &[])
                    .await?;
                let (pong_t, _) = read_encrypted_sync_frame(&mut stream, &mut cipher).await?;
                assert_eq!(pong_t, SyncFrameType::Pong);
                conns.push((stream, cipher));
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
            assert_eq!(online_peer_ids(&backend).await.len(), 5);

            let now = now_unix();
            let km = create_vault_key_material("Pass!123456")?;
            let mut server_session = foliokey_core::VaultSession::new_empty("srv-sig-5");
            server_session.upsert_entry(make_entry("srv-e1", "GitHub"), now)?;
            set_test_unlocked(&backend, server_session, km)?;

            trigger_peer_sync(&backend, "android-peer-1").await?;
            let (sig1_stream, sig1_cipher) = &mut conns[0];
            let (trig_t, trig_plain) =
                read_encrypted_sync_frame(sig1_stream, sig1_cipher).await?;
            assert_eq!(trig_t, SyncFrameType::SyncTrigger);
            let trig_payload: SyncTriggerPayload = serde_json::from_slice(&trig_plain)?;
            assert_eq!(trig_payload.reason, "manual");

            let (peer2_id, peer2_key) = &creds[1];
            let (sync_init, hs_state) =
                client_build_sync_init(peer2_key, peer2_id, "srv-sig-5", now_unix())?;
            let mut sync_stream = TcpStream::connect(addr).await?;
            write_handshake_frame(&mut sync_stream, MSG_SYNC_INIT, &sync_init).await?;
            let (k, b) = read_handshake_frame(&mut sync_stream).await?;
            assert_eq!(k, MSG_SYNC_ACCEPT);
            let accept: SyncAcceptMessage = serde_json::from_slice(&b)?;
            let mut sync_cipher = client_finish_sync_handshake(
                hs_state,
                &accept,
                now_unix(),
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            )?;

            let mut client_sess = foliokey_core::VaultSession::new_empty(peer2_id);
            client_sess.upsert_entry(make_entry("mob-e2", "GitLab"), now)?;
            let env_bytes = client_sess
                .export_sync_envelope(peer2_id, now_unix())?
                .encode_zeroizing()?;
            write_encrypted_sync_frame(
                &mut sync_stream,
                &mut sync_cipher,
                SyncFrameType::SnapshotEnvelope,
                &env_bytes,
            )
            .await?;
            let (rt, rp) = read_encrypted_sync_frame(&mut sync_stream, &mut sync_cipher).await?;
            assert_eq!(rt, SyncFrameType::SnapshotEnvelope);
            let conv = SyncSnapshotEnvelope::decode_and_validate(&rp)?;
            assert_eq!(conv.db().entries.len(), 2);
            let ack = serde_json::to_vec(&SyncAckPayload::ok())?;
            write_encrypted_sync_frame(
                &mut sync_stream,
                &mut sync_cipher,
                SyncFrameType::SyncAck,
                &ack,
            )
            .await?;
            drop(sync_stream);

            drop(conns);
            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn signal_reconnect_kicks_old_and_cas_cleanup_preserves_new_peer() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_sig_cas_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-cas-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let key = [0x5Au8; SYNC_KEY_LEN];
            sync_peers::upsert_peer(
                &temp_dir,
                TrustedPeerRecord {
                    peer_device_id: "mob-reconn".to_owned(),
                    peer_device_name: "Pixel".to_owned(),
                    link_key: Zeroizing::new(key),
                    paired_at_unix: now_unix(),
                    last_synced_at_unix: None,
                },
            )?;
            set_test_unlocked_default(&backend, "srv-cas-1")?;

            let status = start_sync_server_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let port = status.port.ok_or_else(|| AppError::Io("missing port".to_owned()))?;
            let addr = SocketAddr::from(([127, 0, 0, 1], port));

            let (mut s1, mut c1) =
                client_connect_signal(addr, &key, "mob-reconn", "srv-cas-1").await?;
            tokio::time::sleep(Duration::from_millis(30)).await;
            let conn1_id = {
                let peers = backend.online_peers.lock().await;
                peers
                    .get("mob-reconn")
                    .map(|p| p.conn_id)
                    .ok_or_else(|| AppError::InvalidInput("missing conn1".to_owned()))?
            };

            let (mut s2, mut c2) =
                client_connect_signal(addr, &key, "mob-reconn", "srv-cas-1").await?;
            match read_encrypted_sync_frame(&mut s1, &mut c1).await {
                Ok((SyncFrameType::Bye, _)) | Err(_) => {}
                Ok((other, _)) => {
                    return Err(AppError::InvalidInput(format!(
                        "expected old connection Bye/EOF, got {other:?}"
                    )));
                }
            }
            drop(s1);
            tokio::time::sleep(Duration::from_millis(60)).await;

            let conn2_id = {
                let peers = backend.online_peers.lock().await;
                peers
                    .get("mob-reconn")
                    .map(|p| p.conn_id)
                    .ok_or_else(|| AppError::InvalidInput("CAS erroneously evicted conn2".to_owned()))?
            };
            assert!(conn2_id > conn1_id);

            trigger_peer_sync(&backend, "mob-reconn").await?;
            let (ft, fb) = read_encrypted_sync_frame(&mut s2, &mut c2).await?;
            assert_eq!(ft, SyncFrameType::SyncTrigger);
            let payload: SyncTriggerPayload = serde_json::from_slice(&fb)?;
            assert_eq!(payload.reason, "manual");

            drop(s2);
            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[test]
    fn signal_frame_reader_rejects_oversized_length_above_64_kib() -> AppResult<()> {
        run_async_test(async {
            let key = [0x42u8; SYNC_KEY_LEN];
            let ts = now_unix();
            let (init, _hs) = client_build_signal_init(&key, "mob-test", "srv-test", ts)?;
            let (_accept, cipher) = server_accept_signal(
                &init,
                &key,
                "srv-test",
                ts,
                DEFAULT_MAX_CLOCK_SKEW_SECS,
            )?;
            let (_tx, mut rx) = cipher.into_split();
            let oversized = u32::try_from(MAX_SIGNAL_FRAME_BYTES + 1)
                .map_err(|_| AppError::InvalidInput("overflow".to_owned()))?
                .to_be_bytes();
            let mut cursor = std::io::Cursor::new(oversized.to_vec());
            let err =
                read_encrypted_sync_frame_with_timeout(&mut cursor, &mut rx, Duration::from_secs(1))
                    .await;
            assert!(err.is_err());
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn stop_sync_server_concurrent_signal_handshake_leaves_no_zombie_peers() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_stop_race_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-stop-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            let key = [0x61u8; SYNC_KEY_LEN];
            sync_peers::upsert_peer(
                &temp_dir,
                TrustedPeerRecord {
                    peer_device_id: "mob-stop".to_owned(),
                    peer_device_name: "Pixel".to_owned(),
                    link_key: Zeroizing::new(key),
                    paired_at_unix: now_unix(),
                    last_synced_at_unix: None,
                },
            )?;
            ensure_peer_cache_loaded(&backend).await?;

            // Simulate a stop broadcast already sent before `handle_signal_init_connection` inserts.
            let (stop_tx, stop_rx) = watch::channel(true);
            let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
            let addr = listener.local_addr()?;
            let sem = Arc::new(Semaphore::new(4));
            let limiter = PerIpHandshakeLimiter::default();
            let permit = Arc::clone(&sem)
                .try_acquire_owned()
                .map_err(|_| AppError::Io("sem".to_owned()))?;
            let ip_guard = limiter
                .try_acquire(addr.ip(), 2)
                .ok_or_else(|| AppError::Io("limiter".to_owned()))?;

            let (init, _hs) =
                client_build_signal_init(&key, "mob-stop", "srv-stop-1", now_unix())?;
            let body = serde_json::to_vec(&init)?;

            let client_task = tokio::spawn(async move { TcpStream::connect(addr).await });
            let (server_stream, _) = listener.accept().await?;
            let _ = client_task.await;

            handle_signal_init_connection(
                server_stream,
                body,
                stop_rx,
                permit,
                ip_guard,
                backend.clone(),
                Arc::clone(&sink),
            )
            .await;
            drop(stop_tx);

            assert!(online_peer_ids(&backend).await.is_empty());
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }

    #[cfg(windows)]
    #[test]
    fn pairing_blocked_when_vault_locked_before_store_or_consume() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_pair_lock_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-pl-1");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            // While locked, starting a pairing session must fail with VaultLocked.
            let res = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await;
            assert!(matches!(res, Err(AppError::VaultLocked)));

            // Unlock, start pairing, then lock vault directly before client submits MSG_PAIR_INIT.
            set_test_unlocked_default(&backend, "srv-pl-1")?;
            let (pairing_dto, _) = start_pairing_session_with_options(
                &backend,
                Arc::clone(&sink),
                Some(SocketAddr::from(([127, 0, 0, 1], 0))),
                false,
            )
            .await?;
            let uri = build_active_pairing_uri(&backend)?;
            let payload = PairingPayload::from_uri(&uri)?;
            let addr = SocketAddr::from(([127, 0, 0, 1], pairing_dto.port));

            {
                let mut guard = backend.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
                if let Some(v) = guard.take() {
                    v.lock();
                }
            }

            let err = client_pair_once(addr, &payload, "mob-after-lock", "Phone")
                .await
                .err()
                .ok_or_else(|| AppError::InvalidInput("expected pairing reject".to_owned()))?;
            assert_eq!(err.code, "PAIRING_INACTIVE");
            assert!(sync_peers::load_peers(&temp_dir)?.is_empty());

            let _ = stop_sync_server(&backend, sink).await?;
            let _ = fs::remove_dir_all(&temp_dir);
            Ok(())
        })
    }
}
