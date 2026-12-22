use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use foliokey_core::{
    decode_handshake_header, encode_handshake_frame, read_frame_body_len,
    read_signal_frame_body_len, server_accept_signal, server_accept_sync, server_handle_pair_init,
    CoreError, HandshakeErrorBody, PairInitMessage, PairingPayload, SyncAcceptMessage,
    SyncAckPayload, SyncChannelCipher, SyncChannelReceiver, SyncChannelSender, SyncFrameType,
    SyncInitMessage, SyncSnapshotEnvelope, SyncTriggerPayload, VaultSession,
    DEFAULT_MAX_CLOCK_SKEW_SECS, HANDSHAKE_HEADER_LEN, MAX_PAIRING_HOSTS, MAX_SIGNAL_FRAME_BYTES,
    MAX_SYNC_FRAME_BYTES, MDNS_SERVICE_TYPE, MSG_HANDSHAKE_ERROR, MSG_PAIR_INIT,
    MSG_PAIR_RESPONSE, MSG_SIGNAL_ACCEPT, MSG_SIGNAL_INIT, MSG_SYNC_ACCEPT, MSG_SYNC_INIT,
    SYNC_KEY_LEN, SYNC_PROTOCOL_VERSION,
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
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::commands::QrMatrixDto;
use crate::error::{AppError, AppResult};
use crate::state::now_unix;
use crate::storage::{
    sanitize_sync_device_name, validate_sync_port, write_encrypted_vault, write_sync_meta,
    AppSettings,
};
use crate::sync_peers::{self, TrustedPeerRecord};

pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const SIGNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(65);
const SIGNAL_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const SIGNAL_OUTBOUND_QUEUE_CAP: usize = 32;
const VAULT_CHANGE_DEBOUNCE: Duration = Duration::from_millis(2500);
pub const MAX_CONCURRENT_CONNS: usize = 4;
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

/// Ephemeral single-use pairing session kept strictly in memory.
pub struct ActivePairingSession {
    pub session_id: String,
    pub pair_token: Zeroizing<[u8; SYNC_KEY_LEN]>,
    pub expires_at_unix: u64,
    pub hosts: Vec<String>,
    pub port: u16,
    pub device_id: String,
    pub device_name: String,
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
    }
}

impl Drop for ActivePairingSession {
    fn drop(&mut self) {
        self.zeroize();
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
    accept_task: Option<JoinHandle<()>>,
    mdns: Option<MdnsAdvertiserHandle>,
}

#[derive(Debug, Clone)]
pub enum SignalOutbound {
    SyncTrigger(SyncTriggerPayload),
    Pong,
    Shutdown,
}

pub struct ActiveSignalPeer {
    pub conn_id: u64,
    pub tx: mpsc::Sender<SignalOutbound>,
}

/// Shared synchronization handle decoupled from Tauri's `State` wrapper for background tasks & tests.
#[derive(Clone)]
pub struct SyncBackendHandle {
    pub data_dir: PathBuf,
    pub sync_lifecycle_mutex: Arc<tokio::sync::Mutex<()>>,
    pub io_mutex: Arc<Mutex<()>>,
    pub session: Arc<Mutex<Option<VaultSession>>>,
    pub active_password: Arc<Mutex<Option<Zeroizing<String>>>>,
    pub settings: Arc<Mutex<AppSettings>>,
    pub last_activity_unix: Arc<AtomicU64>,
    pub sync_runtime: Arc<tokio::sync::Mutex<SyncRuntime>>,
    pub active_pairing: Arc<Mutex<Option<ActivePairingSession>>>,
    pub online_peers: Arc<tokio::sync::Mutex<HashMap<String, ActiveSignalPeer>>>,
    pub next_signal_conn_id: Arc<AtomicU64>,
    pub change_notify_seq: Arc<AtomicU64>,
}

impl SyncBackendHandle {
    pub fn touch_activity(&self) {
        self.last_activity_unix.store(now_unix(), Ordering::SeqCst);
    }

    pub fn is_unlocked(&self) -> AppResult<bool> {
        let guard = self.session.lock().map_err(|_| AppError::StatePoisoned)?;
        Ok(guard.is_some())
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
        {
            continue;
        }

        let rank = if is_virtual_interface_name(&iface_name) || is_virtual_subnet(v4) {
            4u8
        } else {
            let octets = v4.octets();
            if octets[0] == 192 && octets[1] == 168 {
                0
            } else if octets[0] == 10 {
                1
            } else if octets[0] == 172 && (16..=31).contains(&octets[1]) {
                2
            } else {
                3
            }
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

/// Collects usable local IPv4 addresses sorted with physical RFC-1918 LAN interfaces first
/// and virtual/TUN/CGNAT adapters pushed to the tail.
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

pub async fn read_handshake_frame(stream: &mut TcpStream) -> AppResult<(u8, Vec<u8>)> {
    let mut header = [0u8; HANDSHAKE_HEADER_LEN];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut header))
        .await
        .map_err(|_| AppError::Io("握手读取超时".to_owned()))??;

    let (kind, len) = decode_handshake_header(header)?;
    let mut body = vec![0u8; len];
    if len > 0 {
        tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut body))
            .await
            .map_err(|_| AppError::Io("握手正文读取超时".to_owned()))??;
    }
    Ok((kind, body))
}

pub async fn write_handshake_frame<T: Serialize>(
    stream: &mut TcpStream,
    kind: u8,
    payload: &T,
) -> AppResult<()> {
    let frame = encode_handshake_frame(kind, payload)?;
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&frame))
        .await
        .map_err(|_| AppError::Io("握手写入超时".to_owned()))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| AppError::Io("握手刷新超时".to_owned()))??;
    Ok(())
}

async fn send_handshake_error(stream: &mut TcpStream, code: &str, message: &str) {
    let body = HandshakeErrorBody {
        code: code.to_owned(),
        message: message.to_owned(),
    };
    let _ = write_handshake_frame(stream, MSG_HANDSHAKE_ERROR, &body).await;
}

async fn send_encrypted_sync_error(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
    code: &str,
    message: &str,
) {
    if let Ok(bytes) = serde_json::to_vec(&HandshakeErrorBody {
        code: code.to_owned(),
        message: message.to_owned(),
    }) {
        let _ =
            write_encrypted_sync_frame(stream, cipher, SyncFrameType::SyncError, &bytes).await;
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
        .map_err(|_| AppError::Io("同步帧写入超时".to_owned()))??;
    tokio::time::timeout(timeout, writer.flush())
        .await
        .map_err(|_| AppError::Io("同步帧刷新超时".to_owned()))??;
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
        .map_err(|_| AppError::Io("同步帧写入超时".to_owned()))??;
    tokio::time::timeout(IO_TIMEOUT, stream.flush())
        .await
        .map_err(|_| AppError::Io("同步帧刷新超时".to_owned()))??;
    Ok(())
}

pub async fn read_encrypted_sync_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    receiver: &mut SyncChannelReceiver,
    timeout: Duration,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    let mut len_prefix = [0u8; 4];
    tokio::time::timeout(timeout, reader.read_exact(&mut len_prefix))
        .await
        .map_err(|_| AppError::Io("信令帧头读取超时".to_owned()))??;
    let body_len = read_signal_frame_body_len(len_prefix)?;
    if body_len > MAX_SIGNAL_FRAME_BYTES {
        return Err(AppError::InvalidInput(format!(
            "信令帧长度 {body_len} 超过上限 {MAX_SIGNAL_FRAME_BYTES}"
        )));
    }
    let mut body = Zeroizing::new(vec![0u8; body_len]);
    tokio::time::timeout(timeout, reader.read_exact(&mut body))
        .await
        .map_err(|_| AppError::Io("信令帧正文读取超时".to_owned()))??;
    Ok(receiver.open_frame(&body)?)
}

pub async fn read_encrypted_sync_frame(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
) -> AppResult<(SyncFrameType, Zeroizing<Vec<u8>>)> {
    let mut len_prefix = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut len_prefix))
        .await
        .map_err(|_| AppError::Io("同步帧头读取超时".to_owned()))??;
    let body_len = read_frame_body_len(len_prefix)?;
    if body_len > MAX_SYNC_FRAME_BYTES {
        return Err(AppError::InvalidInput(format!(
            "同步帧长度 {body_len} 超过上限 {MAX_SYNC_FRAME_BYTES}"
        )));
    }
    let mut body = Zeroizing::new(vec![0u8; body_len]);
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut body))
        .await
        .map_err(|_| AppError::Io("同步帧正文读取超时".to_owned()))??;
    Ok(cipher.open_frame(&body)?)
}

fn parse_handshake_json<T: DeserializeOwned>(body: &[u8]) -> AppResult<T> {
    Ok(serde_json::from_slice(body)?)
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

async fn handle_pair_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let init: PairInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(err) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL", &err.to_string()).await;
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
            .map_err(|_| ("INTERNAL_ERROR", "应用配置状态不可用"));
        match res {
            Ok(v) => v,
            Err((code, msg)) => {
                send_handshake_error(&mut stream, code, msg).await;
                return;
            }
        }
    };

    // Atomically validate + consume the single-use active pairing session so concurrent
    // connections cannot reuse the same pairing token twice.
    let consumed = {
        let guard_res = backend.active_pairing.lock();
        match guard_res {
            Err(_) => Err(("INTERNAL_ERROR", "配对状态不可用".to_owned())),
            Ok(mut pairing_guard) => match pairing_guard.as_ref() {
                None => Err((
                    "PAIRING_INACTIVE",
                    "当前没有活跃的一次性配对会话".to_owned(),
                )),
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
                            if matches!(err, CoreError::PairingExpired) {
                                let _ = pairing_guard.take();
                            }
                            Err((map_core_error_code(&err), err.to_string()))
                        }
                    }
                }
            },
        }
    };

    let (session_id, resp, cred, now) = match consumed {
        Ok(v) => v,
        Err((code, msg)) => {
            send_handshake_error(&mut stream, code, &msg).await;
            sink.emit_sync_status_changed();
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
    let persist_res = tokio::task::spawn_blocking(move || -> AppResult<bool> {
        let _io_guard = backend_io
            .io_mutex
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let (repaired, _peers) = sync_peers::upsert_peer(&backend_io.data_dir, peer_record)?;
        Ok(repaired)
    })
    .await;

    let repaired = match persist_res {
        Ok(Ok(repaired)) => repaired,
        Ok(Err(err)) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR", &err.to_string()).await;
            sink.emit_sync_status_changed();
            return;
        }
        Err(err) => {
            send_handshake_error(
                &mut stream,
                "INTERNAL_ERROR",
                &format!("配对落盘任务异常: {err}"),
            )
            .await;
            sink.emit_sync_status_changed();
            return;
        }
    };

    let _ = write_handshake_frame(&mut stream, MSG_PAIR_RESPONSE, &resp).await;
    backend.touch_activity();
    sink.emit_peer_paired(SyncPeerPairedEvent {
        session_id,
        peer_device_id: cred.peer_device_id.clone(),
        peer_device_name: cred.peer_device_name.clone(),
        repaired,
    });
    sink.emit_sync_status_changed();
}

async fn handle_sync_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let init: SyncInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(err) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL", &err.to_string()).await;
            return;
        }
    };

    // Never auto-unlock via DPAPI on remote sync connections; require an unlocked session.
    match backend.is_unlocked() {
        Ok(true) => {}
        Ok(false) => {
            send_handshake_error(
                &mut stream,
                "VAULT_LOCKED",
                "桌面端保险库当前已锁定，请先手动解锁后再同步",
            )
            .await;
            return;
        }
        Err(_) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR", "会话状态异常").await;
            return;
        }
    }

    let server_device_id = {
        let res = backend
            .settings
            .lock()
            .map(|s| s.device_id.clone())
            .map_err(|_| ("INTERNAL_ERROR", "应用配置状态不可用"));
        match res {
            Ok(id) => id,
            Err((code, msg)) => {
                send_handshake_error(&mut stream, code, msg).await;
                return;
            }
        }
    };

    let client_id = init.client_device_id.clone();
    let backend_lookup = backend.clone();
    let peer_lookup = tokio::task::spawn_blocking(move || -> AppResult<Option<TrustedPeerRecord>> {
        let _io_guard = backend_lookup
            .io_mutex
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let peers = sync_peers::load_peers(&backend_lookup.data_dir)?;
        Ok(sync_peers::find_peer_by_id(&peers, &client_id).cloned())
    })
    .await;

    let peer = match peer_lookup {
        Ok(Ok(Some(p))) => p,
        Ok(Ok(None)) => {
            send_handshake_error(
                &mut stream,
                "UNKNOWN_PEER",
                "未配对或已被撤销的可信设备，请重新扫码配对",
            )
            .await;
            return;
        }
        Ok(Err(err)) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR", &err.to_string()).await;
            return;
        }
        Err(err) => {
            send_handshake_error(
                &mut stream,
                "INTERNAL_ERROR",
                &format!("设备查询任务异常: {err}"),
            )
            .await;
            return;
        }
    };

    let accept_res = server_accept_sync(
        &init,
        &peer.link_key,
        &server_device_id,
        now_unix(),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    );
    let (accept_msg, mut cipher): (SyncAcceptMessage, SyncChannelCipher) = match accept_res {
        Ok(pair) => pair,
        Err(err) => {
            send_handshake_error(&mut stream, map_core_error_code(&err), &err.to_string()).await;
            return;
        }
    };

    if write_handshake_frame(&mut stream, MSG_SYNC_ACCEPT, &accept_msg)
        .await
        .is_err()
    {
        return;
    }

    // Receive encrypted client SnapshotEnvelope.
    let (frame_type, client_plain) = match read_encrypted_sync_frame(&mut stream, &mut cipher).await
    {
        Ok(v) => v,
        Err(err) => {
            send_encrypted_sync_error(&mut stream, &mut cipher, "SYNC_FRAME_ERROR", &err.to_string())
                .await;
            return;
        }
    };
    if frame_type != SyncFrameType::SnapshotEnvelope {
        send_encrypted_sync_error(
            &mut stream,
            &mut cipher,
            "INVALID_FRAME",
            "expected SnapshotEnvelope",
        )
        .await;
        return;
    }

    let remote_envelope = match SyncSnapshotEnvelope::decode_and_validate(&client_plain) {
        Ok(env) => env,
        Err(err) => {
            send_encrypted_sync_error(
                &mut stream,
                &mut cipher,
                map_core_error_code(&err),
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    drop(client_plain);

    if remote_envelope.device_id != peer.peer_device_id {
        send_encrypted_sync_error(
            &mut stream,
            &mut cipher,
            "AUTH_FAILED",
            "envelope device_id mismatch",
        )
        .await;
        return;
    }

    // Merge remote snapshot into active VaultSession, persist atomically off-session lock,
    // and export converged snapshot under strict lock order `io_mutex -> session -> active_password`.
    let merge_now = now_unix();
    let backend_merge = backend.clone();
    let merge_result = tokio::task::spawn_blocking(
        move || -> AppResult<(foliokey_core::SyncMergeReport, Zeroizing<Vec<u8>>)> {
            let _io_guard = backend_merge
                .io_mutex
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;

            let (
                report,
                vault_snapshot,
                meta_snapshot,
                response_bytes,
                has_entry_order,
                synced_entry_order,
                has_folder_orders,
                synced_folder_orders,
            ) = {
                let mut sess_guard = backend_merge
                    .session
                    .lock()
                    .map_err(|_| AppError::StatePoisoned)?;
                let session = sess_guard.as_mut().ok_or(AppError::VaultLocked)?;

                let report = session.apply_remote_sync(
                    remote_envelope.db(),
                    remote_envelope.meta(),
                    merge_now,
                );
                let converged = session.export_sync_envelope(&server_device_id, merge_now)?;
                let encoded_converged = converged.encode_zeroizing()?;

                let vault_snap = if session.is_vault_dirty() {
                    let pass_guard = backend_merge
                        .active_password
                        .lock()
                        .map_err(|_| AppError::StatePoisoned)?;
                    let pass = pass_guard.as_ref().ok_or(AppError::VaultLocked)?;
                    Some((session.db().clone(), Zeroizing::new(pass.as_str().to_owned())))
                } else {
                    None
                };
                let meta_snap = if session.is_meta_dirty() {
                    Some(session.sync_meta().clone())
                } else {
                    None
                };

                let has_entry_order = session.sync_meta().entry_order.is_some();
                let synced_entry_order = session.get_entry_order();
                let has_folder_orders = !session.sync_meta().folder_orders.is_empty();
                let synced_folder_orders = session.get_folder_orders();

                (
                    report,
                    vault_snap,
                    meta_snap,
                    encoded_converged,
                    has_entry_order,
                    synced_entry_order,
                    has_folder_orders,
                    synced_folder_orders,
                )
            };

            let mut wrote_vault = false;
            if let Some((db, pass)) = vault_snapshot {
                let vault_bytes = foliokey_core::encrypt_aegis_vault(&db, &*pass)?;
                write_encrypted_vault(&backend_merge.data_dir, &vault_bytes)?;
                wrote_vault = true;
            }
            let mut wrote_meta = false;
            if let Some(meta) = meta_snapshot {
                write_sync_meta(&backend_merge.data_dir, &meta)?;
                wrote_meta = true;
            }
            if wrote_vault || wrote_meta {
                let mut sess_guard = backend_merge
                    .session
                    .lock()
                    .map_err(|_| AppError::StatePoisoned)?;
                if let Some(session) = sess_guard.as_mut() {
                    if wrote_vault {
                        session.mark_vault_saved();
                    }
                    if wrote_meta {
                        session.mark_meta_saved();
                    }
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
                if let Ok(mut settings) = backend_merge.settings.lock() {
                    let mut settings_dirty = false;
                    if (has_entry_order
                        || report.order_changed
                        || !report.entries_deleted.is_empty())
                        && settings.entry_order != synced_entry_order
                    {
                        settings.entry_order = synced_entry_order;
                        settings_dirty = true;
                    }
                    if (has_folder_orders
                        || report.order_changed
                        || !report.groups_deleted.is_empty())
                        && settings.folder_order != synced_folder_orders
                    {
                        settings.folder_order = synced_folder_orders;
                        settings_dirty = true;
                    }
                    if settings_dirty {
                        if let Err(err) =
                            crate::storage::save_settings(&backend_merge.data_dir, &settings)
                        {
                            eprintln!(
                                "FolioKey warning: failed to mirror synced order into settings.json: {err}"
                            );
                        }
                    }
                }
            }

            backend_merge.touch_activity();
            Ok((report, response_bytes))
        },
    )
    .await;

    let (report, response_bytes) = match merge_result {
        Ok(Ok(v)) => v,
        Ok(Err(AppError::VaultLocked)) => {
            send_encrypted_sync_error(
                &mut stream,
                &mut cipher,
                "VAULT_LOCKED",
                "vault locked during sync",
            )
            .await;
            return;
        }
        Ok(Err(err)) => {
            send_encrypted_sync_error(&mut stream, &mut cipher, "INTERNAL_ERROR", &err.to_string())
                .await;
            return;
        }
        Err(err) => {
            send_encrypted_sync_error(&mut stream, &mut cipher, "INTERNAL_ERROR", &err.to_string())
                .await;
            return;
        }
    };

    // Local vault & sync metadata have already been merged and persisted; ALWAYS emit
    // `vault-synced` afterward even if writing the response envelope or client `SyncAck` fails.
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
            read_encrypted_sync_frame(&mut stream, &mut cipher).await
        {
            if let Ok(ack) = serde_json::from_slice::<SyncAckPayload>(&ack_plain) {
                ack_ok = ack.ok && ack.protocol_version == SYNC_PROTOCOL_VERSION;
            }
        }
    }

    if ack_ok {
        synced_at = now_unix();
        let peer_id_for_ts = peer.peer_device_id.clone();
        let backend_ts = backend.clone();
        let _ = tokio::task::spawn_blocking(move || -> AppResult<()> {
            let _io_guard = backend_ts
                .io_mutex
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            let _ =
                sync_peers::update_last_synced(&backend_ts.data_dir, &peer_id_for_ts, synced_at)?;
            Ok(())
        })
        .await;

        {
            let mut rt = backend.sync_runtime.lock().await;
            rt.last_sync_at_unix = Some(synced_at);
            rt.last_sync_peer_name = Some(peer.peer_device_name.clone());
        }
    }

    let entries_updated_count = report.entries_updated.len();
    let entries_deleted_count = report.entries_deleted.len();
    sink.emit_vault_synced(VaultSyncedEvent {
        peer_device_id: peer.peer_device_id.clone(),
        peer_device_name: peer.peer_device_name.clone(),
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
}

async fn handle_signal_init_connection(
    mut stream: TcpStream,
    body: Vec<u8>,
    permit: OwnedSemaphorePermit,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let init: SyncInitMessage = match parse_handshake_json(&body) {
        Ok(msg) => msg,
        Err(err) => {
            send_handshake_error(&mut stream, "INVALID_PROTOCOL", &err.to_string()).await;
            return;
        }
    };

    // Reverse LAN signaling channel must NOT require vault unlock and must never touch vault plaintext or DPAPI.
    let server_device_id = {
        let res = backend
            .settings
            .lock()
            .map(|s| s.device_id.clone())
            .map_err(|_| ("INTERNAL_ERROR", "应用配置状态不可用"));
        match res {
            Ok(id) => id,
            Err((code, msg)) => {
                send_handshake_error(&mut stream, code, msg).await;
                return;
            }
        }
    };

    let client_id = init.client_device_id.clone();
    let backend_lookup = backend.clone();
    let peer_lookup = tokio::task::spawn_blocking(move || -> AppResult<Option<TrustedPeerRecord>> {
        let _io_guard = backend_lookup
            .io_mutex
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        let peers = sync_peers::load_peers(&backend_lookup.data_dir)?;
        Ok(sync_peers::find_peer_by_id(&peers, &client_id).cloned())
    })
    .await;

    let peer = match peer_lookup {
        Ok(Ok(Some(p))) => p,
        Ok(Ok(None)) => {
            send_handshake_error(
                &mut stream,
                "UNKNOWN_PEER",
                "未配对或已被撤销的可信设备，请重新扫码配对",
            )
            .await;
            return;
        }
        Ok(Err(err)) => {
            send_handshake_error(&mut stream, "INTERNAL_ERROR", &err.to_string()).await;
            return;
        }
        Err(err) => {
            send_handshake_error(
                &mut stream,
                "INTERNAL_ERROR",
                &format!("设备查询任务异常: {err}"),
            )
            .await;
            return;
        }
    };

    let accept_res = server_accept_signal(
        &init,
        &peer.link_key,
        &server_device_id,
        now_unix(),
        DEFAULT_MAX_CLOCK_SKEW_SECS,
    );
    let (accept_msg, cipher) = match accept_res {
        Ok(pair) => pair,
        Err(err) => {
            send_handshake_error(&mut stream, map_core_error_code(&err), &err.to_string()).await;
            return;
        }
    };

    if write_handshake_frame(&mut stream, MSG_SIGNAL_ACCEPT, &accept_msg)
        .await
        .is_err()
    {
        return;
    }

    let peer_device_id = peer.peer_device_id.clone();
    let my_conn_id = backend.next_signal_conn_id.fetch_add(1, Ordering::SeqCst);
    let (tx, mut rx) = mpsc::channel::<SignalOutbound>(SIGNAL_OUTBOUND_QUEUE_CAP);

    let prev_peer = {
        let mut peers = backend.online_peers.lock().await;
        peers.insert(
            peer_device_id.clone(),
            ActiveSignalPeer {
                conn_id: my_conn_id,
                tx: tx.clone(),
            },
        )
    };
    if let Some(prev) = prev_peer {
        let _ = prev.tx.try_send(SignalOutbound::Shutdown);
    }

    // Release the short-connection handshake semaphore permit before entering long keepalive.
    drop(permit);
    sink.emit_peer_presence_changed();

    let (mut read_half, mut write_half) = stream.into_split();
    let (mut cipher_tx, mut cipher_rx) = cipher.into_split();
    let (shutdown_done_tx, shutdown_done_rx) = oneshot::channel::<()>();

    let mut writer_handle = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                SignalOutbound::Pong => {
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
                SignalOutbound::SyncTrigger(payload) => {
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
                SignalOutbound::Shutdown => {
                    let _ = write_encrypted_sync_frame_with_sender(
                        &mut write_half,
                        &mut cipher_tx,
                        SyncFrameType::Bye,
                        &[],
                        Duration::from_secs(1),
                    )
                    .await;
                    break;
                }
            }
        }
        let _ = write_half.shutdown().await;
        let _ = shutdown_done_tx.send(());
    });

    {
        use std::future::Future;
        use std::task::Poll;

        let mut shutdown_done_rx = std::pin::pin!(shutdown_done_rx);
        loop {
            let read_fut = read_encrypted_sync_frame_with_timeout(
                &mut read_half,
                &mut cipher_rx,
                SIGNAL_IDLE_TIMEOUT,
            );
            let mut read_fut = std::pin::pin!(read_fut);

            let outcome = std::future::poll_fn(|cx| {
                if shutdown_done_rx.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                match read_fut.as_mut().poll(cx) {
                    Poll::Ready(res) => Poll::Ready(Some(res)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;

            match outcome {
                None => break,
                Some(Ok((SyncFrameType::Ping, _))) => {
                    if tx.try_send(SignalOutbound::Pong).is_err() {
                        break;
                    }
                }
                Some(Ok((SyncFrameType::Pong, _))) => {}
                Some(Ok((SyncFrameType::Bye, _))) => break,
                Some(Ok(_)) | Some(Err(_)) => break,
            }
        }
    }

    let _ = tx.try_send(SignalOutbound::Shutdown);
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

async fn handle_tcp_connection(
    mut stream: TcpStream,
    permit: OwnedSemaphorePermit,
    backend: SyncBackendHandle,
    sink: Arc<dyn SyncEventSink>,
) {
    let (kind, body) = match read_handshake_frame(&mut stream).await {
        Ok(v) => v,
        Err(err) => {
            send_handshake_error(&mut stream, "INVALID_HANDSHAKE", &err.to_string()).await;
            return;
        }
    };

    match kind {
        MSG_PAIR_INIT => {
            handle_pair_init_connection(stream, body, backend, sink).await;
            drop(permit);
        }
        MSG_SYNC_INIT => {
            handle_sync_init_connection(stream, body, backend, sink).await;
            drop(permit);
        }
        MSG_SIGNAL_INIT => {
            handle_signal_init_connection(stream, body, permit, backend, sink).await;
        }
        other => {
            send_handshake_error(
                &mut stream,
                "UNEXPECTED_MESSAGE",
                &format!("不支持的握手帧类型: 0x{other:02x}"),
            )
            .await;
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

    let backend_peers = backend.clone();
    let trusted_peer_count = tokio::task::spawn_blocking(move || -> AppResult<usize> {
        let _io_guard = backend_peers
            .io_mutex
            .lock()
            .map_err(|_| AppError::StatePoisoned)?;
        Ok(sync_peers::load_peers(&backend_peers.data_dir)?.len())
    })
    .await
    .map_err(|e| AppError::Io(format!("读取可信设备数失败: {e}")))??;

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

    let bind_addr = bind_addr_override
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], configured_port)));
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let port = local_addr.port();

    let hosts = if local_addr.ip().is_loopback() {
        vec![local_addr.ip().to_string()]
    } else {
        let discovered = tokio::task::spawn_blocking(collect_lan_ipv4_hosts)
            .await
            .unwrap_or_default();
        if discovered.is_empty() {
            vec!["127.0.0.1".to_owned()]
        } else {
            discovered
        }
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
    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    let task_backend = backend.clone();
    let task_sink = Arc::clone(&sink);

    let accept_task = tokio::spawn(async move {
        use std::future::Future;
        use std::pin::Pin;
        use std::task::Poll;

        loop {
            let next_accept = std::future::poll_fn(|cx| {
                if Pin::new(&mut shutdown_rx).poll(cx).is_ready() {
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
                Some(Ok((stream, _peer_addr))) => {
                    let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let conn_backend = task_backend.clone();
                    let conn_sink = Arc::clone(&task_sink);
                    tokio::spawn(async move {
                        handle_tcp_connection(stream, permit, conn_backend, conn_sink).await;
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
        let _ = peer.tx.try_send(SignalOutbound::Shutdown);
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
        let _ = peer.tx.try_send(SignalOutbound::Shutdown);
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
        Ok(()) => {
            backend.touch_activity();
            Ok(())
        }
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
        let _ = tauri::async_runtime::spawn(fut);
    }
}

async fn stop_sync_server_inner(backend: &SyncBackendHandle) -> bool {
    let _lifecycle_guard = backend.sync_lifecycle_mutex.lock().await;
    if let Ok(mut pairing_guard) = backend.active_pairing.lock() {
        let _ = pairing_guard.take();
    }
    let had_online = disconnect_all_online_peers(backend).await;

    let (shutdown_tx, accept_task, mdns_handle) = {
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
            rt.accept_task.take(),
            rt.mdns.take(),
        )
    };

    if let Some(tx) = shutdown_tx {
        let _ = tx.send(());
    }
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
        *pairing_guard = Some(ActivePairingSession {
            session_id: session_id.clone(),
            pair_token: Zeroizing::new(*pair_token),
            expires_at_unix,
            hosts: status.hosts.clone(),
            port,
            device_id: status.device_id,
            device_name: status.device_name.clone(),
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
        OtpInfo, OtpSecret, PairResponseMessage, VaultEntry,
    };
    use std::collections::BTreeMap;
    use std::fs;
    use tokio::sync::Mutex as TokioMutex;

    struct NoopSyncEventSink;
    impl SyncEventSink for NoopSyncEventSink {
        fn emit_sync_status_changed(&self) {}
        fn emit_peer_paired(&self, _event: SyncPeerPairedEvent) {}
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

    fn make_test_backend(temp_dir: PathBuf, device_id: &str) -> SyncBackendHandle {
        let mut settings = AppSettings::default();
        settings.device_id = device_id.to_owned();
        settings.sync_device_name = "Test Desktop".to_owned();

        SyncBackendHandle {
            data_dir: temp_dir,
            sync_lifecycle_mutex: Arc::new(TokioMutex::new(())),
            io_mutex: Arc::new(Mutex::new(())),
            session: Arc::new(Mutex::new(None)),
            active_password: Arc::new(Mutex::new(None)),
            settings: Arc::new(Mutex::new(settings)),
            last_activity_unix: Arc::new(AtomicU64::new(now_unix())),
            sync_runtime: Arc::new(TokioMutex::new(SyncRuntime::default())),
            active_pairing: Arc::new(Mutex::new(None)),
            online_peers: Arc::new(TokioMutex::new(HashMap::new())),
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
            client_build_pair_init(payload, client_id, client_name, now)
                .map_err(|e| HandshakeErrorBody {
                    code: "CLIENT_ERR".to_owned(),
                    message: e.to_string(),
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
            let err: HandshakeErrorBody = serde_json::from_slice(&body).unwrap_or(HandshakeErrorBody {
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

        // Unlock with an empty vault session.
        {
            let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
            *s = Some(VaultSession::new_empty("srv-pair-1"));
        }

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

        // Pairing session must be consumed after the first successful handshake.
        let status = get_sync_status(&backend).await?;
        assert!(!status.pairing_active);
        assert_eq!(status.trusted_peer_count, 1);

        // Reusing the exact same pairing URI a second time must be rejected.
        let second_err = client_pair_once(addr, &payload, "mob-2", "Rogue")
            .await
            .err()
            .ok_or_else(|| AppError::InvalidInput("expected second pairing to fail".to_owned()))?;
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
        let pass = Zeroizing::new("SyncPass!123".to_owned());
        let mut server_session = VaultSession::new_empty("srv-sync-1");
        server_session.upsert_entry(make_entry("srv-entry-1", "GitHub"), now)?;
        {
            let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
            *s = Some(server_session);
            let mut p = backend
                .active_password
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            *p = Some(pass);
        }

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

        // Client session holds its own distinct entry.
        let mut client_session = VaultSession::new_empty("mob-sync-1");
        client_session.upsert_entry(make_entry("mob-entry-1", "Cloudflare"), now)?;

        // Execute full routine sync handshake + encrypted SnapshotEnvelope exchange.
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

        let (resp_type, resp_plain) = read_encrypted_sync_frame(&mut stream, &mut cipher).await?;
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

        // Give server task a brief moment to record `last_synced_at_unix`.
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Both sides now contain both entries!
        assert_eq!(client_session.db().entries.len(), 2);
        {
            let sess_guard = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
            let srv = sess_guard
                .as_ref()
                .ok_or_else(|| AppError::VaultLocked)?;
            assert_eq!(srv.db().entries.len(), 2);
        }
        let peers = sync_peers::load_peers(&temp_dir)?;
        assert!(peers[0].last_synced_at_unix.is_some());

        // Now lock vault and verify sync is rejected with VAULT_LOCKED.
        {
            let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(sess) = s.take() {
                sess.lock();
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
    fn tcp_loopback_rejects_unknown_peer_and_bad_link_key() -> AppResult<()> {
        run_async_test(async {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_tcp_auth_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let backend = make_test_backend(temp_dir.clone(), "srv-auth-1");
        let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

        {
            let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
            *s = Some(VaultSession::new_empty("srv-auth-1"));
        }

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
        let cred = client_pair_once(addr, &payload, "known-mob", "Known")
            .await
            .map_err(|e| AppError::InvalidInput(format!("{}: {}", e.code, e.message)))?;

        // 1) Unknown device ID -> UNKNOWN_PEER.
        let fake_key = [0x42u8; SYNC_KEY_LEN];
        let (unknown_init, _) =
            client_build_sync_init(&fake_key, "unknown-mob", "srv-auth-1", now_unix())?;
        let mut s1 = TcpStream::connect(addr).await?;
        write_handshake_frame(&mut s1, MSG_SYNC_INIT, &unknown_init).await?;
        let (k1, b1) = read_handshake_frame(&mut s1).await?;
        assert_eq!(k1, MSG_HANDSHAKE_ERROR);
        let e1: HandshakeErrorBody = serde_json::from_slice(&b1)?;
        assert_eq!(e1.code, "UNKNOWN_PEER");

        // 2) Known device ID with wrong link_key -> AUTH_FAILED.
        let mut bad_key = *cred.link_key;
        bad_key[0] ^= 0xFF;
        let (bad_init, _) =
            client_build_sync_init(&bad_key, "known-mob", "srv-auth-1", now_unix())?;
        let mut s2 = TcpStream::connect(addr).await?;
        write_handshake_frame(&mut s2, MSG_SYNC_INIT, &bad_init).await?;
        let (k2, b2) = read_handshake_frame(&mut s2).await?;
        assert_eq!(k2, MSG_HANDSHAKE_ERROR);
        let e2: HandshakeErrorBody = serde_json::from_slice(&b2)?;
        assert_eq!(e2.code, "AUTH_FAILED");

        let _ = stop_sync_server(&backend, sink).await?;
        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
        })
    }

    #[test]
    fn lan_ipv4_ranking_prioritizes_physical_subnets_over_virtual_and_tun() {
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
        assert_eq!(
            sorted,
            vec![
                "192.168.1.10",
                "10.0.0.5",
                "172.16.2.3",
                "203.0.113.5",
                "100.64.1.2",
                "172.25.0.1",
                "198.18.0.1",
            ]
        );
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
    fn signal_five_persistent_peers_do_not_starve_concurrent_routine_sync() -> AppResult<()> {
        run_async_test(async {
            let temp_dir =
                std::env::temp_dir().join(format!("foliokey_sig5_{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&temp_dir)?;
            let backend = make_test_backend(temp_dir.clone(), "srv-sig-5");
            let sink: Arc<dyn SyncEventSink> = Arc::new(NoopSyncEventSink);

            // Signal handshake must succeed even before vault unlock; register 5 trusted peers directly.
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

            // Keep 5 concurrent signal connections open (> MAX_CONCURRENT_CONNS = 4) while vault is locked.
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

            // Unlock server vault and concurrently trigger peer #1 + execute routine sync on peer #2.
            let now = now_unix();
            let mut server_session = VaultSession::new_empty("srv-sig-5");
            server_session.upsert_entry(make_entry("srv-e1", "GitHub"), now)?;
            {
                let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
                *s = Some(server_session);
                let mut p = backend
                    .active_password
                    .lock()
                    .map_err(|_| AppError::StatePoisoned)?;
                *p = Some(Zeroizing::new("Pass!123456".to_owned()));
            }

            trigger_peer_sync(&backend, "android-peer-1").await?;
            let (sig1_stream, sig1_cipher) = &mut conns[0];
            let (trig_t, trig_plain) =
                read_encrypted_sync_frame(sig1_stream, sig1_cipher).await?;
            assert_eq!(trig_t, SyncFrameType::SyncTrigger);
            let trig_payload: SyncTriggerPayload = serde_json::from_slice(&trig_plain)?;
            assert_eq!(trig_payload.reason, "manual");

            // All 5 signal connections are still held open, yet routine sync completes immediately!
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

            let mut client_sess = VaultSession::new_empty(peer2_id);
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
            write_encrypted_sync_frame(&mut sync_stream, &mut sync_cipher, SyncFrameType::SyncAck, &ack)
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
            {
                let mut s = backend.session.lock().map_err(|_| AppError::StatePoisoned)?;
                *s = Some(VaultSession::new_empty("srv-cas-1"));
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

            // Reconnect with same device ID -> kicks s1 and keeps s2.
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

            // Old connection exit CAS cleanup must NOT remove the newer connection!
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
}
