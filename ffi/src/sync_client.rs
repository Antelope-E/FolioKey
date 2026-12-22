use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use foliokey_core::{
    client_build_pair_init, client_build_signal_init, client_build_sync_init,
    client_finish_pairing, client_finish_signal_handshake, client_finish_sync_handshake,
    decode_handshake_header, encode_handshake_frame, read_frame_body_len,
    read_signal_frame_body_len, HandshakeErrorBody, PairResponseMessage, PairingPayload,
    SyncAcceptMessage, SyncAckPayload, SyncChannelCipher, SyncChannelReceiver, SyncChannelSender,
    SyncFrameType, SyncSnapshotEnvelope, SyncTriggerPayload, DEFAULT_MAX_CLOCK_SKEW_SECS,
    HANDSHAKE_HEADER_LEN, MSG_HANDSHAKE_ERROR, MSG_PAIR_INIT, MSG_PAIR_RESPONSE,
    MSG_SIGNAL_ACCEPT, MSG_SIGNAL_INIT, MSG_SYNC_ACCEPT, MSG_SYNC_INIT, SYNC_KEY_LEN,
};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::types::{FfiError, FfiPairedPeerResult, FfiSignalEvent};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const SIGNAL_BYE_WRITE_TIMEOUT: Duration = Duration::from_millis(100);
const SIGNAL_IDLE_TIMEOUT: Duration = Duration::from_secs(65);
const DEFAULT_HEARTBEAT_INTERVAL_MS: u32 = 25_000;
#[cfg(windows)]
const SIGNAL_POLL_MAX_MS: u64 = 100;
#[cfg(not(windows))]
const SIGNAL_POLL_MAX_MS: u64 = 1_000;
const SIGNAL_POLL_MIN_MS: u64 = 50;

fn map_net_io(err: std::io::Error) -> FfiError {
    FfiError::NetworkError {
        detail: err.to_string(),
    }
}

/// Connects to the first reachable address among `hosts` on `port` using blocking TCP.
pub fn connect_first_reachable(hosts: &[String], port: u16) -> Result<TcpStream, FfiError> {
    if port == 0 {
        return Err(FfiError::InvalidInput {
            detail: "port must be greater than zero".to_owned(),
        });
    }

    let cleaned_hosts: Vec<&str> = hosts
        .iter()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .collect();

    if cleaned_hosts.is_empty() {
        return Err(FfiError::InvalidInput {
            detail: "at least one host is required".to_owned(),
        });
    }

    let mut last_error: Option<String> = None;

    for host in cleaned_hosts {
        let candidates: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, port)]
        } else {
            match (host, port).to_socket_addrs() {
                Ok(iter) => iter.collect(),
                Err(err) => {
                    last_error = Some(format!("{host}:{port}: {err}"));
                    continue;
                }
            }
        };

        if candidates.is_empty() {
            last_error = Some(format!("{host}:{port}: resolved to zero addresses"));
            continue;
        }

        for addr in candidates {
            match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
                Ok(stream) => {
                    stream.set_nodelay(true).map_err(map_net_io)?;
                    stream.set_read_timeout(Some(IO_TIMEOUT)).map_err(map_net_io)?;
                    stream
                        .set_write_timeout(Some(IO_TIMEOUT))
                        .map_err(map_net_io)?;
                    return Ok(stream);
                }
                Err(err) => {
                    last_error = Some(format!("{addr}: {err}"));
                }
            }
        }
    }

    Err(FfiError::NetworkError {
        detail: last_error.unwrap_or_else(|| "unable to connect to any host".to_owned()),
    })
}

fn write_handshake_frame<T: Serialize>(
    stream: &mut TcpStream,
    kind: u8,
    payload: &T,
) -> Result<(), FfiError> {
    let frame = encode_handshake_frame(kind, payload)?;
    stream.write_all(&frame).map_err(map_net_io)?;
    stream.flush().map_err(map_net_io)?;
    Ok(())
}

fn read_handshake_frame(stream: &mut TcpStream) -> Result<(u8, Zeroizing<Vec<u8>>), FfiError> {
    let mut header = [0u8; HANDSHAKE_HEADER_LEN];
    stream.read_exact(&mut header).map_err(map_net_io)?;
    let (kind, len) = decode_handshake_header(header)?;
    let mut body = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut body).map_err(map_net_io)?;
    Ok((kind, body))
}

fn write_wire_bytes(stream: &mut TcpStream, wire_bytes: &[u8]) -> Result<(), FfiError> {
    stream.write_all(wire_bytes).map_err(map_net_io)?;
    stream.flush().map_err(map_net_io)?;
    Ok(())
}

fn write_encrypted_frame(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
    frame_type: SyncFrameType,
    plaintext: &[u8],
) -> Result<(), FfiError> {
    let frame = Zeroizing::new(cipher.seal_frame(frame_type, plaintext)?);
    write_wire_bytes(stream, &frame)
}

fn write_encrypted_sender_frame(
    stream: &mut TcpStream,
    sender: &mut SyncChannelSender,
    frame_type: SyncFrameType,
    plaintext: &[u8],
) -> Result<(), FfiError> {
    let frame = Zeroizing::new(sender.seal_frame(frame_type, plaintext)?);
    write_wire_bytes(stream, &frame)
}

fn read_encrypted_frame(
    stream: &mut TcpStream,
    cipher: &mut SyncChannelCipher,
) -> Result<(SyncFrameType, Zeroizing<Vec<u8>>), FfiError> {
    let mut len_prefix = [0u8; 4];
    stream.read_exact(&mut len_prefix).map_err(map_net_io)?;
    let body_len = read_frame_body_len(len_prefix)?;
    let mut body = Zeroizing::new(vec![0u8; body_len]);
    stream.read_exact(&mut body).map_err(map_net_io)?;
    let (frame_type, plain) = cipher.open_frame(&body)?;
    Ok((frame_type, plain))
}

fn map_remote_error_body(bytes: &[u8]) -> FfiError {
    match serde_json::from_slice::<HandshakeErrorBody>(bytes) {
        Ok(body) => match body.code.as_str() {
            "VAULT_LOCKED" => FfiError::RemoteVaultLocked,
            "PAIRING_EXPIRED" => FfiError::PairingExpired,
            "AUTH_FAILED" => FfiError::SyncAuthFailed,
            _ => FfiError::ProtocolError {
                detail: format!("{}: {}", body.code, body.message),
            },
        },
        Err(err) => FfiError::ProtocolError {
            detail: format!("malformed remote error frame: {err}"),
        },
    }
}

/// Runs the `v1` pairing handshake against a desktop host from a scanned `foliokey-pair://` URI.
pub fn execute_pairing(
    uri: &str,
    client_device_id: &str,
    client_device_name: &str,
    now_unix: u64,
) -> Result<FfiPairedPeerResult, FfiError> {
    let payload = PairingPayload::from_uri(uri)?;
    if payload.is_expired(now_unix) {
        return Err(FfiError::PairingExpired);
    }

    let (init_msg, client_state) =
        client_build_pair_init(&payload, client_device_id, client_device_name, now_unix)?;

    let mut stream = connect_first_reachable(&payload.hosts, payload.port)?;
    write_handshake_frame(&mut stream, MSG_PAIR_INIT, &init_msg)?;

    let (kind, body) = read_handshake_frame(&mut stream)?;
    if kind == MSG_HANDSHAKE_ERROR {
        return Err(map_remote_error_body(&body));
    }
    if kind != MSG_PAIR_RESPONSE {
        return Err(FfiError::ProtocolError {
            detail: format!("unexpected pairing response frame kind: 0x{kind:02x}"),
        });
    }

    let resp: PairResponseMessage =
        serde_json::from_slice(&body).map_err(|e| FfiError::ProtocolError {
            detail: format!("invalid PairResponseMessage: {e}"),
        })?;
    let cred = client_finish_pairing(client_state, &resp)?;

    Ok(FfiPairedPeerResult {
        peer_device_id: cred.peer_device_id.clone(),
        peer_device_name: cred.peer_device_name.clone(),
        link_key: cred.link_key.to_vec(),
        paired_at_unix: now_unix,
    })
}

/// Holds an authenticated encrypted TCP channel waiting to send final `SyncAckPayload::ok()`.
pub struct SyncExchangeConnection {
    stream: TcpStream,
    cipher: SyncChannelCipher,
}

impl SyncExchangeConnection {
    /// Sends the final encrypted `SyncAckPayload::ok()` acknowledgement after local persistence.
    pub fn send_ack(mut self) -> Result<(), FfiError> {
        let ack_bytes = Zeroizing::new(serde_json::to_vec(&SyncAckPayload::ok()).map_err(|e| {
            FfiError::ProtocolError {
                detail: format!("failed to serialize SyncAckPayload: {e}"),
            }
        })?);
        write_encrypted_frame(
            &mut self.stream,
            &mut self.cipher,
            SyncFrameType::SyncAck,
            &ack_bytes,
        )
    }
}

/// Completes the `v1` routine sync handshake, uploads the local snapshot envelope, and returns the
/// server's merged snapshot envelope together with the open channel to acknowledge once persisted.
pub fn execute_sync_exchange(
    hosts: &[String],
    port: u16,
    local_device_id: &str,
    expected_server_device_id: &str,
    link_key: &[u8; SYNC_KEY_LEN],
    local_envelope_bytes: &[u8],
    now_unix: u64,
) -> Result<(SyncSnapshotEnvelope, SyncExchangeConnection), FfiError> {
    let (init_msg, client_state) = client_build_sync_init(
        link_key,
        local_device_id,
        expected_server_device_id,
        now_unix,
    )?;

    let mut stream = connect_first_reachable(hosts, port)?;
    write_handshake_frame(&mut stream, MSG_SYNC_INIT, &init_msg)?;

    let (kind, body) = read_handshake_frame(&mut stream)?;
    if kind == MSG_HANDSHAKE_ERROR {
        return Err(map_remote_error_body(&body));
    }
    if kind != MSG_SYNC_ACCEPT {
        return Err(FfiError::ProtocolError {
            detail: format!("unexpected sync accept frame kind: 0x{kind:02x}"),
        });
    }

    let accept: SyncAcceptMessage =
        serde_json::from_slice(&body).map_err(|e| FfiError::ProtocolError {
            detail: format!("invalid SyncAcceptMessage: {e}"),
        })?;
    let mut cipher =
        client_finish_sync_handshake(client_state, &accept, now_unix, DEFAULT_MAX_CLOCK_SKEW_SECS)?;

    write_encrypted_frame(
        &mut stream,
        &mut cipher,
        SyncFrameType::SnapshotEnvelope,
        local_envelope_bytes,
    )?;

    let (frame_type, plain) = read_encrypted_frame(&mut stream, &mut cipher)?;
    match frame_type {
        SyncFrameType::SnapshotEnvelope => {
            let remote_env = SyncSnapshotEnvelope::decode_and_validate(&plain)?;
            if remote_env.device_id != expected_server_device_id {
                return Err(FfiError::SyncAuthFailed);
            }
            Ok((remote_env, SyncExchangeConnection { stream, cipher }))
        }
        SyncFrameType::SyncError => Err(map_remote_error_body(&plain)),
        SyncFrameType::SyncAck => Err(FfiError::ProtocolError {
            detail: "unexpected SyncAck frame from server".to_owned(),
        }),
        other => Err(FfiError::ProtocolError {
            detail: format!("unexpected sync frame type: {other:?}"),
        }),
    }
}

struct SignalSendState {
    stream: TcpStream,
    cipher: SyncChannelSender,
    last_ping_sent: Instant,
}

struct SignalRecvState {
    stream: TcpStream,
    cipher: SyncChannelReceiver,
    last_inbound: Instant,
}

/// Persistent authenticated TCP connection for reverse LAN signaling with full-duplex
/// send/receive separation and immediate shutdown wakeups.
pub struct SignalConnection {
    closed: AtomicBool,
    shutdown_stream: TcpStream,
    sender: Mutex<SignalSendState>,
    receiver: Mutex<SignalRecvState>,
}

impl SignalConnection {
    /// Connects to the first reachable desktop host and completes the domain-separated
    /// `MSG_SIGNAL_INIT` / `MSG_SIGNAL_ACCEPT` handshake.
    pub fn connect(
        hosts: &[String],
        port: u16,
        local_device_id: &str,
        expected_server_device_id: &str,
        link_key: &[u8; SYNC_KEY_LEN],
        now_unix: u64,
    ) -> Result<Self, FfiError> {
        let (init_msg, client_state) = client_build_signal_init(
            link_key,
            local_device_id,
            expected_server_device_id,
            now_unix,
        )?;

        let mut stream = connect_first_reachable(hosts, port)?;
        write_handshake_frame(&mut stream, MSG_SIGNAL_INIT, &init_msg)?;

        let (kind, body) = read_handshake_frame(&mut stream)?;
        if kind == MSG_HANDSHAKE_ERROR {
            return Err(map_remote_error_body(&body));
        }
        if kind != MSG_SIGNAL_ACCEPT {
            return Err(FfiError::ProtocolError {
                detail: format!("unexpected signal accept frame kind: 0x{kind:02x}"),
            });
        }

        let accept: SyncAcceptMessage =
            serde_json::from_slice(&body).map_err(|e| FfiError::ProtocolError {
                detail: format!("invalid SyncAcceptMessage on signal channel: {e}"),
            })?;
        let cipher = client_finish_signal_handshake(
            client_state,
            &accept,
            now_unix,
            DEFAULT_MAX_CLOCK_SKEW_SECS,
        )?;
        let (send_cipher, recv_cipher) = cipher.into_split();

        let send_stream = stream.try_clone().map_err(map_net_io)?;
        let shutdown_stream = stream.try_clone().map_err(map_net_io)?;
        let now_inst = Instant::now();

        Ok(Self {
            closed: AtomicBool::new(false),
            shutdown_stream,
            sender: Mutex::new(SignalSendState {
                stream: send_stream,
                cipher: send_cipher,
                last_ping_sent: now_inst,
            }),
            receiver: Mutex::new(SignalRecvState {
                stream,
                cipher: recv_cipher,
                last_inbound: now_inst,
            }),
        })
    }

    fn send_frame(&self, frame_type: SyncFrameType, plaintext: &[u8], update_ping: bool) -> Result<(), FfiError> {
        let mut guard = self.sender.lock().map_err(|_| FfiError::InternalError {
            detail: "signal sender lock poisoned".to_owned(),
        })?;
        let SignalSendState {
            stream,
            cipher,
            last_ping_sent,
        } = &mut *guard;
        write_encrypted_sender_frame(stream, cipher, frame_type, plaintext)?;
        if update_ping {
            *last_ping_sent = Instant::now();
        }
        Ok(())
    }

    fn maybe_send_heartbeat(&self, heartbeat_interval: Duration) -> Result<(), FfiError> {
        let mut guard = self.sender.lock().map_err(|_| FfiError::InternalError {
            detail: "signal sender lock poisoned".to_owned(),
        })?;
        if guard.last_ping_sent.elapsed() >= heartbeat_interval {
            let SignalSendState {
                stream,
                cipher,
                last_ping_sent,
            } = &mut *guard;
            write_encrypted_sender_frame(stream, cipher, SyncFrameType::Ping, &[])?;
            *last_ping_sent = Instant::now();
        }
        Ok(())
    }

    /// Blocks until the next signaling event arrives or [`SignalConnection::disconnect`] is called.
    pub fn next_event(&self, heartbeat_interval_ms: u32) -> Result<FfiSignalEvent, FfiError> {
        if self.closed.load(Ordering::SeqCst) {
            return Ok(FfiSignalEvent::Closed);
        }

        let effective_hb_ms = if heartbeat_interval_ms == 0 {
            DEFAULT_HEARTBEAT_INTERVAL_MS
        } else {
            heartbeat_interval_ms
        };
        let heartbeat_interval = Duration::from_millis(u64::from(effective_hb_ms));
        let poll_timeout = Duration::from_millis(
            (u64::from(effective_hb_ms) / 2).clamp(SIGNAL_POLL_MIN_MS, SIGNAL_POLL_MAX_MS),
        );

        let mut recv_guard = self.receiver.lock().map_err(|_| FfiError::InternalError {
            detail: "signal receiver lock poisoned".to_owned(),
        })?;
        recv_guard
            .stream
            .set_read_timeout(Some(poll_timeout))
            .map_err(map_net_io)?;

        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Ok(FfiSignalEvent::Closed);
            }

            let mut len_prefix = [0u8; 4];
            if !self.read_exact_interruptible(&mut recv_guard, &mut len_prefix, heartbeat_interval)?
            {
                return Ok(FfiSignalEvent::Closed);
            }
            let body_len = read_signal_frame_body_len(len_prefix)?;
            let mut body = Zeroizing::new(vec![0u8; body_len]);
            if !self.read_exact_interruptible(&mut recv_guard, &mut body, heartbeat_interval)? {
                return Ok(FfiSignalEvent::Closed);
            }

            let (frame_type, plain) = recv_guard.cipher.open_frame(&body)?;
            recv_guard.last_inbound = Instant::now();

            match frame_type {
                SyncFrameType::SyncTrigger => {
                    let payload: SyncTriggerPayload =
                        serde_json::from_slice(&plain).map_err(|e| FfiError::ProtocolError {
                            detail: format!("invalid SyncTriggerPayload: {e}"),
                        })?;
                    return Ok(FfiSignalEvent::SyncTrigger {
                        trigger_id: payload.trigger_id,
                        reason: payload.reason,
                        triggered_at_unix: payload.triggered_at_unix,
                    });
                }
                SyncFrameType::Pong => {
                    return Ok(FfiSignalEvent::HeartbeatAck);
                }
                SyncFrameType::Ping => {
                    self.send_frame(SyncFrameType::Pong, &[], false)?;
                }
                SyncFrameType::Bye => {
                    self.closed.store(true, Ordering::SeqCst);
                    let _ = self.shutdown_stream.shutdown(Shutdown::Both);
                    return Ok(FfiSignalEvent::Closed);
                }
                SyncFrameType::SyncError => {
                    self.closed.store(true, Ordering::SeqCst);
                    let _ = self.shutdown_stream.shutdown(Shutdown::Both);
                    return Err(map_remote_error_body(&plain));
                }
                other => {
                    return Err(FfiError::ProtocolError {
                        detail: format!("unexpected frame type on signal channel: {other:?}"),
                    });
                }
            }
        }
    }

    fn read_exact_interruptible(
        &self,
        recv_guard: &mut SignalRecvState,
        buf: &mut [u8],
        heartbeat_interval: Duration,
    ) -> Result<bool, FfiError> {
        let mut pos = 0usize;
        while pos < buf.len() {
            if self.closed.load(Ordering::SeqCst) {
                return Ok(false);
            }
            if recv_guard.last_inbound.elapsed() >= SIGNAL_IDLE_TIMEOUT {
                return Err(FfiError::NetworkError {
                    detail: "signal channel idle timeout exceeded (65s without inbound frame)"
                        .to_owned(),
                });
            }
            self.maybe_send_heartbeat(heartbeat_interval)?;

            match recv_guard.stream.read(&mut buf[pos..]) {
                Ok(0) => {
                    if self.closed.load(Ordering::SeqCst) {
                        return Ok(false);
                    }
                    return Err(FfiError::NetworkError {
                        detail: "signal stream closed unexpectedly by peer".to_owned(),
                    });
                }
                Ok(n) => {
                    pos += n;
                }
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) => {
                    if self.closed.load(Ordering::SeqCst) {
                        return Ok(false);
                    }
                    return Err(map_net_io(err));
                }
            }
        }
        Ok(true)
    }

    /// Marks the connection closed, best-effort sends `Bye` without blocking on lock contention
    /// (using a 100ms write timeout), and immediately shuts down the TCP socket so any thread
    /// blocked in `next_event` wakes up cleanly.
    pub fn disconnect(&self) {
        let was_closed = self.closed.swap(true, Ordering::SeqCst);
        if !was_closed {
            if let Ok(mut guard) = self.sender.try_lock() {
                let SignalSendState { stream, cipher, .. } = &mut *guard;
                let _ = stream.set_write_timeout(Some(SIGNAL_BYE_WRITE_TIMEOUT));
                let _ = write_encrypted_sender_frame(stream, cipher, SyncFrameType::Bye, &[]);
            }
            let _ = self.shutdown_stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for SignalConnection {
    fn drop(&mut self) {
        self.disconnect();
    }
}
