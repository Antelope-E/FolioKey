use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use foliokey_core::{VaultKeyMaterial, VaultSession};

use crate::clipboard::ClipboardState;
use crate::error::{AppError, AppResult};
use crate::storage::AppSettings;
use crate::sync_server::{
    ActivePairingSession, ActiveSignalPeer, ActiveSyncCancelMap, NonceReplayCache,
    SyncBackendHandle, SyncRuntime, TrustedPeerCache,
};

/// Atomic bundle of active vault session and derived key material so lock/unlock/rekey
/// transitions can never observe a torn half-populated state.
pub struct UnlockedVault {
    pub session: VaultSession,
    pub key_material: VaultKeyMaterial,
}

impl UnlockedVault {
    pub fn lock(self) {
        let Self {
            session,
            key_material,
        } = self;
        session.lock();
        drop(key_material);
    }
}

/// Global application state.
///
/// Strict lock acquisition order across all threads and async tasks:
/// - `settings_op_mutex (async)` -> `io_mutex` -> `unlocked` -> `settings`
/// - `active_pairing` -> `unlocked`
/// - `sync_lifecycle_mutex (async)` serializes server start/stop/shutdown;
/// - `sync_runtime`, `active_pairing`, `online_peers`, `active_sync_cancels`, and `replay_cache`
///   MUST NEVER be held across network I/O, `accept_task` awaits, blocking OS calls, or while
///   locking `io_mutex`.
pub struct AppState {
    pub data_dir: PathBuf,
    pub settings_op_mutex: tauri::async_runtime::Mutex<()>,
    pub sync_lifecycle_mutex: Arc<tokio::sync::Mutex<()>>,
    pub io_mutex: Arc<Mutex<()>>,
    pub unlocked: Arc<Mutex<Option<UnlockedVault>>>,
    pub settings: Arc<Mutex<AppSettings>>,
    pub last_activity_unix: Arc<AtomicU64>,
    pub clipboard: ClipboardState,
    pub shortcut_plugin_ready: AtomicBool,
    pub shortcut_recording: AtomicBool,
    pub shortcut_warning: Mutex<Option<String>>,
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

impl AppState {
    pub fn new(data_dir: PathBuf, settings: AppSettings) -> Self {
        Self {
            data_dir,
            settings_op_mutex: tauri::async_runtime::Mutex::new(()),
            sync_lifecycle_mutex: Arc::new(tokio::sync::Mutex::new(())),
            io_mutex: Arc::new(Mutex::new(())),
            unlocked: Arc::new(Mutex::new(None)),
            settings: Arc::new(Mutex::new(settings)),
            last_activity_unix: Arc::new(AtomicU64::new(now_unix())),
            clipboard: ClipboardState::new(),
            shortcut_plugin_ready: AtomicBool::new(false),
            shortcut_recording: AtomicBool::new(false),
            shortcut_warning: Mutex::new(None),
            sync_runtime: Arc::new(tokio::sync::Mutex::new(SyncRuntime::default())),
            active_pairing: Arc::new(Mutex::new(None)),
            online_peers: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            trusted_peers_cache: Arc::new(RwLock::new(TrustedPeerCache::default())),
            next_peer_epoch: Arc::new(AtomicU64::new(1)),
            active_sync_cancels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_sync_session_id: Arc::new(AtomicU64::new(1)),
            replay_cache: Arc::new(Mutex::new(NonceReplayCache::default())),
            next_signal_conn_id: Arc::new(AtomicU64::new(1)),
            change_notify_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Acquires the stateless I/O serialization lock, healing poison errors automatically.
    pub fn lock_io(&self) -> MutexGuard<'_, ()> {
        self.io_mutex
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn sync_handle(&self) -> SyncBackendHandle {
        SyncBackendHandle {
            data_dir: self.data_dir.clone(),
            sync_lifecycle_mutex: Arc::clone(&self.sync_lifecycle_mutex),
            io_mutex: Arc::clone(&self.io_mutex),
            unlocked: Arc::clone(&self.unlocked),
            settings: Arc::clone(&self.settings),
            sync_runtime: Arc::clone(&self.sync_runtime),
            active_pairing: Arc::clone(&self.active_pairing),
            online_peers: Arc::clone(&self.online_peers),
            trusted_peers_cache: Arc::clone(&self.trusted_peers_cache),
            next_peer_epoch: Arc::clone(&self.next_peer_epoch),
            active_sync_cancels: Arc::clone(&self.active_sync_cancels),
            next_sync_session_id: Arc::clone(&self.next_sync_session_id),
            replay_cache: Arc::clone(&self.replay_cache),
            next_signal_conn_id: Arc::clone(&self.next_signal_conn_id),
            change_notify_seq: Arc::clone(&self.change_notify_seq),
        }
    }

    pub fn touch_activity(&self) {
        self.last_activity_unix.store(now_unix(), Ordering::SeqCst);
    }

    pub fn is_unlocked(&self) -> AppResult<bool> {
        let guard = self.unlocked.lock().map_err(|_| AppError::StatePoisoned)?;
        Ok(guard.is_some())
    }

    /// Locks and zeroizes in-memory vault session, key material, any active pairing session,
    /// and clears any still-owned clipboard token. Recovers poisoned locks so secrets are
    /// always zeroized even after an earlier thread panic.
    pub fn lock_internal(&self) -> AppResult<bool> {
        let mut pairing_guard = self
            .active_pairing
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = pairing_guard.take();
        drop(pairing_guard);

        let taken = {
            let mut unlocked_guard = self
                .unlocked
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            unlocked_guard.take()
        };
        let was_unlocked = if let Some(vault) = taken {
            vault.lock();
            true
        } else {
            false
        };

        self.clipboard.clear_if_owned();
        Ok(was_unlocked)
    }

    pub fn set_shortcut_plugin_ready(&self, ready: bool) {
        self.shortcut_plugin_ready.store(ready, Ordering::SeqCst);
    }

    pub fn is_shortcut_plugin_ready(&self) -> bool {
        self.shortcut_plugin_ready.load(Ordering::SeqCst)
    }

    pub fn set_shortcut_recording(&self, recording: bool) {
        self.shortcut_recording.store(recording, Ordering::SeqCst);
    }

    pub fn is_shortcut_recording(&self) -> bool {
        self.shortcut_recording.load(Ordering::SeqCst)
    }

    pub fn set_shortcut_warning(&self, warning: Option<String>) {
        if let Ok(mut guard) = self.shortcut_warning.lock() {
            *guard = warning;
        }
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
