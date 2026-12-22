use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use foliokey_core::VaultSession;
use zeroize::Zeroizing;

use crate::clipboard::ClipboardState;
use crate::error::{AppError, AppResult};
use crate::storage::AppSettings;
use crate::sync_server::{ActivePairingSession, ActiveSignalPeer, SyncBackendHandle, SyncRuntime};

/// Global application state.
///
/// Strict lock acquisition order across all threads and async tasks:
/// `settings_op_mutex (async)` -> `io_mutex` -> `session` -> `active_password` -> `settings`.
/// `sync_lifecycle_mutex (async)` serializes server start/stop/shutdown;
/// `sync_runtime`, `active_pairing`, and `online_peers` MUST NEVER be held across network I/O,
/// `accept_task` awaits, blocking OS calls, or while locking `io_mutex`/`session`.
pub struct AppState {
    pub data_dir: PathBuf,
    pub settings_op_mutex: tauri::async_runtime::Mutex<()>,
    pub sync_lifecycle_mutex: Arc<tokio::sync::Mutex<()>>,
    pub io_mutex: Arc<Mutex<()>>,
    pub session: Arc<Mutex<Option<VaultSession>>>,
    pub active_password: Arc<Mutex<Option<Zeroizing<String>>>>,
    pub settings: Arc<Mutex<AppSettings>>,
    pub last_activity_unix: Arc<AtomicU64>,
    pub clipboard: ClipboardState,
    pub shortcut_plugin_ready: AtomicBool,
    pub shortcut_warning: Mutex<Option<String>>,
    pub sync_runtime: Arc<tokio::sync::Mutex<SyncRuntime>>,
    pub active_pairing: Arc<Mutex<Option<ActivePairingSession>>>,
    pub online_peers: Arc<tokio::sync::Mutex<HashMap<String, ActiveSignalPeer>>>,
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
            session: Arc::new(Mutex::new(None)),
            active_password: Arc::new(Mutex::new(None)),
            settings: Arc::new(Mutex::new(settings)),
            last_activity_unix: Arc::new(AtomicU64::new(now_unix())),
            clipboard: ClipboardState::new(),
            shortcut_plugin_ready: AtomicBool::new(false),
            shortcut_warning: Mutex::new(None),
            sync_runtime: Arc::new(tokio::sync::Mutex::new(SyncRuntime::default())),
            active_pairing: Arc::new(Mutex::new(None)),
            online_peers: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            next_signal_conn_id: Arc::new(AtomicU64::new(1)),
            change_notify_seq: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn sync_handle(&self) -> SyncBackendHandle {
        SyncBackendHandle {
            data_dir: self.data_dir.clone(),
            sync_lifecycle_mutex: Arc::clone(&self.sync_lifecycle_mutex),
            io_mutex: Arc::clone(&self.io_mutex),
            session: Arc::clone(&self.session),
            active_password: Arc::clone(&self.active_password),
            settings: Arc::clone(&self.settings),
            last_activity_unix: Arc::clone(&self.last_activity_unix),
            sync_runtime: Arc::clone(&self.sync_runtime),
            active_pairing: Arc::clone(&self.active_pairing),
            online_peers: Arc::clone(&self.online_peers),
            next_signal_conn_id: Arc::clone(&self.next_signal_conn_id),
            change_notify_seq: Arc::clone(&self.change_notify_seq),
        }
    }

    pub fn touch_activity(&self) {
        self.last_activity_unix.store(now_unix(), Ordering::SeqCst);
    }

    pub fn is_unlocked(&self) -> AppResult<bool> {
        let guard = self.session.lock().map_err(|_| AppError::StatePoisoned)?;
        Ok(guard.is_some())
    }

    /// Locks and zeroizes in-memory vault session, master password, any active pairing session,
    /// and clears any still-owned clipboard token. Returns `true` if a session was previously unlocked.
    pub fn lock_internal(&self) -> AppResult<bool> {
        // Always purge active pairing session first so no pairing token survives lock/exit.
        if let Ok(mut pairing_guard) = self.active_pairing.lock() {
            let _ = pairing_guard.take();
        }

        let was_unlocked = {
            let mut sess_guard = self.session.lock().map_err(|_| AppError::StatePoisoned)?;
            if let Some(session) = sess_guard.take() {
                session.lock();
                true
            } else {
                false
            }
        };

        {
            let mut pass_guard = self
                .active_password
                .lock()
                .map_err(|_| AppError::StatePoisoned)?;
            // `Zeroizing<String>` wipes its buffer automatically on drop.
            let _ = pass_guard.take();
        }

        self.clipboard.clear_if_owned();
        Ok(was_unlocked)
    }

    pub fn set_shortcut_plugin_ready(&self, ready: bool) {
        self.shortcut_plugin_ready.store(ready, Ordering::SeqCst);
    }

    pub fn is_shortcut_plugin_ready(&self) -> bool {
        self.shortcut_plugin_ready.load(Ordering::SeqCst)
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
