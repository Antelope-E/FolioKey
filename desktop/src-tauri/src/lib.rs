#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod autostart;
mod clipboard;
mod commands;
mod dpapi;
mod error;
mod state;
mod storage;
mod sync_peers;
mod sync_server;
mod updater;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock, TryLockError};
use std::thread;
use std::time::Duration;

use chrono::Utc;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{Emitter, Manager, RunEvent, Theme, WebviewWindow, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::commands::{show_main_window, toggle_main_window};
use crate::state::{now_unix, AppState};
use crate::storage::{load_or_init_settings, vault_exists};

const MAX_CRASH_LOG_BYTES: usize = 64 * 1024;
const CRASH_LOG_TAIL_KEEP_BYTES: usize = 32 * 1024;
const CRASH_SUMMARY_MAX_CHARS: usize = 200;

static CRASH_LOG_DIR: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
pub(crate) static CRASH_LOG_LOCK: Mutex<()> = Mutex::new(());

fn set_crash_log_dir(dir: Option<PathBuf>) {
    let slot = CRASH_LOG_DIR.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = dir;
    }
}

fn current_crash_log_dir() -> Option<PathBuf> {
    CRASH_LOG_DIR
        .get()
        .and_then(|slot| slot.lock().ok().and_then(|guard| guard.clone()))
}

fn seed_default_crash_log_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("com.antelopee.foliokey"))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn extract_basename(file: &str) -> &str {
    let name = file.rsplit(['/', '\\']).next().unwrap_or("unknown");
    if name.is_empty() {
        "unknown"
    } else {
        name
    }
}

fn looks_like_sensitive_uri_start(chars: &[char], idx: usize) -> bool {
    let slice: String = chars[idx..chars.len().min(idx + 16)].iter().collect();
    let lower = slice.to_ascii_lowercase();
    lower.starts_with("otpauth://") || lower.starts_with("foliokey-pair://")
}

fn looks_like_path_start(chars: &[char], idx: usize) -> bool {
    if idx + 2 < chars.len()
        && chars[idx].is_ascii_alphabetic()
        && chars[idx + 1] == ':'
        && (chars[idx + 2] == '\\' || chars[idx + 2] == '/')
    {
        return true;
    }
    let slice: String = chars[idx..chars.len().min(idx + 16)].iter().collect();
    let lower = slice.to_ascii_lowercase();
    lower.starts_with("\\users\\")
        || lower.starts_with("/users/")
        || lower.starts_with("/home/")
        || lower.starts_with("\\\\?\\")
        || lower.starts_with("file://")
        || lower.starts_with("otpauth://")
        || lower.starts_with("foliokey-pair://")
}

fn redact_sensitive_runs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        if looks_like_sensitive_uri_start(&chars, i) {
            out.push_str("<redacted>");
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(
                    chars[i],
                    '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>'
                )
            {
                i += 1;
            }
            continue;
        }
        if looks_like_path_start(&chars, i) {
            out.push_str("<path>");
            while i < chars.len()
                && !matches!(
                    chars[i],
                    '\n' | '\r' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>'
                )
            {
                i += 1;
            }
            continue;
        }

        let ch = chars[i];
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '+' | '/' | '-' | '.') {
            let start = i;
            while i < chars.len()
                && (chars[i].is_ascii_alphanumeric()
                    || matches!(chars[i], '_' | '+' | '/' | '-' | '.' | '@'))
            {
                i += 1;
            }
            if i.saturating_sub(start) >= 14 {
                while i < chars.len() && chars[i] == '=' {
                    i += 1;
                }
            }
            let token: String = chars[start..i].iter().collect();
            if let Some(at_pos) = token.find('@') {
                if at_pos > 0 && token[at_pos + 1..].contains('.') {
                    out.push_str("<email>");
                    continue;
                }
            }
            let lower = token.to_ascii_lowercase();
            if lower.contains("\\users\\") || lower.contains("/users/") || lower.contains("/home/") {
                out.push_str("<path>");
                continue;
            }
            let all_digits = !token.is_empty() && token.chars().all(|c| c.is_ascii_digit());
            if all_digits && token.len() >= 5 {
                out.push_str("<redacted>");
                continue;
            }
            let is_long_secret = token.len() >= 16
                && token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'));
            if is_long_secret {
                out.push_str("<redacted>");
                continue;
            }
            out.push_str(&token);
            continue;
        }

        out.push(ch);
        i += 1;
    }

    out
}

fn sanitize_crash_text(raw: &str) -> String {
    let redacted = redact_sensitive_runs(raw);
    let single_line: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = single_line.split_whitespace().collect::<Vec<&str>>().join(" ");
    let truncated: String = collapsed.chars().take(CRASH_SUMMARY_MAX_CHARS).collect();
    if truncated.is_empty() {
        "no_detail".to_owned()
    } else {
        truncated
    }
}

fn read_bounded_tail(path: &Path, max_tail: usize) -> Vec<u8> {
    if max_tail == 0 {
        return Vec::new();
    }
    let Ok(mut file) = File::open(path) else {
        return Vec::new();
    };
    let Ok(meta) = file.metadata() else {
        return Vec::new();
    };
    let file_len = meta.len();
    let tail_cap = file_len.min(max_tail as u64);
    if tail_cap == 0 {
        return Vec::new();
    }
    let truncated = file_len > tail_cap;
    if truncated {
        let Ok(offset) = i64::try_from(tail_cap) else {
            return Vec::new();
        };
        if file.seek(SeekFrom::End(-offset)).is_err() {
            return Vec::new();
        }
    }
    let mut buf = Vec::with_capacity(tail_cap as usize);
    if file.take(tail_cap).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    if !truncated {
        return buf;
    }
    let utf8_start = buf
        .iter()
        .position(|&b| (b & 0xC0) != 0x80)
        .unwrap_or(buf.len());
    let sliced = &buf[utf8_start..];
    match sliced.iter().position(|&b| b == b'\n') {
        Some(pos) if pos + 1 < sliced.len() => sliced[pos + 1..].to_vec(),
        _ => Vec::new(),
    }
}

fn append_redacted_crash_log_inner(
    dir: &Path,
    kind: &str,
    thread_name: &str,
    location: &str,
    raw_summary: &str,
) {
    let _ = fs::create_dir_all(dir);
    let path = dir.join("crash.log");
    let ts = Utc::now().to_rfc3339();
    let version = env!("CARGO_PKG_VERSION");
    let safe_thread = sanitize_crash_text(thread_name);
    let safe_kind = sanitize_crash_text(kind);
    let safe_loc = sanitize_crash_text(location);
    let safe_summary = sanitize_crash_text(raw_summary);
    let entry = format!(
        "[{ts}] [v{version}] [thread={safe_thread}] [kind={safe_kind}] [loc={safe_loc}] {safe_summary}\n"
    );
    let entry_bytes = entry.as_bytes();

    if let Ok(meta) = fs::metadata(&path) {
        if meta.len().saturating_add(entry_bytes.len() as u64) > MAX_CRASH_LOG_BYTES as u64 {
            let max_tail = CRASH_LOG_TAIL_KEEP_BYTES
                .min(MAX_CRASH_LOG_BYTES.saturating_sub(entry_bytes.len()));
            let tail = read_bounded_tail(&path, max_tail);
            let mut combined = Vec::with_capacity(tail.len().saturating_add(entry_bytes.len()));
            combined.extend_from_slice(&tail);
            if combined.len().saturating_add(entry_bytes.len()) <= MAX_CRASH_LOG_BYTES {
                combined.extend_from_slice(entry_bytes);
                let _ = fs::write(&path, &combined);
            } else {
                let capped_len = entry_bytes.len().min(MAX_CRASH_LOG_BYTES);
                let _ = fs::write(&path, &entry_bytes[..capped_len]);
            }
            return;
        }
    }

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(entry_bytes);
    }
}

fn append_redacted_crash_log(
    dir: &Path,
    kind: &str,
    thread_name: &str,
    location: &str,
    raw_summary: &str,
) {
    let _crash_guard = match CRASH_LOG_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(TryLockError::WouldBlock) => return,
    };

    append_redacted_crash_log_inner(dir, kind, thread_name, location, raw_summary);
}

fn format_panic_payload(info: &PanicHookInfo<'_>) -> String {
    if let Some(s) = info.payload().downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = info.payload().downcast_ref::<String>() {
        s.clone()
    } else {
        "panic_payload_redacted".to_owned()
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let current = thread::current();
        let thread_name = current.name().unwrap_or("unnamed");
        let location = match info.location() {
            Some(loc) => format!("{}:{}:{}", extract_basename(loc.file()), loc.line(), loc.column()),
            None => "unknown".to_owned(),
        };
        let summary = format_panic_payload(info);
        if let Some(dir) = current_crash_log_dir() {
            append_redacted_crash_log(&dir, "panic", thread_name, &location, &summary);
        }
        eprintln!(
            "FolioKey panic [thread={thread_name}] [loc={location}]: {}",
            sanitize_crash_text(&summary)
        );
    }));
}

fn record_startup_error(loc: &str, err: &str) {
    if let Some(dir) = current_crash_log_dir() {
        append_redacted_crash_log(&dir, "startup_error", "main", loc, err);
    }
    eprintln!("FolioKey startup error [{loc}]: {}", sanitize_crash_text(err));
}

/// Resolves the effective dark/light theme and applies both the window background color
/// and Windows DWM caption attributes to `window`. Returns the resolved `is_dark`.
pub(crate) fn apply_windows_titlebar_theme(window: &WebviewWindow, theme_mode: &str) -> bool {
    let is_dark = match theme_mode.trim() {
        "dark" => true,
        "light" => false,
        _ => !matches!(window.theme(), Ok(Theme::Light)),
    };

    let bg_color = if is_dark {
        Color(15, 17, 21, 255)
    } else {
        Color(244, 246, 249, 255)
    };
    let _ = window.set_background_color(Some(bg_color));

    #[cfg(windows)]
    apply_dwm_attributes_windows(window, is_dark);

    is_dark
}

#[cfg(windows)]
fn apply_dwm_attributes_windows(window: &WebviewWindow, is_dark: bool) {
    use core::ffi::c_void;
    use std::mem::size_of;

    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Dwm::{
        DwmSetWindowAttribute, DWMWA_CAPTION_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DWMWINDOWATTRIBUTE,
    };

    let Ok(raw_hwnd) = window.hwnd() else {
        return;
    };
    if raw_hwnd.0.is_null() {
        return;
    }
    let hwnd = HWND(raw_hwnd.0 as *mut c_void);

    let dark_mode: u32 = if is_dark { 1 } else { 0 };
    // Safety: `dark_mode` and `caption_color` are valid stack `u32` values for the duration of this call.
    unsafe {
        if DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            (&dark_mode as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        )
        .is_err()
        {
            // Fallback attribute ID 19 for older Windows 10 builds; ignore silently if unsupported.
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(19),
                (&dark_mode as *const u32).cast::<c_void>(),
                size_of::<u32>() as u32,
            );
        }

        // Win32 COLORREF is 0x00BBGGRR; `#0f1115` -> 0x0015110F, `#f4f6f9` -> 0x00F9F6F4.
        let caption_color: u32 = if is_dark { 0x0015110F } else { 0x00F9F6F4 };
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption_color as *const u32).cast::<c_void>(),
            size_of::<u32>() as u32,
        );
    }
}

pub(crate) fn is_global_shortcut_ready(app: &tauri::AppHandle) -> bool {
    let flag_ready = app
        .try_state::<AppState>()
        .is_some_and(|state| state.is_shortcut_plugin_ready());
    let plugin_managed = app
        .try_state::<tauri_plugin_global_shortcut::GlobalShortcut<tauri::Wry>>()
        .is_some();
    flag_ready && plugin_managed
}

/// Registers the configured global shortcut cleanly, recording any conflict into `shortcut_warning`
/// without blocking application startup or vault creation.
pub(crate) fn register_configured_global_shortcut(app: &tauri::AppHandle, shortcut_str: &str) {
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let trimmed = shortcut_str.trim();
    if trimmed.is_empty() {
        state.set_shortcut_warning(None);
        return;
    }

    if !is_global_shortcut_ready(app) {
        let has_warning = state
            .shortcut_warning
            .lock()
            .ok()
            .is_some_and(|g| g.is_some());
        if !has_warning {
            state.set_shortcut_warning(Some(
                "全局快捷键插件未就绪，已跳过快捷键注册".to_owned(),
            ));
        }
        return;
    }

    match trimmed.parse::<Shortcut>() {
        Ok(parsed) => {
            if let Err(err) = app.global_shortcut().register(parsed) {
                state.set_shortcut_warning(Some(format!(
                    "全局快捷键 \"{trimmed}\" 注册失败（可能已被占用），可在设置中更换或关闭: {err}"
                )));
            } else {
                state.set_shortcut_warning(None);
            }
        }
        Err(err) => {
            state.set_shortcut_warning(Some(format!(
                "全局快捷键 \"{trimmed}\" 格式无效，可在设置中调整: {err}"
            )));
        }
    }
}

fn setup_system_tray(app: &tauri::App) -> tauri::Result<()> {
    let show_item = MenuItemBuilder::with_id("tray_show", "显示主窗口").build(app)?;
    let lock_item = MenuItemBuilder::with_id("tray_lock", "立即锁定").build(app)?;
    let quit_item = MenuItemBuilder::with_id("tray_quit", "退出").build(app)?;

    let menu = MenuBuilder::new(app)
        .items(&[&show_item, &lock_item, &quit_item])
        .build()?;

    let mut builder = TrayIconBuilder::with_id("foliokey-tray")
        .menu(&menu)
        .tooltip("FolioKey")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "tray_show" => {
                show_main_window(app);
            }
            "tray_lock" => {
                let state = app.state::<AppState>();
                if let Ok(true) = state.lock_internal() {
                    let _ = app.emit("vault-locked", "tray");
                }
            }
            "tray_quit" => {
                let state = app.state::<AppState>();
                let _ = state.lock_internal();
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => {
                show_main_window(tray.app_handle());
            }
            _ => {}
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    let _tray = builder.build(app)?;
    Ok(())
}

fn init_global_shortcut_plugin(app: &tauri::App) {
    let plugin = tauri_plugin_global_shortcut::Builder::new()
        .with_handler(|app_handle, _shortcut, event| {
            if event.state() == ShortcutState::Pressed {
                toggle_main_window(app_handle);
            }
        })
        .build();

    let state = app.state::<AppState>();
    match app.handle().plugin(plugin) {
        Ok(()) => {
            state.set_shortcut_plugin_ready(true);
        }
        Err(err) => {
            state.set_shortcut_plugin_ready(false);
            state.set_shortcut_warning(Some(format!("全局快捷键插件初始化失败: {err}")));
        }
    }
}

fn spawn_auto_lock_watcher(app_handle: tauri::AppHandle) {
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(5));
        let state = app_handle.state::<AppState>();
        let unlocked = state.is_unlocked().unwrap_or(false);
        if !unlocked {
            continue;
        }

        let auto_lock_minutes = state
            .settings
            .lock()
            .map(|s| s.auto_lock_minutes)
            .unwrap_or(5);
        if auto_lock_minutes == 0 {
            continue;
        }

        let timeout_secs = u64::from(auto_lock_minutes).saturating_mul(60);
        let last = state.last_activity_unix.load(Ordering::SeqCst);
        let elapsed = now_unix().saturating_sub(last);
        if elapsed >= timeout_secs {
            if let Ok(true) = state.lock_internal() {
                let _ = app_handle.emit("vault-locked", "idle_timeout");
            }
        }
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    set_crash_log_dir(seed_default_crash_log_dir());
    install_panic_hook();

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = match app.path().app_data_dir() {
                Ok(dir) => dir,
                Err(err) => {
                    record_startup_error("setup.app_data_dir", &err.to_string());
                    return Err(err.into());
                }
            };
            set_crash_log_dir(Some(data_dir.clone()));
            let has_vault = vault_exists(&data_dir);
            let settings = match load_or_init_settings(&data_dir) {
                Ok(s) => s,
                Err(e) => {
                    let msg = e.to_string();
                    record_startup_error("setup.load_settings", &msg);
                    return Err(std::io::Error::new(std::io::ErrorKind::Other, msg).into());
                }
            };
            let shortcut_cfg = settings.global_shortcut.clone();
            let theme_mode = settings.theme_mode.clone();
            let launch_at_startup = settings.launch_at_startup;
            let silent_start = settings.silent_start;

            app.manage(AppState::new(data_dir, settings));

            if launch_at_startup {
                let _ = autostart::sync_existing_autostart_path_if_drifted();
            }

            let _launched_via_autostart =
                std::env::args().any(|arg| arg == autostart::AUTOSTART_ARG);

            if let Some(main_window) = app.get_webview_window("main") {
                apply_windows_titlebar_theme(&main_window, &theme_mode);
                if let Some(icon) = app.default_window_icon() {
                    let _ = main_window.set_icon(icon.clone());
                }
                if !silent_start {
                    let _ = main_window.show();
                }
            }

            #[cfg(desktop)]
            {
                init_global_shortcut_plugin(app);
                // Only register global shortcut at cold start when a vault already exists.
                if has_vault {
                    register_configured_global_shortcut(app.handle(), &shortcut_cfg);
                }
                setup_system_tray(app).map_err(|err| {
                    record_startup_error("setup.tray", &err.to_string());
                    err
                })?;
                spawn_auto_lock_watcher(app.handle().clone());
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let state = app.state::<AppState>();
                let minimize_to_tray = state
                    .settings
                    .lock()
                    .map(|s| s.minimize_to_tray_on_close)
                    .unwrap_or(true);
                if minimize_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    let _ = state.lock_internal();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_vault_status,
            commands::create_vault,
            commands::init_vault_from_aegis,
            commands::unlock_vault,
            commands::unlock_vault_with_dpapi,
            commands::lock_vault,
            commands::change_vault_password,
            commands::get_workspace_snapshot,
            commands::refresh_otps,
            commands::copy_otp_code,
            commands::get_entry_detail,
            commands::parse_otpauth_uri_cmd,
            commands::upsert_entry_cmd,
            commands::delete_entry_cmd,
            commands::advance_hotp_cmd,
            commands::toggle_entry_favorite_cmd,
            commands::update_entry_order,
            commands::update_folder_order,
            commands::export_entry_qr_matrix_cmd,
            commands::hide_main_window_cmd,
            commands::apply_window_theme_cmd,
            commands::ensure_folder_cmd,
            commands::rename_folder_cmd,
            commands::delete_folder_cmd,
            commands::probe_aegis_file,
            commands::import_aegis_file,
            commands::export_aegis_file,
            commands::get_settings,
            commands::update_settings,
            commands::disable_quick_unlock,
            commands::open_backup_dir,
            commands::record_user_activity,
            commands::get_sync_status_cmd,
            commands::start_sync_server_cmd,
            commands::stop_sync_server_cmd,
            commands::start_pairing_session_cmd,
            commands::cancel_pairing_session_cmd,
            commands::copy_active_pairing_uri_cmd,
            commands::list_trusted_peers_cmd,
            commands::revoke_trusted_peer_cmd,
            commands::trigger_peer_sync_cmd,
            commands::check_for_updates,
            commands::open_allowed_url,
            commands::get_crash_log_status,
            commands::open_crash_log_dir,
            commands::clear_crash_log,
        ]);

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| {
                if let RunEvent::Exit = event {
                    if let Some(state) = app_handle.try_state::<AppState>() {
                        let _ = state.lock_internal();
                        let sync_handle = state.sync_handle();
                        let shutdown_res = tauri::async_runtime::block_on(async move {
                            tokio::time::timeout(
                                Duration::from_secs(3),
                                sync_server::stop_sync_server_for_shutdown(&sync_handle),
                            )
                            .await
                        });
                        if shutdown_res.is_err() {
                            eprintln!("FolioKey warning: sync server shutdown timed out after 3s");
                        }
                    }
                }
            });
        }
        Err(err) => {
            record_startup_error("builder.build", &err.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn extract_basename_strips_windows_and_posix_dirs() {
        assert_eq!(extract_basename(r"C:\Users\alice\proj\src\lib.rs"), "lib.rs");
        assert_eq!(extract_basename("/home/alice/proj/src/commands.rs"), "commands.rs");
        assert_eq!(extract_basename("main.rs"), "main.rs");
        assert_eq!(extract_basename(""), "unknown");
    }

    #[test]
    fn sanitize_crash_text_redacts_paths_emails_otps_and_secrets() {
        let raw = "panic at C:\\Users\\alice\\Secret Dir\\file.json\nuser=alice@example.com otp=482910 key=JBSWY3DPEHPK3PXPABCD";
        let sanitized = sanitize_crash_text(raw);
        assert!(!sanitized.contains("alice"));
        assert!(!sanitized.contains("C:\\"));
        assert!(!sanitized.contains("482910"));
        assert!(!sanitized.contains("JBSWY3DPEHPK3PXPABCD"));
        assert!(sanitized.contains("<path>"));
        assert!(sanitized.contains("<email>"));
        assert!(sanitized.contains("<redacted>"));
    }

    #[test]
    fn sanitize_crash_text_redacts_otpauth_and_pairing_uris() {
        let raw = "err otpauth://totp/GitHub:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub next foliokey-pair://v1?data=SuperSecretPairToken123456&host=192.168.1.5 ok";
        let sanitized = sanitize_crash_text(raw);
        assert!(!sanitized.contains("alice@example.com"));
        assert!(!sanitized.contains("JBSWY3DPEHPK3PXP"));
        assert!(!sanitized.contains("SuperSecretPairToken123456"));
        assert!(!sanitized.contains("secret="));
        assert!(!sanitized.contains("otpauth://"));
        assert!(!sanitized.contains("foliokey-pair://"));
        assert!(sanitized.contains("next"));
        assert!(sanitized.contains("ok"));
    }

    #[test]
    fn append_redacted_crash_log_rotates_large_file_bounded() {
        let dir = std::env::temp_dir().join(format!("foliokey_crash_large_{}", Uuid::new_v4()));
        let _ = fs::create_dir_all(&dir);
        let log_path = dir.join("crash.log");
        let line = "异常记录-多字节UTF8内容-测试行\n";
        let mut content = String::with_capacity(1_250_000);
        while content.len() < 1_200_000 {
            content.push_str(line);
        }
        let _ = fs::write(&log_path, content.as_bytes());
        append_redacted_crash_log_inner(&dir, "panic", "worker", "lib.rs:42:1", "final_marker");
        let len = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(u64::MAX);
        assert!(len > 0 && len <= MAX_CRASH_LOG_BYTES as u64);
        let text = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(text.contains("final_marker"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_redacted_crash_log_caps_size_at_64_kib() {
        let dir = std::env::temp_dir().join(format!("foliokey_crash_log_{}", Uuid::new_v4()));
        let long_msg = "x".repeat(160);
        for _ in 0..600 {
            append_redacted_crash_log_inner(&dir, "panic", "worker", "lib.rs:10:2", &long_msg);
        }
        let log_path = dir.join("crash.log");
        let len = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(u64::MAX);
        assert!(len > 0 && len <= MAX_CRASH_LOG_BYTES as u64);
        let _ = fs::remove_dir_all(&dir);
    }
}
