#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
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
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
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
#[cfg(windows)]
static SYSTEM_LOCK_HWND: AtomicIsize = AtomicIsize::new(0);
#[cfg(windows)]
static SYSTEM_LOCK_STOPPED: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static SYSTEM_LOCK_APP: OnceLock<Mutex<Option<tauri::AppHandle>>> = OnceLock::new();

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

#[cfg(windows)]
fn known_roaming_app_data_dir() -> Option<PathBuf> {
    use core::ffi::c_void;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_RoamingAppData, SHGetKnownFolderPath, KNOWN_FOLDER_FLAG,
    };

    // Safety: `SHGetKnownFolderPath` allocates with CoTaskMemAlloc; we release it with CoTaskMemFree.
    let pwstr = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_RoamingAppData,
            KNOWN_FOLDER_FLAG(0),
            HANDLE::default(),
        )
        .ok()?
    };
    if pwstr.0.is_null() {
        return None;
    }
    struct CoTaskGuard(*mut c_void);
    impl Drop for CoTaskGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CoTaskMemFree(Some(self.0));
                }
            }
        }
    }
    let _guard = CoTaskGuard(pwstr.0.cast::<c_void>());
    let mut len = 0usize;
    unsafe {
        while len < 32_768 && *pwstr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(pwstr.0, len);
        if slice.is_empty() {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(slice)))
    }
}

fn seed_default_crash_log_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        known_roaming_app_data_dir()
            .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
            .map(|p| p.join("com.antelopee.foliokey"))
    }
    #[cfg(not(windows))]
    {
        None
    }
}

fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

fn extract_basename(file: &str) -> &str {
    let name = file.rsplit(['/', '\\']).next().unwrap_or("unknown");
    if name.is_empty() {
        "unknown"
    } else {
        name
    }
}

fn is_source_location_token(token: &str) -> bool {
    let Some((file, rest)) = token.split_once(':') else {
        return false;
    };
    let lower_file = file.to_ascii_lowercase();
    let has_ext =
        lower_file.ends_with(".rs") || lower_file.ends_with(".ts") || lower_file.ends_with(".tsx");
    if !has_ext || file.contains('\\') || file.contains('/') {
        return false;
    }
    let mut parts = rest.split(':');
    let Some(line) = parts.next() else {
        return false;
    };
    if line.is_empty() || !line.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    match parts.next() {
        None => true,
        Some(col) => {
            !col.is_empty() && col.bytes().all(|b| b.is_ascii_digit()) && parts.next().is_none()
        }
    }
}

fn is_sensitive_kv_key(key: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "secret",
        "token",
        "pin",
    ];
    let lower = key.to_ascii_lowercase();
    SUFFIXES.iter().any(|suffix| {
        lower == *suffix
            || lower
                .strip_suffix(suffix)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn is_path_text(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'\\' | b'/')
    {
        return true;
    }
    if bytes.len() >= 3 && bytes[0] == b'\\' && bytes[1] == b'\\' && !s.starts_with("\\\\ ") {
        return true;
    }
    let lower = s.to_ascii_lowercase();
    lower.starts_with("\\users\\")
        || lower.starts_with("/users/")
        || lower.starts_with("/home/")
        || lower.starts_with("\\\\?\\")
        || lower.starts_with("file://")
        || lower.contains("\\users\\")
        || lower.contains("/users/")
        || lower.contains("/home/")
        || s.contains("\\\\")
}

fn looks_like_sensitive_uri_start(chars: &[char], idx: usize) -> bool {
    let slice: String = chars[idx..chars.len().min(idx + 24)].iter().collect();
    let lower = slice.to_ascii_lowercase();
    lower.starts_with("otpauth://")
        || lower.starts_with("otpauth-migration://")
        || lower.starts_with("foliokey-pair://")
}

fn looks_like_path_start(chars: &[char], idx: usize) -> bool {
    if idx + 2 < chars.len()
        && chars[idx].is_ascii_alphabetic()
        && chars[idx + 1] == ':'
        && (chars[idx + 2] == '\\' || chars[idx + 2] == '/')
    {
        return true;
    }
    // Detect UNC paths (`\\server\share\...`).
    if idx + 3 < chars.len()
        && chars[idx] == '\\'
        && chars[idx + 1] == '\\'
        && chars[idx + 2] != '?'
        && !chars[idx + 2].is_whitespace()
    {
        return true;
    }
    let slice: String = chars[idx..chars.len().min(idx + 24)].iter().collect();
    let lower = slice.to_ascii_lowercase();
    lower.starts_with("\\users\\")
        || lower.starts_with("/users/")
        || lower.starts_with("/home/")
        || lower.starts_with("\\\\?\\")
        || lower.starts_with("file://")
}

fn is_steam_guard_code(token: &str) -> bool {
    if token.len() != 5 {
        return false;
    }
    let mut has_upper = false;
    let mut has_digit = false;
    for b in token.bytes() {
        if b.is_ascii_uppercase() {
            has_upper = true;
        } else if b.is_ascii_digit() {
            has_digit = true;
        } else {
            return false;
        }
    }
    has_upper && has_digit
}

fn is_high_entropy_secret_token(token: &str) -> bool {
    if token.len() < 8 || is_source_location_token(token) {
        return false;
    }
    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_special = false;
    for c in token.chars() {
        if c.is_ascii_lowercase() {
            has_lower = true;
        } else if c.is_ascii_uppercase() {
            has_upper = true;
        } else if c.is_ascii_digit() {
            has_digit = true;
        } else if matches!(
            c,
            '!' | '@' | '#' | '$' | '%' | '^' | '&' | '*' | '~' | '?' | '=' | '+'
        ) {
            has_special = true;
        }
    }
    let classes = u8::from(has_lower) + u8::from(has_upper) + u8::from(has_digit);
    if has_special && classes >= 2 {
        return true;
    }
    token.len() >= 12 && classes == 3
}

fn redact_atom(atom: &str) -> String {
    if atom.is_empty() || is_source_location_token(atom) {
        return atom.to_owned();
    }
    let lower = atom.to_ascii_lowercase();
    if lower.contains("otpauth://")
        || lower.contains("otpauth-migration://")
        || lower.contains("foliokey-pair://")
    {
        return "<redacted>".to_owned();
    }
    if let Some(at_pos) = atom.find('@') {
        if at_pos > 0 && atom[at_pos + 1..].contains('.') {
            return "<email>".to_owned();
        }
    }
    if is_path_text(atom) {
        return "<path>".to_owned();
    }
    let all_digits = atom.chars().all(|c| c.is_ascii_digit());
    if (all_digits && atom.len() >= 5) || is_steam_guard_code(atom) {
        return "<redacted>".to_owned();
    }
    let is_long_secret = atom.len() >= 16
        && atom
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'));
    if is_long_secret || is_high_entropy_secret_token(atom) {
        return "<redacted>".to_owned();
    }
    atom.to_owned()
}

fn find_kv_separator(token: &str) -> Option<usize> {
    let bytes = token.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'=' {
            return Some(idx);
        }
        if b == b':' {
            // Skip URI scheme `://` and Windows drive prefix `C:\` / `C:/`.
            if bytes.get(idx + 1..idx + 3) == Some(b"//") {
                continue;
            }
            if idx == 1
                && bytes[0].is_ascii_alphabetic()
                && matches!(bytes.get(idx + 1), Some(b'\\' | b'/'))
            {
                continue;
            }
            return Some(idx);
        }
    }
    None
}

/// Continues consuming a path value across internal spaces (e.g. `C:\Users\alice\My Vault\vault.json`)
/// while stopping before trailing prose or `key=val` / `key:val` / source-location tokens.
fn consume_path_tail(chars: &[char], mut i: usize) -> usize {
    let is_delim = |c: char| matches!(c, '\n' | '\r' | '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>');
    while i < chars.len() && !is_delim(chars[i]) {
        if chars[i].is_whitespace() {
            let mut look = i;
            while look < chars.len() && chars[look].is_whitespace() && !is_delim(chars[look]) {
                look += 1;
            }
            if look >= chars.len() || is_delim(chars[look]) {
                break;
            }
            let mut word_end = look;
            while word_end < chars.len() && !chars[word_end].is_whitespace() && !is_delim(chars[word_end])
            {
                word_end += 1;
            }
            let next_word: String = chars[look..word_end].iter().collect();
            let next_lower = next_word.to_ascii_lowercase();
            // Stop before prose prepositions, kv pairs, URIs, or source locations.
            if matches!(next_lower.as_str(), "at" | "in" | "on" | "next" | "ok" | "err")
                || is_source_location_token(&next_word)
                || find_kv_separator(&next_word).is_some()
                || next_lower.contains("://")
            {
                break;
            }
            // Peek ahead: keep absorbing spaced directory segments only if path separator continues.
            let mut keep = next_word.contains('\\') || next_word.contains('/');
            if !keep {
                let mut rest = word_end;
                while rest < chars.len() && chars[rest].is_whitespace() && !is_delim(chars[rest]) {
                    rest += 1;
                }
                let mut rest_end = rest;
                while rest_end < chars.len()
                    && !chars[rest_end].is_whitespace()
                    && !is_delim(chars[rest_end])
                {
                    rest_end += 1;
                }
                let peek: String = chars[rest..rest_end].iter().collect();
                if peek.contains('\\') || peek.contains('/') {
                    keep = true;
                }
            }
            if keep {
                i = word_end;
                continue;
            }
            break;
        }
        i += 1;
    }
    i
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
                && !matches!(chars[i], '"' | '\'' | ',' | ';' | ')' | ']' | '}' | '>')
            {
                i += 1;
            }
            continue;
        }
        if looks_like_path_start(&chars, i) {
            out.push_str("<path>");
            i = consume_path_tail(&chars, i);
            continue;
        }

        let ch = chars[i];
        if !ch.is_whitespace()
            && !matches!(
                ch,
                '"' | '\'' | ',' | ';' | '&' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
            )
        {
            let start = i;
            while i < chars.len()
                && !chars[i].is_whitespace()
                && !matches!(
                    chars[i],
                    '"' | '\'' | ',' | ';' | '&' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>'
                )
            {
                i += 1;
            }
            let token: String = chars[start..i].iter().collect();
            if is_source_location_token(&token) {
                out.push_str(&token);
                continue;
            }
            if let Some(sep_idx) = find_kv_separator(&token) {
                let lhs = &token[..sep_idx];
                let sep = &token[sep_idx..sep_idx + 1];
                let rhs = &token[sep_idx + 1..];
                let safe_lhs = redact_atom(lhs);
                if is_sensitive_kv_key(lhs) {
                    out.push_str(&safe_lhs);
                    out.push_str(sep);
                    out.push_str("<redacted>");
                    continue;
                }
                if is_path_text(rhs) {
                    out.push_str(&safe_lhs);
                    out.push_str(sep);
                    out.push_str("<path>");
                    i = consume_path_tail(&chars, i);
                    continue;
                }
                let safe_rhs = redact_atom(rhs);
                out.push_str(&safe_lhs);
                out.push_str(sep);
                out.push_str(&safe_rhs);
                continue;
            }
            out.push_str(&redact_atom(&token));
            continue;
        }

        out.push(ch);
        i += 1;
    }

    out
}

pub(crate) fn sanitize_crash_text(raw: &str) -> String {
    let redacted = redact_sensitive_runs(raw);
    let single_line: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let collapsed = single_line
        .split_whitespace()
        .collect::<Vec<&str>>()
        .join(" ");
    let truncated: String = collapsed.chars().take(CRASH_SUMMARY_MAX_CHARS).collect();
    if truncated.is_empty() {
        "no_detail".to_owned()
    } else {
        truncated
    }
}

fn read_bounded_tail(path: &Path, max_tail: usize) -> Vec<u8> {
    if max_tail == 0 || is_reparse_or_symlink(path) {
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
    if is_reparse_or_symlink(dir) {
        return;
    }
    let _ = fs::create_dir_all(dir);
    let path = dir.join("crash.log");
    if is_reparse_or_symlink(&path) {
        return;
    }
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

    if let Ok(meta) = fs::symlink_metadata(&path) {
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
            Some(loc) => format!(
                "{}:{}:{}",
                extract_basename(loc.file()),
                loc.line(),
                loc.column()
            ),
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

/// Applies `WDA_EXCLUDEFROMCAPTURE` (falling back to `WDA_MONITOR`) when `enabled` is true,
/// or `WDA_NONE` when disabled.
pub(crate) fn apply_window_screen_capture_protection(window: &WebviewWindow, enabled: bool) {
    #[cfg(windows)]
    {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::WindowsAndMessaging::{
            SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE,
        };

        let Ok(raw_hwnd) = window.hwnd() else {
            return;
        };
        if raw_hwnd.0.is_null() {
            return;
        }
        let hwnd = HWND(raw_hwnd.0);
        unsafe {
            if enabled {
                if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_err() {
                    let _ = SetWindowDisplayAffinity(hwnd, WDA_MONITOR);
                }
            } else {
                let _ = SetWindowDisplayAffinity(hwnd, WDA_NONE);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (window, enabled);
    }
}

#[cfg(all(windows, not(debug_assertions)))]
fn harden_webview2_settings(window: &WebviewWindow) {
    use core::ffi::c_void;
    use std::ptr;
    use windows::core::{GUID, HRESULT};
    use windows::Win32::Foundation::BOOL;

    const IID_ICOREWEBVIEW2SETTINGS3: GUID =
        GUID::from_u128(0xfdb5ab74_af33_4854_84f0_0a631deb5eba);
    const IID_ICOREWEBVIEW2SETTINGS4: GUID =
        GUID::from_u128(0xcb56846c_4168_4d53_b04f_03b6d6796ff2);

    struct RawComGuard(*mut c_void);
    impl Drop for RawComGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const usize);
                    if !vtbl.is_null() {
                        let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                            std::mem::transmute(*vtbl.add(2));
                        let _ = release(self.0);
                    }
                }
            }
        }
    }

    unsafe fn query_com_interface(raw_unk: *mut c_void, iid: &GUID) -> Option<RawComGuard> {
        if raw_unk.is_null() {
            return None;
        }
        let vtbl = *(raw_unk as *const *const usize);
        if vtbl.is_null() {
            return None;
        }
        let qi: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT =
            std::mem::transmute(*vtbl);
        let mut out: *mut c_void = ptr::null_mut();
        if qi(raw_unk, iid, &mut out).is_ok() && !out.is_null() {
            Some(RawComGuard(out))
        } else {
            None
        }
    }

    let _ = window.with_webview(|webview| unsafe {
        let controller = webview.controller();
        let Ok(core) = controller.CoreWebView2() else {
            return;
        };
        let Ok(settings) = core.Settings() else {
            return;
        };
        let _ = settings.SetAreDevToolsEnabled(false);
        let _ = settings.SetIsStatusBarEnabled(false);

        if std::mem::size_of_val(&settings) != std::mem::size_of::<*mut c_void>() {
            return;
        }
        let raw_settings: *mut c_void = std::mem::transmute_copy(&settings);
        if raw_settings.is_null() {
            return;
        }

        // ICoreWebView2Settings3::SetAreBrowserAcceleratorKeysEnabled (vtable index 24)
        if let Some(s3) = query_com_interface(raw_settings, &IID_ICOREWEBVIEW2SETTINGS3) {
            let vtbl = *(s3.0 as *const *const usize);
            if !vtbl.is_null() {
                let set_accel: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT =
                    std::mem::transmute(*vtbl.add(24));
                let _ = set_accel(s3.0, BOOL(0));
            }
        }

        // ICoreWebView2Settings4::SetIsPasswordAutosaveEnabled (26), SetIsGeneralAutofillEnabled (28)
        if let Some(s4) = query_com_interface(raw_settings, &IID_ICOREWEBVIEW2SETTINGS4) {
            let vtbl = *(s4.0 as *const *const usize);
            if !vtbl.is_null() {
                let set_pwd_autosave: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT =
                    std::mem::transmute(*vtbl.add(26));
                let set_autofill: unsafe extern "system" fn(*mut c_void, BOOL) -> HRESULT =
                    std::mem::transmute(*vtbl.add(28));
                let _ = set_pwd_autosave(s4.0, BOOL(0));
                let _ = set_autofill(s4.0, BOOL(0));
            }
        }
    });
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
    let hwnd = HWND(raw_hwnd.0);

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

#[cfg(windows)]
fn lock_on_system_event(reason: &'static str) {
    let app_handle = SYSTEM_LOCK_APP
        .get()
        .and_then(|slot| slot.lock().ok().and_then(|g| g.clone()));
    let Some(app) = app_handle else {
        return;
    };
    let Some(state) = app.try_state::<AppState>() else {
        return;
    };
    let enabled = state
        .settings
        .lock()
        .map(|s| s.lock_on_system_lock)
        .unwrap_or(true);
    if !enabled {
        return;
    }
    if let Ok(true) = state.lock_internal() {
        let _ = app.emit("vault-locked", reason);
    }
}

#[cfg(windows)]
unsafe extern "system" fn system_lock_wndproc(
    hwnd: windows::Win32::Foundation::HWND,
    msg: u32,
    wparam: windows::Win32::Foundation::WPARAM,
    lparam: windows::Win32::Foundation::LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    use windows::Win32::Foundation::LRESULT;
    use windows::Win32::System::RemoteDesktop::WTSUnRegisterSessionNotification;
    use windows::Win32::UI::WindowsAndMessaging::{
        DefWindowProcW, DestroyWindow, PostQuitMessage, PBT_APMSUSPEND, WM_CLOSE, WM_DESTROY,
        WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK,
    };

    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match msg {
        WM_WTSSESSION_CHANGE if wparam.0 == WTS_SESSION_LOCK as usize => {
            lock_on_system_event("system_lock");
            LRESULT(0)
        }
        WM_POWERBROADCAST if wparam.0 == PBT_APMSUSPEND as usize => {
            lock_on_system_event("system_suspend");
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }))
    .unwrap_or_else(|_| DefWindowProcW(hwnd, msg, wparam, lparam))
}

#[cfg(windows)]
fn spawn_system_lock_watcher(app_handle: tauri::AppHandle) {
    SYSTEM_LOCK_STOPPED.store(false, Ordering::SeqCst);
    let slot = SYSTEM_LOCK_APP.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some(app_handle);
    }

    let _ = thread::Builder::new()
        .name("foliokey-syslock".to_owned())
        .spawn(|| {
            use windows::core::w;
            use windows::Win32::Foundation::{HINSTANCE, HWND};
            use windows::Win32::System::LibraryLoader::GetModuleHandleW;
            use windows::Win32::System::RemoteDesktop::{
                WTSRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
            };
            use windows::Win32::UI::WindowsAndMessaging::{
                CreateWindowExW, DestroyWindow, DispatchMessageW, GetMessageW, RegisterClassW,
                TranslateMessage, MSG, WINDOW_EX_STYLE, WNDCLASSW, WS_OVERLAPPED,
            };

            unsafe {
                let hmodule = match GetModuleHandleW(None) {
                    Ok(m) => m,
                    Err(_) => return,
                };
                let class_name = w!("FolioKeySessionWatcher");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(system_lock_wndproc),
                    hInstance: HINSTANCE(hmodule.0),
                    lpszClassName: class_name,
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);

                let Ok(hwnd) = CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class_name,
                    w!("FolioKeySessionWatcher"),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    HWND::default(),
                    None,
                    HINSTANCE(hmodule.0),
                    None,
                ) else {
                    return;
                };

                if SYSTEM_LOCK_STOPPED.load(Ordering::SeqCst) {
                    let _ = DestroyWindow(hwnd);
                    return;
                }

                SYSTEM_LOCK_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);

                if SYSTEM_LOCK_STOPPED.load(Ordering::SeqCst) {
                    SYSTEM_LOCK_HWND.store(0, Ordering::SeqCst);
                    let _ = DestroyWindow(hwnd);
                    return;
                }

                let mut msg = MSG::default();
                while GetMessageW(&mut msg, HWND::default(), 0, 0).0 > 0 {
                    let _ = TranslateMessage(&msg);
                    let _ = DispatchMessageW(&msg);
                }

                SYSTEM_LOCK_HWND.store(0, Ordering::SeqCst);
            }
        });
}

#[cfg(windows)]
fn stop_system_lock_watcher() {
    use core::ffi::c_void;
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};

    SYSTEM_LOCK_STOPPED.store(true, Ordering::SeqCst);
    if let Some(slot) = SYSTEM_LOCK_APP.get() {
        if let Ok(mut guard) = slot.lock() {
            *guard = None;
        }
    }

    let raw = SYSTEM_LOCK_HWND.swap(0, Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let _ = PostMessageW(HWND(raw as *mut c_void), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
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
                {
                    let _drain = state.lock_io();
                }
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
            storage::sweep_stale_tmp_files(&data_dir);
            let has_vault = vault_exists(&data_dir);
            let settings = match load_or_init_settings(&data_dir) {
                Ok(s) => s,
                Err(e) => {
                    let msg = e.to_string();
                    record_startup_error("setup.load_settings", &msg);
                    return Err(std::io::Error::other(msg).into());
                }
            };
            let shortcut_cfg = settings.global_shortcut.clone();
            let theme_mode = settings.theme_mode.clone();
            let launch_at_startup = settings.launch_at_startup;
            let silent_start = settings.silent_start;
            let prevent_screen_capture = settings.prevent_screen_capture;

            app.manage(AppState::new(data_dir, settings));

            if launch_at_startup {
                let _ = autostart::sync_existing_autostart_path_if_drifted();
            }

            if let Some(main_window) = app.get_webview_window("main") {
                apply_windows_titlebar_theme(&main_window, &theme_mode);
                apply_window_screen_capture_protection(&main_window, prevent_screen_capture);
                #[cfg(all(windows, not(debug_assertions)))]
                harden_webview2_settings(&main_window);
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
                setup_system_tray(app).inspect_err(|err| {
                    record_startup_error("setup.tray", &err.to_string());
                })?;
                spawn_auto_lock_watcher(app.handle().clone());
                #[cfg(windows)]
                spawn_system_lock_watcher(app.handle().clone());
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
            commands::get_public_bootstrap_prefs,
            commands::create_vault,
            commands::init_vault_from_aegis,
            commands::unlock_vault,
            commands::unlock_vault_rebuild_sync_meta,
            commands::unlock_vault_with_dpapi,
            commands::set_shortcut_recording,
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
                    #[cfg(windows)]
                    stop_system_lock_watcher();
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
                        {
                            let _drain = state.lock_io();
                        }
                        state
                            .clipboard
                            .clear_if_owned_blocking_for_exit(Duration::from_millis(300));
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
        assert_eq!(
            extract_basename("/home/alice/proj/src/commands.rs"),
            "commands.rs"
        );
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
    fn sanitize_crash_text_redacts_deep_secrets_steam_migration_unc_and_kv() {
        let raw = r"p=Ab!9xYz1 steam=K9R2M secret=XYZ123 password=hunter2! token=tok987 pin=4321 uri=otpauth-migration://offline?data=AAAA unc=\\fileserver\vault\backup.json at commands.rs:12:3";
        let sanitized = sanitize_crash_text(raw);
        assert!(!sanitized.contains("Ab!9xYz1"));
        assert!(!sanitized.contains("K9R2M"));
        assert!(!sanitized.contains("XYZ123"));
        assert!(!sanitized.contains("hunter2!"));
        assert!(!sanitized.contains("tok987"));
        assert!(!sanitized.contains("4321"));
        assert!(!sanitized.contains("otpauth-migration://"));
        assert!(!sanitized.contains("fileserver"));
        assert!(sanitized.contains("commands.rs:12:3"));
    }

    #[test]
    fn sanitize_crash_text_blocks_eq_colon_and_spaced_path_bypasses() {
        let raw = concat!(
            r"JBSWY3DPEHPK3PXP=482910 ",
            r"path=C:\Users\alice\My Vault\vault.json ",
            r"otp:482910 ",
            r"steam:K9R2M ",
            r"KEY:JBSWY3DPEHPK3PXP ",
            r"PATH:D:\Secret\vault.json ",
            r"master_password=hunter2 ",
            r"vault_pin=1234 ",
            r"otp_secret=s3cr3t ",
            r"at commands.rs:123:45"
        );
        let sanitized = sanitize_crash_text(raw);
        for forbidden in [
            "JBSWY3DPEHPK3PXP",
            "482910",
            "alice",
            "My Vault",
            "vault.json",
            "K9R2M",
            "Secret",
            "hunter2",
            "1234",
            "s3cr3t",
        ] {
            assert!(
                !sanitized.contains(forbidden),
                "leaked `{forbidden}` in `{sanitized}`"
            );
        }
        assert!(sanitized.contains("commands.rs:123:45"));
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
