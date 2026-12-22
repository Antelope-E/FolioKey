use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::error::{AppError, AppResult};

#[derive(Default)]
struct ClipboardInner {
    generation: u64,
    last_seq: u32,
}

/// Tracks ownership and generation of sensitive clipboard copies under a single mutex so
/// concurrent copies and vault locks never race or wipe newer user clipboard content.
#[derive(Clone, Default)]
pub struct ClipboardState {
    inner: Arc<Mutex<ClipboardInner>>,
}

impl ClipboardState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Copies sensitive text into the Windows clipboard with `Win+V` history, monitor, and
    /// cloud clipboard exclusion flags. If `clear_after_secs > 0`, clears it after that
    /// delay if still owned; if `0`, skips timed clearing while preserving ownership so
    /// manual lock or app exit still wipes it.
    pub fn copy_sensitive_text(&self, text: &str, clear_after_secs: u64) -> AppResult<()> {
        let my_gen = {
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| AppError::Clipboard("剪贴板状态锁异常".to_owned()))?;
            let seq = win_clip::write_protected_unicode(text)?;
            guard.last_seq = seq;
            guard.generation = guard.generation.wrapping_add(1);
            guard.generation
        };

        if clear_after_secs > 0 {
            let inner_ref = Arc::clone(&self.inner);
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_secs(clear_after_secs)).await;
                let _ = tauri::async_runtime::spawn_blocking(move || {
                    let Ok(mut guard) = inner_ref.lock() else {
                        return;
                    };
                    if guard.generation != my_gen || guard.last_seq == 0 {
                        return;
                    }
                    let seq = guard.last_seq;
                    if win_clip::clear_if_seq_matches(seq) {
                        guard.last_seq = 0;
                    }
                })
                .await;
            });
        }

        Ok(())
    }

    /// Immediately clears the clipboard on vault lock or app exit if FolioKey still owns it.
    pub fn clear_if_owned(&self) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let seq = guard.last_seq;
        if seq != 0 {
            guard.last_seq = 0;
            guard.generation = guard.generation.wrapping_add(1);
            let _ = win_clip::clear_if_seq_matches(seq);
        }
    }
}

#[cfg(windows)]
mod win_clip {
    use core::ffi::c_void;
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    use windows::core::w;
    use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
        RegisterClipboardFormatW, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
    use zeroize::Zeroizing;

    use crate::error::{AppError, AppResult};

    const CF_UNICODETEXT: u32 = 13;

    struct ClipboardGuard;

    impl Drop for ClipboardGuard {
        fn drop(&mut self) {
            // Safety: `ClipboardGuard` is only constructed after `OpenClipboard` succeeds.
            unsafe {
                let _ = CloseClipboard();
            }
        }
    }

    fn open_clipboard_with_retry() -> AppResult<ClipboardGuard> {
        for attempt in 0..6 {
            // Safety: passing None associates the open clipboard with the current task.
            if unsafe { OpenClipboard(None) }.is_ok() {
                return Ok(ClipboardGuard);
            }
            if attempt < 5 {
                thread::sleep(Duration::from_millis(15));
            }
        }
        Err(AppError::Clipboard(
            "无法打开系统剪贴板（可能正被其他程序占用）".to_owned(),
        ))
    }

    unsafe fn alloc_and_set_clipboard_data(format: u32, bytes: &[u8]) -> AppResult<()> {
        let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes.len())
            .map_err(|e| AppError::Clipboard(format!("GlobalAlloc failed: {e}")))?;

        let locked: *mut c_void = GlobalLock(hmem);
        if locked.is_null() {
            let _ = GlobalFree(hmem);
            return Err(AppError::Clipboard("GlobalLock returned null".to_owned()));
        }

        ptr::copy_nonoverlapping(bytes.as_ptr(), locked as *mut u8, bytes.len());
        let _ = GlobalUnlock(hmem);

        let handle = HANDLE(hmem.0);
        if let Err(err) = SetClipboardData(format, handle) {
            let _ = GlobalFree(hmem);
            return Err(AppError::Clipboard(format!(
                "SetClipboardData({format}) failed: {err}"
            )));
        }
        Ok(())
    }

    pub fn write_protected_unicode(text: &str) -> AppResult<u32> {
        // Pre-allocate worst-case UTF-16 length + NUL so `Vec` never reallocates and leaves dirty heap copies.
        let mut raw_utf16 = Vec::with_capacity(text.len().saturating_add(1));
        raw_utf16.extend(text.encode_utf16());
        raw_utf16.push(0);
        let utf16: Zeroizing<Vec<u16>> = Zeroizing::new(raw_utf16);

        let text_bytes_len = utf16.len() * std::mem::size_of::<u16>();
        let text_bytes =
            unsafe { std::slice::from_raw_parts(utf16.as_ptr() as *const u8, text_bytes_len) };

        // Register Win32 history, monitor, and cloud-clipboard exclusion formats before opening clipboard.
        let exclude_monitor_fmt =
            unsafe { RegisterClipboardFormatW(w!("ExcludeClipboardContentFromMonitorProcessing")) };
        let can_history_fmt =
            unsafe { RegisterClipboardFormatW(w!("CanIncludeInClipboardHistory")) };
        let can_cloud_fmt = unsafe { RegisterClipboardFormatW(w!("CanUploadToCloudClipboard")) };
        if exclude_monitor_fmt == 0 || can_history_fmt == 0 || can_cloud_fmt == 0 {
            return Err(AppError::Clipboard(
                "RegisterClipboardFormatW failed for Windows clipboard protection formats"
                    .to_owned(),
            ));
        }

        let guard = open_clipboard_with_retry()?;

        // Safety: clipboard is open and guarded by `ClipboardGuard`.
        let seq = unsafe {
            EmptyClipboard()
                .map_err(|e| AppError::Clipboard(format!("EmptyClipboard failed: {e}")))?;

            alloc_and_set_clipboard_data(CF_UNICODETEXT, text_bytes)?;

            let dword_one = 1u32.to_ne_bytes();
            alloc_and_set_clipboard_data(exclude_monitor_fmt, &dword_one)?;

            let dword_zero = 0u32.to_ne_bytes();
            alloc_and_set_clipboard_data(can_history_fmt, &dword_zero)?;
            alloc_and_set_clipboard_data(can_cloud_fmt, &dword_zero)?;

            // Sample sequence number before releasing the clipboard lock so another process cannot race.
            GetClipboardSequenceNumber()
        };

        drop(guard);
        Ok(seq)
    }

    pub fn clear_if_seq_matches(expected_seq: u32) -> bool {
        if expected_seq == 0 {
            return false;
        }
        let current_seq = unsafe { GetClipboardSequenceNumber() };
        if current_seq != expected_seq {
            return false;
        }

        let Ok(_guard) = open_clipboard_with_retry() else {
            return false;
        };

        // Re-check sequence number after acquiring clipboard lock to eliminate races.
        let confirmed_seq = unsafe { GetClipboardSequenceNumber() };
        if confirmed_seq != expected_seq {
            return false;
        }

        unsafe { EmptyClipboard().is_ok() }
    }
}

#[cfg(not(windows))]
mod win_clip {
    use crate::error::{AppError, AppResult};

    pub fn write_protected_unicode(_text: &str) -> AppResult<u32> {
        Err(AppError::Clipboard(
            "Windows clipboard API is only supported on Windows".to_owned(),
        ))
    }

    pub fn clear_if_seq_matches(_expected_seq: u32) -> bool {
        false
    }
}
