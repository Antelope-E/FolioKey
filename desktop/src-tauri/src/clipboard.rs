use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::error::{AppError, AppResult};

const CLEAR_RETRY_BACKOFF_MS: [u64; 3] = [100, 300, 1000];
const EXIT_CLEAR_POLL_MS: u64 = 25;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearOutcome {
    Cleared,
    OwnershipLost,
    Busy,
}

#[derive(Default)]
struct ClipboardInner {
    generation: u64,
    last_seq: u32,
    clear_task: Option<tokio::task::AbortHandle>,
}

/// Tracks ownership and generation of sensitive clipboard copies under a single mutex so
/// concurrent copies and vault locks never race, pile up timers, or wipe newer user content.
#[derive(Clone, Default)]
pub struct ClipboardState {
    inner: Arc<Mutex<ClipboardInner>>,
}

fn spawn_async_task<F>(fut: F) -> tokio::task::AbortHandle
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(fut).abort_handle()
    } else {
        tauri::async_runtime::spawn(fut).inner().abort_handle()
    }
}

fn replace_clear_task(guard: &mut ClipboardInner, next: Option<tokio::task::AbortHandle>) {
    if let Some(prev) = guard.clear_task.take() {
        prev.abort();
    }
    guard.clear_task = next;
}

fn spawn_clear_retry(
    inner_ref: Arc<Mutex<ClipboardInner>>,
    expected_gen: u64,
    expected_seq: u32,
) -> tokio::task::AbortHandle {
    spawn_async_task(async move {
        for delay_ms in CLEAR_RETRY_BACKOFF_MS {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let done = tauri::async_runtime::spawn_blocking({
                let inner_ref = Arc::clone(&inner_ref);
                move || {
                    let Ok(mut guard) = inner_ref.lock() else {
                        return true;
                    };
                    if guard.generation != expected_gen || guard.last_seq != expected_seq {
                        return true;
                    }
                    match win_clip::clear_if_seq_matches_status(expected_seq) {
                        ClearOutcome::Cleared | ClearOutcome::OwnershipLost => {
                            guard.last_seq = 0;
                            guard.clear_task = None;
                            true
                        }
                        ClearOutcome::Busy => false,
                    }
                }
            })
            .await
            .unwrap_or(true);
            if done {
                break;
            }
        }
        if let Ok(mut guard) = inner_ref.lock() {
            if guard.generation == expected_gen {
                guard.clear_task = None;
            }
        }
    })
}

fn schedule_timed_clear(
    inner_ref: Arc<Mutex<ClipboardInner>>,
    my_gen: u64,
    clear_after_secs: u64,
) -> tokio::task::AbortHandle {
    spawn_async_task(async move {
        tokio::time::sleep(Duration::from_secs(clear_after_secs)).await;
        let retry_seq = tauri::async_runtime::spawn_blocking({
            let inner_ref = Arc::clone(&inner_ref);
            move || {
                let Ok(mut guard) = inner_ref.lock() else {
                    return None;
                };
                if guard.generation != my_gen || guard.last_seq == 0 {
                    return None;
                }
                let seq = guard.last_seq;
                match win_clip::clear_if_seq_matches_status(seq) {
                    ClearOutcome::Cleared | ClearOutcome::OwnershipLost => {
                        guard.last_seq = 0;
                        guard.clear_task = None;
                        None
                    }
                    ClearOutcome::Busy => Some(seq),
                }
            }
        })
        .await
        .unwrap_or(None);

        if let Some(seq) = retry_seq {
            let Ok(mut guard) = inner_ref.lock() else {
                return;
            };
            if guard.generation == my_gen && guard.last_seq == seq {
                let handle = spawn_clear_retry(Arc::clone(&inner_ref), my_gen, seq);
                replace_clear_task(&mut guard, Some(handle));
            }
        }
    })
}

impl ClipboardState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Copies sensitive text into the Windows clipboard with `Win+V` history, monitor, and
    /// cloud clipboard exclusion flags set before writing `CF_UNICODETEXT`. If `clear_after_secs > 0`,
    /// cancels any prior clear task and schedules exactly one timed clear task.
    pub fn copy_sensitive_text(&self, text: &str, clear_after_secs: u64) -> AppResult<()> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| AppError::Clipboard("剪贴板状态异常，请重试".to_owned()))?;
        replace_clear_task(&mut guard, None);
        let seq = win_clip::write_protected_unicode(text)?;
        guard.last_seq = seq;
        guard.generation = guard.generation.wrapping_add(1);
        let my_gen = guard.generation;

        if clear_after_secs > 0 {
            let handle = schedule_timed_clear(Arc::clone(&self.inner), my_gen, clear_after_secs);
            guard.clear_task = Some(handle);
        }

        Ok(())
    }

    /// Immediately clears the clipboard on vault lock if FolioKey still owns it.
    /// Keeps ownership and schedules bounded retries if another process briefly locks the clipboard.
    pub fn clear_if_owned(&self) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        replace_clear_task(&mut guard, None);
        let seq = guard.last_seq;
        if seq == 0 {
            return;
        }
        guard.generation = guard.generation.wrapping_add(1);
        let my_gen = guard.generation;
        match win_clip::clear_if_seq_matches_status(seq) {
            ClearOutcome::Cleared | ClearOutcome::OwnershipLost => {
                guard.last_seq = 0;
            }
            ClearOutcome::Busy => {
                let handle = spawn_clear_retry(Arc::clone(&self.inner), my_gen, seq);
                guard.clear_task = Some(handle);
            }
        }
    }

    /// Synchronously attempts to clear an owned sensitive clipboard entry during process exit,
    /// retrying briefly up to `max_wait` when another application momentarily holds the clipboard.
    pub fn clear_if_owned_blocking_for_exit(&self, max_wait: Duration) {
        let seq = {
            let Ok(mut guard) = self.inner.lock() else {
                return;
            };
            replace_clear_task(&mut guard, None);
            let seq = guard.last_seq;
            if seq == 0 {
                return;
            }
            guard.generation = guard.generation.wrapping_add(1);
            seq
        };

        let start = Instant::now();
        loop {
            match win_clip::clear_if_seq_matches_status(seq) {
                ClearOutcome::Cleared | ClearOutcome::OwnershipLost => {
                    if let Ok(mut guard) = self.inner.lock() {
                        if guard.last_seq == seq {
                            guard.last_seq = 0;
                        }
                    }
                    return;
                }
                ClearOutcome::Busy => {
                    if start.elapsed() >= max_wait {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(EXIT_CLEAR_POLL_MS));
                }
            }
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

    use super::ClearOutcome;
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
        let hmem: HGLOBAL = GlobalAlloc(GMEM_MOVEABLE, bytes.len()).map_err(|e| {
            eprintln!(
                "FolioKey clipboard alloc error: {}",
                crate::sanitize_crash_text(&e.to_string())
            );
            AppError::Clipboard("系统内存分配失败，无法写入剪贴板".to_owned())
        })?;

        let locked: *mut c_void = GlobalLock(hmem);
        if locked.is_null() {
            let _ = GlobalFree(hmem);
            return Err(AppError::Clipboard("系统剪贴板锁定失败".to_owned()));
        }

        ptr::copy_nonoverlapping(bytes.as_ptr(), locked as *mut u8, bytes.len());
        let _ = GlobalUnlock(hmem);

        let handle = HANDLE(hmem.0);
        if let Err(err) = SetClipboardData(format, handle) {
            let _ = GlobalFree(hmem);
            eprintln!(
                "FolioKey clipboard set error ({format}): {}",
                crate::sanitize_crash_text(&err.to_string())
            );
            return Err(AppError::Clipboard("写入系统剪贴板失败".to_owned()));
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
                "初始化安全剪贴板保护失败".to_owned(),
            ));
        }

        let guard = open_clipboard_with_retry()?;

        // Safety: clipboard is open and guarded by `ClipboardGuard`.
        let seq = unsafe {
            EmptyClipboard().map_err(|e| {
                eprintln!(
                    "FolioKey clipboard empty error: {}",
                    crate::sanitize_crash_text(&e.to_string())
                );
                AppError::Clipboard("清空系统剪贴板失败".to_owned())
            })?;

            let dword_one = 1u32.to_ne_bytes();
            let dword_zero = 0u32.to_ne_bytes();

            // Write exclusion flags FIRST, then CF_UNICODETEXT LAST so listeners never observe
            // unprotected text in a partially written clipboard state. Roll back on any error.
            let write_res = alloc_and_set_clipboard_data(exclude_monitor_fmt, &dword_one)
                .and_then(|()| alloc_and_set_clipboard_data(can_history_fmt, &dword_zero))
                .and_then(|()| alloc_and_set_clipboard_data(can_cloud_fmt, &dword_zero))
                .and_then(|()| alloc_and_set_clipboard_data(CF_UNICODETEXT, text_bytes));
            if let Err(err) = write_res {
                let _ = EmptyClipboard();
                return Err(err);
            }

            // Sample sequence number before releasing the clipboard lock so another process cannot race.
            GetClipboardSequenceNumber()
        };

        drop(guard);
        Ok(seq)
    }

    pub fn clear_if_seq_matches_status(expected_seq: u32) -> ClearOutcome {
        if expected_seq == 0 {
            return ClearOutcome::OwnershipLost;
        }
        let current_seq = unsafe { GetClipboardSequenceNumber() };
        if current_seq != expected_seq {
            return ClearOutcome::OwnershipLost;
        }

        let Ok(_guard) = open_clipboard_with_retry() else {
            return ClearOutcome::Busy;
        };

        // Re-check sequence number after acquiring clipboard lock to eliminate races.
        let confirmed_seq = unsafe { GetClipboardSequenceNumber() };
        if confirmed_seq != expected_seq {
            return ClearOutcome::OwnershipLost;
        }

        if unsafe { EmptyClipboard().is_ok() } {
            ClearOutcome::Cleared
        } else {
            ClearOutcome::Busy
        }
    }
}

#[cfg(not(windows))]
mod win_clip {
    use super::ClearOutcome;
    use crate::error::{AppError, AppResult};

    pub fn write_protected_unicode(_text: &str) -> AppResult<u32> {
        Err(AppError::Clipboard("仅 Windows 平台支持安全剪贴板保护".to_owned()))
    }

    pub fn clear_if_seq_matches_status(_expected_seq: u32) -> ClearOutcome {
        ClearOutcome::OwnershipLost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rapid_copy_clear_scheduling_keeps_single_active_task() -> AppResult<()> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|_| AppError::Io("测试运行时初始化失败".to_owned()))?;
        rt.block_on(async {
            let state = ClipboardState::new();
            let mut spawned_handles = Vec::new();
            for gen in 1..=5u64 {
                let mut guard = state.inner.lock().map_err(|_| AppError::StatePoisoned)?;
                guard.generation = gen;
                guard.last_seq = 999;
                let h = schedule_timed_clear(Arc::clone(&state.inner), gen, 60);
                spawned_handles.push(h.clone());
                replace_clear_task(&mut guard, Some(h));
            }
            tokio::task::yield_now().await;
            for old in spawned_handles.iter().take(4) {
                assert!(old.is_finished());
            }
            let last_finished = spawned_handles
                .last()
                .map(|h| h.is_finished())
                .unwrap_or(true);
            assert!(!last_finished);
            {
                let mut guard = state.inner.lock().map_err(|_| AppError::StatePoisoned)?;
                assert!(guard.clear_task.is_some());
                replace_clear_task(&mut guard, None);
            }
            tokio::task::yield_now().await;
            assert!(spawned_handles.iter().all(|h| h.is_finished()));
            Ok(())
        })
    }
}
