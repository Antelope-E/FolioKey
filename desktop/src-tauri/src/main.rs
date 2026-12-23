#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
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

#[cfg(windows)]
fn harden_dll_search_path() {
    use windows::core::w;
    use windows::Win32::System::LibraryLoader::{
        SetDefaultDllDirectories, SetDllDirectoryW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    // Safety: safe early process initialization before spawning worker threads or loading plugins.
    unsafe {
        let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        let _ = SetDllDirectoryW(w!(""));
    }
}

#[cfg(not(debug_assertions))]
fn scrub_webview2_env_vars() {
    let keys_to_remove: Vec<std::ffi::OsString> = std::env::vars_os()
        .filter_map(|(key, _)| {
            let lowered = key.to_string_lossy().to_ascii_lowercase();
            if lowered.starts_with("webview2_") {
                Some(key)
            } else {
                None
            }
        })
        .collect();
    for key in keys_to_remove {
        std::env::remove_var(&key);
    }
}

fn main() {
    #[cfg(windows)]
    harden_dll_search_path();
    #[cfg(not(debug_assertions))]
    scrub_webview2_env_vars();

    foliokey_desktop_lib::run();
}
