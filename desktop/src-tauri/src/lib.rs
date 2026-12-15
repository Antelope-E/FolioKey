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

use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{Emitter, Manager, RunEvent, Theme, WebviewWindow, WindowEvent};
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};

use crate::commands::{show_main_window, toggle_main_window};
use crate::state::{now_unix, AppState};
use crate::storage::{load_or_init_settings, vault_exists};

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

/// Registers the configured global shortcut cleanly, recording any conflict into `shortcut_warning`
/// without blocking application startup or vault creation.
pub(crate) fn register_configured_global_shortcut(app: &tauri::AppHandle, shortcut_str: &str) {
    let state = app.state::<AppState>();
    let trimmed = shortcut_str.trim();
    if trimmed.is_empty() {
        state.set_shortcut_warning(None);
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

    if let Err(err) = app.handle().plugin(plugin) {
        let state = app.state::<AppState>();
        state.set_shortcut_warning(Some(format!("全局快捷键插件初始化失败: {err}")));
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
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            let has_vault = vault_exists(&data_dir);
            let settings = load_or_init_settings(&data_dir)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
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
                setup_system_tray(app)?;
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
        ]);

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| {
                if let RunEvent::Exit = event {
                    let state = app_handle.state::<AppState>();
                    let _ = state.lock_internal();
                    let sync_handle = state.sync_handle();
                    tauri::async_runtime::block_on(
                        sync_server::stop_sync_server_for_shutdown(&sync_handle),
                    );
                }
            });
        }
        Err(err) => {
            eprintln!("FolioKey desktop build error: {err}");
        }
    }
}
