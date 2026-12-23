use std::path::Path;

pub const AUTOSTART_ARG: &str = "--autostart";

/// Formats the Windows Run registry command line as `"\"<exe_path>\" --autostart"`.
pub fn build_autostart_command(exe_path: &Path) -> String {
    let raw = exe_path.to_string_lossy();
    let trimmed = raw.trim().trim_matches('"');
    format!("\"{trimmed}\" {AUTOSTART_ARG}")
}

#[cfg(windows)]
mod imp {
    use std::mem::size_of;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW,
        RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE,
        REG_OPTION_NON_VOLATILE, REG_SZ, REG_VALUE_TYPE,
    };

    use super::build_autostart_command;
    use crate::error::{AppError, AppResult};

    const RUN_SUBKEY: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
    const VALUE_NAME: PCWSTR = w!("FolioKey");

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_utf16_nul_bytes(value: &str) -> Vec<u8> {
        let mut units: Vec<u16> = value.encode_utf16().collect();
        units.push(0);
        let mut bytes = Vec::with_capacity(units.len() * size_of::<u16>());
        for unit in units {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    fn decode_reg_sz_bytes(raw: &[u8]) -> String {
        let mut units = Vec::with_capacity(raw.len() / 2);
        for chunk in raw.as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        while matches!(units.last(), Some(0)) {
            units.pop();
        }
        String::from_utf16_lossy(&units)
    }

    fn write_run_command(cmd: &str) -> AppResult<()> {
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                RUN_SUBKEY,
                0,
                None,
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut hkey,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(AppError::Io(format!(
                "无法打开 Windows 启动项注册表键 ({})",
                status.0
            )));
        }
        let guard = RegKeyGuard(hkey);
        let bytes = to_utf16_nul_bytes(cmd);
        let write_status = unsafe { RegSetValueExW(guard.0, VALUE_NAME, 0, REG_SZ, Some(&bytes)) };
        if write_status != ERROR_SUCCESS {
            return Err(AppError::Io(format!(
                "无法写入开机自启注册表值 ({})",
                write_status.0
            )));
        }
        Ok(())
    }

    fn delete_run_command() -> AppResult<()> {
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                RUN_SUBKEY,
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != ERROR_SUCCESS {
            return Err(AppError::Io(format!(
                "无法打开 Windows 启动项注册表键 ({})",
                status.0
            )));
        }
        let guard = RegKeyGuard(hkey);
        let del_status = unsafe { RegDeleteValueW(guard.0, VALUE_NAME) };
        if del_status != ERROR_SUCCESS && del_status != ERROR_FILE_NOT_FOUND {
            return Err(AppError::Io(format!(
                "无法移除开机自启注册表值 ({})",
                del_status.0
            )));
        }
        Ok(())
    }

    fn read_existing_run_command() -> AppResult<Option<String>> {
        let mut hkey = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                RUN_SUBKEY,
                0,
                KEY_QUERY_VALUE,
                &mut hkey,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(AppError::Io(format!(
                "无法查询 Windows 启动项注册表键 ({})",
                status.0
            )));
        }
        let guard = RegKeyGuard(hkey);

        let mut value_type = REG_VALUE_TYPE::default();
        let mut byte_len: u32 = 0;
        let query_len_status = unsafe {
            RegQueryValueExW(
                guard.0,
                VALUE_NAME,
                None,
                Some(&mut value_type),
                None,
                Some(&mut byte_len),
            )
        };
        if query_len_status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if query_len_status != ERROR_SUCCESS && query_len_status != ERROR_MORE_DATA {
            return Err(AppError::Io(format!(
                "读取开机自启注册表长度失败 ({})",
                query_len_status.0
            )));
        }
        if byte_len == 0 || byte_len > 32_768 {
            return Ok(None);
        }

        let mut buf = vec![0u8; byte_len as usize];
        let mut actual_len = byte_len;
        let query_status = unsafe {
            RegQueryValueExW(
                guard.0,
                VALUE_NAME,
                None,
                Some(&mut value_type),
                Some(buf.as_mut_ptr()),
                Some(&mut actual_len),
            )
        };
        if query_status != ERROR_SUCCESS {
            return Err(AppError::Io(format!(
                "读取开机自启注册表值失败 ({})",
                query_status.0
            )));
        }
        if value_type != REG_SZ {
            return Ok(None);
        }
        let used = (actual_len as usize).min(buf.len());
        Ok(Some(decode_reg_sz_bytes(&buf[..used])))
    }

    pub fn set_autostart_enabled(enabled: bool) -> AppResult<()> {
        if enabled {
            let exe = std::env::current_exe().map_err(|e| {
                AppError::Io(format!("无法定位当前可执行文件路径: {e}"))
            })?;
            let cmd = build_autostart_command(&exe);
            write_run_command(&cmd)
        } else {
            delete_run_command()
        }
    }

    pub fn sync_existing_autostart_path_if_drifted() -> AppResult<bool> {
        let Some(existing) = read_existing_run_command()? else {
            return Ok(false);
        };
        let exe = std::env::current_exe()
            .map_err(|e| AppError::Io(format!("无法定位当前可执行文件路径: {e}")))?;
        let desired = build_autostart_command(&exe);
        if existing.trim() == desired {
            return Ok(false);
        }
        write_run_command(&desired)?;
        Ok(true)
    }
}

#[cfg(not(windows))]
mod imp {
    use crate::error::AppResult;

    pub fn set_autostart_enabled(_enabled: bool) -> AppResult<()> {
        Ok(())
    }

    pub fn sync_existing_autostart_path_if_drifted() -> AppResult<bool> {
        Ok(false)
    }
}

pub use imp::{set_autostart_enabled, sync_existing_autostart_path_if_drifted};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn build_autostart_command_quotes_paths_with_spaces() {
        let p = PathBuf::from(r"C:\Program Files\Folio Key\FolioKey.exe");
        assert_eq!(
            build_autostart_command(&p),
            "\"C:\\Program Files\\Folio Key\\FolioKey.exe\" --autostart"
        );
    }
}
