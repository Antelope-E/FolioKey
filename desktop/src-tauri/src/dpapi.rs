use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use foliokey_core::MasterKey;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AppError, AppResult};
use crate::storage::{atomic_write, read_file_bounded};

const QUICK_UNLOCK_FILE: &str = "quick_unlock.dpapi";
const LOCAL_META_KEY_FILE: &str = "local_meta.dpapi";
const MAX_DPAPI_FILE_BYTES: u64 = 64 * 1024;

#[cfg(windows)]
const DPAPI_LEGACY_ENTROPY: &[u8] = b"FolioKey.Windows.DPAPI.v1";
#[cfg(windows)]
const DPAPI_QUICK_UNLOCK_ENTROPY: &[u8] = b"FolioKey.Windows.DPAPI.QuickUnlock.v2";

fn quick_unlock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(QUICK_UNLOCK_FILE)
}

fn local_meta_key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCAL_META_KEY_FILE)
}

#[cfg(windows)]
mod win_dpapi {
    use core::ffi::c_void;
    use std::ptr;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::{DPAPI_LEGACY_ENTROPY, DPAPI_QUICK_UNLOCK_ENTROPY};
    use crate::error::{AppError, AppResult};

    struct LocalFreeGuard {
        ptr: *mut c_void,
        len: usize,
        zeroize_on_drop: bool,
    }

    impl LocalFreeGuard {
        fn new(ptr: *mut c_void, len: usize, zeroize_on_drop: bool) -> Self {
            Self {
                ptr,
                len,
                zeroize_on_drop,
            }
        }
    }

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                if self.zeroize_on_drop && self.len > 0 {
                    // Safety: `ptr` and `len` come directly from DPAPI's `cbData`/`pbData`.
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut(self.ptr as *mut u8, self.len)
                    };
                    slice.zeroize();
                }
                // Safety: DPAPI allocates `pbData` with LocalAlloc; LocalFree releases it.
                unsafe {
                    let _ = LocalFree(HLOCAL(self.ptr));
                }
                self.ptr = ptr::null_mut();
                self.len = 0;
            }
        }
    }

    fn make_blob(bytes: &[u8]) -> AppResult<CRYPT_INTEGER_BLOB> {
        if bytes.is_empty() {
            return Ok(CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: ptr::null_mut(),
            });
        }
        let len = u32::try_from(bytes.len())
            .map_err(|_| AppError::Dpapi("系统凭据数据超出长度限制".to_owned()))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: bytes.as_ptr() as *mut u8,
        })
    }

    pub fn protect_bytes_with_entropy_and_descr(
        plaintext: &[u8],
        entropy: &[u8],
        description: PCWSTR,
    ) -> AppResult<Vec<u8>> {
        if plaintext.is_empty() {
            return Err(AppError::Dpapi("系统凭据内容不能为空".to_owned()));
        }

        let in_blob = make_blob(plaintext)?;
        let entropy_blob = make_blob(entropy)?;
        let entropy_opt = if entropy.is_empty() {
            None
        } else {
            Some(&entropy_blob as *const _)
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // Safety: all pointers refer to valid slices/static literals for the call duration.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                description,
                entropy_opt,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if let Err(err) = ok {
            eprintln!(
                "FolioKey DPAPI protect error: {}",
                crate::sanitize_crash_text(&err.to_string())
            );
            return Err(AppError::Dpapi("系统凭据加密失败".to_owned()));
        }

        let len = out_blob.cbData as usize;
        let _guard = LocalFreeGuard::new(out_blob.pbData as *mut c_void, len, false);
        if out_blob.pbData.is_null() || len == 0 {
            return Err(AppError::Dpapi("系统凭据加密返回空数据".to_owned()));
        }

        // Safety: `out_blob.pbData` is valid for `len` bytes until `_guard` drops.
        let cipher = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
        Ok(cipher.to_vec())
    }

    pub fn protect_bytes_with_entropy(plaintext: &[u8], entropy: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy_and_descr(plaintext, entropy, PCWSTR::null())
    }

    pub fn unprotect_bytes_with_entropy(
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        if ciphertext.is_empty() {
            return Err(AppError::Dpapi("系统凭据数据为空或已损坏".to_owned()));
        }
        let in_blob = make_blob(ciphertext)?;
        let entropy_blob = make_blob(entropy)?;
        let entropy_opt = if entropy.is_empty() {
            None
        } else {
            Some(&entropy_blob as *const _)
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // Safety: all pointers refer to valid slices for the duration of this synchronous call.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                entropy_opt,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if let Err(err) = ok {
            eprintln!(
                "FolioKey DPAPI unprotect error: {}",
                crate::sanitize_crash_text(&err.to_string())
            );
            return Err(AppError::Dpapi("系统凭据解密失败".to_owned()));
        }

        let len = out_blob.cbData as usize;
        let _guard = LocalFreeGuard::new(out_blob.pbData as *mut c_void, len, true);
        if out_blob.pbData.is_null() || len == 0 {
            return Err(AppError::Dpapi("系统凭据解密返回空数据".to_owned()));
        }

        // Safety: `out_blob.pbData` is valid for `len` bytes until `_guard` drops and zeroizes it.
        let plain_slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
        Ok(Zeroizing::new(plain_slice.to_vec()))
    }

    pub fn protect_quick_unlock_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy_and_descr(
            plaintext,
            DPAPI_QUICK_UNLOCK_ENTROPY,
            w!("FolioKey Quick Unlock"),
        )
    }

    pub fn unprotect_quick_unlock_bytes(
        ciphertext: &[u8],
    ) -> AppResult<(Zeroizing<Vec<u8>>, bool)> {
        if let Ok(plain) = unprotect_bytes_with_entropy(ciphertext, DPAPI_QUICK_UNLOCK_ENTROPY) {
            return Ok((plain, false));
        }
        let legacy_plain = unprotect_bytes_with_entropy(ciphertext, DPAPI_LEGACY_ENTROPY)?;
        Ok((legacy_plain, true))
    }

    #[cfg(test)]
    pub fn protect_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy(plaintext, DPAPI_LEGACY_ENTROPY)
    }

    pub fn unprotect_bytes(ciphertext: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
        unprotect_bytes_with_entropy(ciphertext, DPAPI_LEGACY_ENTROPY)
    }
}

#[cfg(not(windows))]
mod win_dpapi {
    use zeroize::Zeroizing;

    use crate::error::{AppError, AppResult};

    pub fn protect_bytes_with_entropy(plaintext: &[u8], _entropy: &[u8]) -> AppResult<Vec<u8>> {
        if plaintext.is_empty() {
            return Err(AppError::Dpapi("系统凭据内容不能为空".to_owned()));
        }
        Err(AppError::Dpapi(
            "仅 Windows 平台支持系统凭据快捷解锁".to_owned(),
        ))
    }

    pub fn unprotect_bytes_with_entropy(
        _ciphertext: &[u8],
        _entropy: &[u8],
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        Err(AppError::Dpapi(
            "仅 Windows 平台支持系统凭据快捷解锁".to_owned(),
        ))
    }

    pub fn protect_quick_unlock_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy(plaintext, &[])
    }

    pub fn unprotect_quick_unlock_bytes(
        ciphertext: &[u8],
    ) -> AppResult<(Zeroizing<Vec<u8>>, bool)> {
        let plain = unprotect_bytes_with_entropy(ciphertext, &[])?;
        Ok((plain, false))
    }

    pub fn protect_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy(plaintext, &[])
    }

    pub fn unprotect_bytes(_ciphertext: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
        unprotect_bytes_with_entropy(&[], &[])
    }
}

/// Protects raw bytes using Windows DPAPI bound to the current Windows user and caller-supplied entropy.
pub fn protect_bytes_with_entropy(plaintext: &[u8], entropy: &[u8]) -> AppResult<Vec<u8>> {
    win_dpapi::protect_bytes_with_entropy(plaintext, entropy)
}

/// Unprotects DPAPI ciphertext into a zeroizing plaintext buffer using caller-supplied entropy.
pub fn unprotect_bytes_with_entropy(
    ciphertext: &[u8],
    entropy: &[u8],
) -> AppResult<Zeroizing<Vec<u8>>> {
    win_dpapi::unprotect_bytes_with_entropy(ciphertext, entropy)
}

/// Protects raw bytes using Windows DPAPI with legacy v1 entropy (kept for tests & legacy compatibility).
#[cfg(test)]
pub fn protect_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
    win_dpapi::protect_bytes(plaintext)
}

/// Unprotects DPAPI ciphertext protected with legacy v1 entropy.
#[cfg(test)]
pub fn unprotect_bytes(ciphertext: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
    win_dpapi::unprotect_bytes(ciphertext)
}

/// Protects the quick-unlock password with domain-separated v2 entropy and a DPAPI description label.
pub fn protect_quick_unlock_password(password: &str) -> AppResult<Vec<u8>> {
    win_dpapi::protect_quick_unlock_bytes(password.as_bytes())
}

/// Writes pre-encrypted DPAPI quick-unlock ciphertext atomically to `quick_unlock.dpapi`.
pub fn write_quick_unlock_bytes(data_dir: &Path, encrypted: &[u8]) -> AppResult<()> {
    atomic_write(&quick_unlock_path(data_dir), encrypted)
}

/// Saves the vault password encrypted via Windows DPAPI v2 entropy to `quick_unlock.dpapi`.
pub fn save_quick_unlock_password(data_dir: &Path, password: &str) -> AppResult<()> {
    let encrypted = protect_quick_unlock_password(password)?;
    write_quick_unlock_bytes(data_dir, &encrypted)
}

/// Reads and decrypts the DPAPI quick-unlock password from `quick_unlock.dpapi` with a bounded
/// size guard. Returns `(secret, needs_v2_upgrade)` so callers only persist the upgraded v2 blob
/// inside `io_mutex` AFTER the vault actually unlocks.
pub fn load_quick_unlock_password(data_dir: &Path) -> AppResult<(Zeroizing<String>, bool)> {
    let path = quick_unlock_path(data_dir);
    let ciphertext = read_file_bounded(&path, MAX_DPAPI_FILE_BYTES)?;
    let (mut plain_bytes, needs_upgrade) = win_dpapi::unprotect_quick_unlock_bytes(&ciphertext)?;
    let text = String::from_utf8(std::mem::take(&mut *plain_bytes)).map_err(|err| {
        let mut invalid_bytes = err.into_bytes();
        invalid_bytes.zeroize();
        AppError::Dpapi("系统凭据编码格式无效".to_owned())
    })?;
    Ok((Zeroizing::new(text), needs_upgrade))
}

/// Removes `quick_unlock.dpapi` if present.
pub fn clear_quick_unlock_password(data_dir: &Path) -> AppResult<()> {
    let path = quick_unlock_path(data_dir);
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Checks whether a DPAPI quick-unlock blob exists on disk.
pub fn has_quick_unlock_password(data_dir: &Path) -> bool {
    quick_unlock_path(data_dir).is_file()
}

/// Returns whether a legacy `local_meta.dpapi` key file is present on disk.
pub fn has_legacy_local_meta_key(data_dir: &Path) -> bool {
    local_meta_key_path(data_dir).exists()
}

/// Reads and decrypts a legacy `local_meta.dpapi` key for one-time `sync_meta.enc` migration to `FKSM\x02`.
///
/// Propagates transient filesystem errors directly and never overwrites or removes the file.
pub fn load_legacy_local_meta_key(data_dir: &Path) -> AppResult<MasterKey> {
    let path = local_meta_key_path(data_dir);
    let ciphertext = read_file_bounded(&path, MAX_DPAPI_FILE_BYTES)?;
    let plain = win_dpapi::unprotect_bytes(&ciphertext)?;
    if plain.len() != 32 {
        return Err(AppError::Dpapi("旧版元数据密钥长度无效".to_owned()));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain);
    let key = MasterKey::from_bytes(raw);
    raw.zeroize();
    Ok(key)
}

/// Removes a migrated legacy `local_meta.dpapi` file if present, ignoring `NotFound`.
pub fn remove_legacy_local_meta_key_if_present(data_dir: &Path) {
    let path = local_meta_key_path(data_dir);
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            eprintln!(
                "FolioKey warning: failed to remove migrated local_meta.dpapi: {}",
                crate::sanitize_crash_text(&err.to_string())
            );
        }
    }
}

#[cfg(test)]
#[allow(dead_code)]
fn test_write_legacy_local_meta_key(data_dir: &Path, key: &MasterKey) -> AppResult<()> {
    let mut raw = *key.as_bytes();
    let encrypted = win_dpapi::protect_bytes(&raw);
    raw.zeroize();
    atomic_write(&local_meta_key_path(data_dir), &encrypted?)
}

/// Helper exposed for tests that need a fresh CSPRNG 32-byte key.
#[cfg(test)]
pub(crate) fn random_master_key_for_test() -> MasterKey {
    use rand::rngs::OsRng;
    use rand::RngCore;
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let key = MasterKey::from_bytes(raw);
    raw.zeroize();
    key
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_protect_and_unprotect() -> AppResult<()> {
        let sample = b"foliokey-dpapi-roundtrip-secret";
        let encrypted = protect_bytes(sample)?;
        assert_ne!(encrypted.as_slice(), sample);
        let decrypted = unprotect_bytes(&encrypted)?;
        assert_eq!(decrypted.as_slice(), sample);
        Ok(())
    }

    #[test]
    fn dpapi_rejects_empty_plaintext_and_ciphertext() {
        assert!(protect_bytes(&[]).is_err());
        assert!(protect_quick_unlock_password("").is_err());
        assert!(unprotect_bytes(&[]).is_err());
        assert!(unprotect_bytes_with_entropy(&[], DPAPI_QUICK_UNLOCK_ENTROPY).is_err());
    }

    #[test]
    fn quick_unlock_v2_entropy_is_isolated_and_migrates_legacy_v1() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_dpapi_v2_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;

        let secret = "StrongPass!42";
        save_quick_unlock_password(&temp_dir, secret)?;
        let v2_cipher = fs::read(quick_unlock_path(&temp_dir))?;
        assert!(unprotect_bytes(&v2_cipher).is_err());
        assert!(unprotect_bytes_with_entropy(&v2_cipher, b"FolioKey.SyncPeers.v1").is_err());
        let (loaded_v2, needs_upgrade_v2) = load_quick_unlock_password(&temp_dir)?;
        assert_eq!(loaded_v2.as_str(), secret);
        assert!(!needs_upgrade_v2);

        // Write legacy v1 blob and ensure caller receives `needs_upgrade = true` without premature overwrite.
        let legacy_cipher = protect_bytes(secret.as_bytes())?;
        write_quick_unlock_bytes(&temp_dir, &legacy_cipher)?;
        assert!(unprotect_bytes_with_entropy(&legacy_cipher, DPAPI_QUICK_UNLOCK_ENTROPY).is_err());
        let (loaded_legacy, needs_upgrade_legacy) = load_quick_unlock_password(&temp_dir)?;
        assert_eq!(loaded_legacy.as_str(), secret);
        assert!(needs_upgrade_legacy);
        // Simulate caller persisting upgraded v2 blob after vault unlock succeeds.
        save_quick_unlock_password(&temp_dir, &loaded_legacy)?;
        let migrated_cipher = fs::read(quick_unlock_path(&temp_dir))?;
        assert!(unprotect_bytes(&migrated_cipher).is_err());
        assert!(
            unprotect_bytes_with_entropy(&migrated_cipher, DPAPI_QUICK_UNLOCK_ENTROPY).is_ok()
        );

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn load_legacy_local_meta_key_preserves_file_on_io_error() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_dpapi_io_{}", uuid::Uuid::new_v4()));
        let dir_as_file = local_meta_key_path(&temp_dir);
        fs::create_dir_all(&dir_as_file)?;

        assert!(has_legacy_local_meta_key(&temp_dir));
        assert!(load_legacy_local_meta_key(&temp_dir).is_err());
        assert!(dir_as_file.exists());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn legacy_local_meta_key_round_trip_and_cleanup() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_dpapi_legacy_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let expected = random_master_key_for_test();
        test_write_legacy_local_meta_key(&temp_dir, &expected)?;
        let loaded = load_legacy_local_meta_key(&temp_dir)?;
        assert_eq!(loaded.as_bytes(), expected.as_bytes());
        remove_legacy_local_meta_key_if_present(&temp_dir);
        assert!(!has_legacy_local_meta_key(&temp_dir));

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
