use std::fs;
use std::path::{Path, PathBuf};

use foliokey_core::MasterKey;
use rand::rngs::OsRng;
use rand::RngCore;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{AppError, AppResult};
use crate::storage::atomic_write;

const QUICK_UNLOCK_FILE: &str = "quick_unlock.dpapi";
const LOCAL_META_KEY_FILE: &str = "local_meta.dpapi";

#[cfg(windows)]
const DPAPI_ENTROPY: &[u8] = b"FolioKey.Windows.DPAPI.v1";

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

    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use zeroize::{Zeroize, Zeroizing};

    use super::DPAPI_ENTROPY;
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
            .map_err(|_| AppError::Dpapi("DPAPI buffer exceeds 4 GiB limit".to_owned()))?;
        Ok(CRYPT_INTEGER_BLOB {
            cbData: len,
            pbData: bytes.as_ptr() as *mut u8,
        })
    }

    pub fn protect_bytes_with_entropy(plaintext: &[u8], entropy: &[u8]) -> AppResult<Vec<u8>> {
        if plaintext.is_empty() {
            return Err(AppError::Dpapi(
                "DPAPI plaintext must not be empty".to_owned(),
            ));
        }

        let in_blob = make_blob(plaintext)?;
        let entropy_blob = make_blob(entropy)?;
        let entropy_opt = if entropy.is_empty() {
            None
        } else {
            Some(&entropy_blob as *const _)
        };
        let mut out_blob = CRYPT_INTEGER_BLOB::default();

        // Safety: all pointers refer to valid slices for the duration of this synchronous call.
        let ok = unsafe {
            CryptProtectData(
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
            return Err(AppError::Dpapi(format!("CryptProtectData failed: {err}")));
        }

        let len = out_blob.cbData as usize;
        let _guard = LocalFreeGuard::new(out_blob.pbData as *mut c_void, len, false);
        if out_blob.pbData.is_null() || len == 0 {
            return Err(AppError::Dpapi(
                "CryptProtectData returned empty output".to_owned(),
            ));
        }

        // Safety: `out_blob.pbData` is valid for `len` bytes until `_guard` drops.
        let cipher = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
        Ok(cipher.to_vec())
    }

    pub fn unprotect_bytes_with_entropy(
        ciphertext: &[u8],
        entropy: &[u8],
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        if ciphertext.is_empty() {
            return Err(AppError::Dpapi("DPAPI ciphertext is empty".to_owned()));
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
            return Err(AppError::Dpapi(format!("CryptUnprotectData failed: {err}")));
        }

        let len = out_blob.cbData as usize;
        let _guard = LocalFreeGuard::new(out_blob.pbData as *mut c_void, len, true);
        if out_blob.pbData.is_null() {
            return Err(AppError::Dpapi(
                "CryptUnprotectData returned null buffer".to_owned(),
            ));
        }

        // Safety: `out_blob.pbData` is valid for `len` bytes until `_guard` drops and zeroizes it.
        let plain_slice = unsafe { std::slice::from_raw_parts(out_blob.pbData, len) };
        Ok(Zeroizing::new(plain_slice.to_vec()))
    }

    pub fn protect_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        protect_bytes_with_entropy(plaintext, DPAPI_ENTROPY)
    }

    pub fn unprotect_bytes(ciphertext: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
        unprotect_bytes_with_entropy(ciphertext, DPAPI_ENTROPY)
    }
}

#[cfg(not(windows))]
mod win_dpapi {
    use zeroize::Zeroizing;

    use crate::error::{AppError, AppResult};

    pub fn protect_bytes_with_entropy(plaintext: &[u8], _entropy: &[u8]) -> AppResult<Vec<u8>> {
        if plaintext.is_empty() {
            return Err(AppError::Dpapi(
                "DPAPI plaintext must not be empty".to_owned(),
            ));
        }
        Err(AppError::Dpapi(
            "Windows DPAPI is only supported on Windows".to_owned(),
        ))
    }

    pub fn unprotect_bytes_with_entropy(
        _ciphertext: &[u8],
        _entropy: &[u8],
    ) -> AppResult<Zeroizing<Vec<u8>>> {
        Err(AppError::Dpapi(
            "Windows DPAPI is only supported on Windows".to_owned(),
        ))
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

/// Protects raw bytes using Windows DPAPI bound to the current Windows user and fixed app entropy.
pub fn protect_bytes(plaintext: &[u8]) -> AppResult<Vec<u8>> {
    win_dpapi::protect_bytes(plaintext)
}

/// Unprotects DPAPI ciphertext into a zeroizing plaintext buffer.
pub fn unprotect_bytes(ciphertext: &[u8]) -> AppResult<Zeroizing<Vec<u8>>> {
    win_dpapi::unprotect_bytes(ciphertext)
}

/// Writes pre-encrypted DPAPI quick-unlock ciphertext atomically to `quick_unlock.dpapi`.
pub fn write_quick_unlock_bytes(data_dir: &Path, encrypted: &[u8]) -> AppResult<()> {
    atomic_write(&quick_unlock_path(data_dir), encrypted)
}

/// Saves the vault password encrypted via Windows DPAPI to `quick_unlock.dpapi`.
pub fn save_quick_unlock_password(data_dir: &Path, password: &str) -> AppResult<()> {
    let encrypted = protect_bytes(password.as_bytes())?;
    write_quick_unlock_bytes(data_dir, &encrypted)
}

/// Reads and decrypts the DPAPI quick-unlock password from `quick_unlock.dpapi`.
pub fn load_quick_unlock_password(data_dir: &Path) -> AppResult<Zeroizing<String>> {
    let path = quick_unlock_path(data_dir);
    let ciphertext = fs::read(&path)?;
    let mut plain_bytes = unprotect_bytes(&ciphertext)?;
    let text = String::from_utf8(std::mem::take(&mut *plain_bytes)).map_err(|err| {
        let mut invalid_bytes = err.into_bytes();
        invalid_bytes.zeroize();
        AppError::Dpapi("DPAPI decrypted quick-unlock secret is not valid UTF-8".to_owned())
    })?;
    Ok(Zeroizing::new(text))
}

/// Removes `quick_unlock.dpapi` if present.
pub fn clear_quick_unlock_password(data_dir: &Path) -> AppResult<()> {
    let path = quick_unlock_path(data_dir);
    if path.exists() {
        fs::remove_file(path)?;
    }
    Ok(())
}

/// Checks whether a DPAPI quick-unlock blob exists on disk.
pub fn has_quick_unlock_password(data_dir: &Path) -> bool {
    quick_unlock_path(data_dir).is_file()
}

fn try_load_existing_meta_key(path: &Path) -> AppResult<MasterKey> {
    let ciphertext = fs::read(path)?;
    let plain = unprotect_bytes(&ciphertext)?;
    if plain.len() != 32 {
        return Err(AppError::Dpapi(format!(
            "local_meta.dpapi key length mismatch: expected 32 bytes, got {}",
            plain.len()
        )));
    }
    let mut raw = [0u8; 32];
    raw.copy_from_slice(&plain);
    let key = MasterKey::from_bytes(raw);
    raw.zeroize();
    Ok(key)
}

fn backup_corrupt_meta_key(path: &Path) {
    let corrupt_path = path.with_extension("dpapi.corrupt");
    if corrupt_path.exists() {
        let _ = fs::remove_file(&corrupt_path);
    }
    if let Err(err) = fs::rename(path, &corrupt_path) {
        eprintln!(
            "FolioKey warning: failed to move corrupt local_meta.dpapi to {}: {err}",
            corrupt_path.display()
        );
        let _ = fs::remove_file(path);
    }
}

/// Loads or lazily generates a 32-byte random [`MasterKey`] protected by DPAPI (`local_meta.dpapi`).
///
/// If an existing `local_meta.dpapi` is unreadable, fails DPAPI decryption, or does not yield
/// exactly 32 bytes, it is moved to `local_meta.dpapi.corrupt` and rotated automatically so
/// metadata key corruption never locks out the main vault.
pub fn load_or_create_local_meta_key(data_dir: &Path) -> AppResult<MasterKey> {
    let path = local_meta_key_path(data_dir);
    if path.exists() {
        match try_load_existing_meta_key(&path) {
            Ok(key) => return Ok(key),
            Err(err) => {
                eprintln!(
                    "FolioKey warning: local_meta.dpapi unreadable or corrupted ({err}); rotating key"
                );
                backup_corrupt_meta_key(&path);
            }
        }
    }

    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let encrypted = protect_bytes(&raw);
    let key = MasterKey::from_bytes(raw);
    raw.zeroize();
    let encrypted = encrypted?;
    atomic_write(&path, &encrypted)?;
    Ok(key)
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
    fn dpapi_rejects_empty_plaintext() {
        let err = protect_bytes(&[]);
        assert!(err.is_err());
    }

    #[test]
    fn local_meta_key_persists_and_reloads() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_dpapi_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let first = load_or_create_local_meta_key(&temp_dir)?;
        let second = load_or_create_local_meta_key(&temp_dir)?;
        assert_eq!(first.as_bytes(), second.as_bytes());
        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }

    #[test]
    fn local_meta_key_rotates_on_corrupt_file() -> AppResult<()> {
        let temp_dir =
            std::env::temp_dir().join(format!("foliokey_dpapi_corrupt_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir)?;
        let key_path = local_meta_key_path(&temp_dir);
        fs::write(&key_path, b"corrupted-dpapi-bytes")?;

        let rotated = load_or_create_local_meta_key(&temp_dir)?;
        assert!(temp_dir.join("local_meta.dpapi.corrupt").is_file());

        let reloaded = load_or_create_local_meta_key(&temp_dir)?;
        assert_eq!(rotated.as_bytes(), reloaded.as_bytes());

        let _ = fs::remove_dir_all(&temp_dir);
        Ok(())
    }
}
