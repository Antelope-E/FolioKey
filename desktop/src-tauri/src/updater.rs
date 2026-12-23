use serde::{Deserialize, Serialize};

use crate::error::{AppError, AppResult};

pub const REPO_URL: &str = "https://github.com/Antelope-E/FolioKey";
pub const REPO_URL_PREFIX: &str = "https://github.com/Antelope-E/FolioKey/";
pub const REPO_RELEASES_URL: &str = "https://github.com/Antelope-E/FolioKey/releases";

#[cfg(windows)]
const GITHUB_API_HOST: &str = "api.github.com";
#[cfg(windows)]
const GITHUB_LATEST_RELEASE_PATH: &str = "/repos/Antelope-E/FolioKey/releases/latest";
#[cfg(windows)]
const USER_AGENT: &str = concat!("FolioKey/", env!("CARGO_PKG_VERSION"));
#[cfg(windows)]
const REQUEST_HEADERS: &str =
    "Accept: application/vnd.github+json\r\nX-GitHub-Api-Version: 2026-03-10\r\n";
#[cfg(windows)]
const TIMEOUT_MS: i32 = 5_000;
#[cfg(windows)]
const MAX_UPDATE_RESPONSE_BYTES: usize = 256 * 1024;
#[cfg(windows)]
const READ_CHUNK_BYTES: usize = 16 * 1024;
#[cfg(windows)]
const TOTAL_READ_TIMEOUT_SECS: u64 = 15;

const MAX_NOTES_CHARS: usize = 1_500;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateCheckResultDto {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub published_at: Option<String>,
    pub release_url: String,
    pub download_url: Option<String>,
    pub checksums_url: Option<String>,
    pub asset_size_bytes: Option<u64>,
    pub asset_sha256: Option<String>,
    pub notes_plain: String,
    pub checked_at_ms: u64,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GitHubReleasePayload {
    tag_name: String,
    html_url: String,
    published_at: Option<String>,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
    assets: Vec<GitHubAssetPayload>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct GitHubAssetPayload {
    name: String,
    size: Option<u64>,
    browser_download_url: String,
    digest: Option<String>,
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_segment(seg: &str) -> Option<Vec<u8>> {
    let bytes = seg.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let &b = bytes.get(i)?;
        if b == b'%' {
            let hi = decode_hex_nibble(*bytes.get(i.saturating_add(1))?)?;
            let lo = decode_hex_nibble(*bytes.get(i.saturating_add(2))?)?;
            out.push((hi << 4) | lo);
            i = i.saturating_add(3);
        } else {
            out.push(b);
            i = i.saturating_add(1);
        }
    }
    Some(out)
}

fn is_forbidden_raw_url_byte(b: u8) -> bool {
    b <= 0x1F
        || b == 0x7F
        || b.is_ascii_whitespace()
        || matches!(
            b,
            b'?' | b'#' | b'\\' | b'"' | b'\'' | b'@' | b'<' | b'>' | b'`'
        )
}

fn is_forbidden_decoded_seg_byte(b: u8) -> bool {
    b <= 0x1F
        || b == 0x7F
        || b.is_ascii_whitespace()
        || matches!(
            b,
            b'%' | b'/' | b'\\' | b'?' | b'#' | b'@' | b'"' | b'\'' | b'<' | b'>' | b'`'
        )
}

fn invalid_url_error() -> AppError {
    AppError::InvalidInput("仅允许打开 FolioKey 官方 GitHub 仓库链接".to_owned())
}

/// Validates that an external URL targets strictly `https://github.com/Antelope-E/FolioKey`
/// or a safe normalized subpath under `https://github.com/Antelope-E/FolioKey/`.
pub fn validate_allowed_url(raw: &str) -> AppResult<String> {
    if raw.is_empty()
        || !raw.is_ascii()
        || raw.bytes().any(is_forbidden_raw_url_byte)
    {
        return Err(invalid_url_error());
    }

    if raw == REPO_URL || raw == REPO_URL_PREFIX {
        return Ok(raw.to_owned());
    }

    let Some(suffix) = raw.strip_prefix(REPO_URL_PREFIX) else {
        return Err(invalid_url_error());
    };

    for seg in suffix.split('/') {
        if seg.is_empty() {
            return Err(invalid_url_error());
        }
        let Some(decoded) = percent_decode_segment(seg) else {
            return Err(invalid_url_error());
        };
        if decoded == b"."
            || decoded == b".."
            || decoded.iter().copied().any(is_forbidden_decoded_seg_byte)
        {
            return Err(invalid_url_error());
        }
    }

    Ok(raw.to_owned())
}

/// Parses a stable SemVer triplet `major.minor.patch`, stripping optional leading `v`/`V`
/// and `+build` metadata. Any prerelease suffix (`-...`) returns `None`.
pub fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim();
    let without_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let core = without_v
        .split_once('+')
        .map_or(without_v, |(base, _)| base);

    if core.is_empty() || core.contains('-') {
        return None;
    }

    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }

    let is_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !is_digits(major_s) || !is_digits(minor_s) || !is_digits(patch_s) {
        return None;
    }

    let major = major_s.parse::<u64>().ok()?;
    let minor = minor_s.parse::<u64>().ok()?;
    let patch = patch_s.parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` when `candidate` is a valid stable SemVer strictly greater than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    matches!(
        (parse_semver_triplet(current), parse_semver_triplet(candidate)),
        (Some(curr), Some(cand)) if cand > curr
    )
}

/// Normalizes an optional GitHub asset digest (`sha256:<64 hex>` or `<64 hex>`) to lowercase hex.
pub fn parse_sha256_digest(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    let hex = match trimmed.split_once(':') {
        Some((prefix, rest)) if prefix.trim().eq_ignore_ascii_case("sha256") => rest.trim(),
        _ => trimmed,
    };

    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Normalizes line endings and safely truncates release notes to at most `1500` Unicode chars.
pub fn truncate_notes_plain(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim();
    let mut chars = trimmed.chars();
    let prefix: String = chars.by_ref().take(MAX_NOTES_CHARS).collect();
    if chars.next().is_some() {
        let mut truncated: String = trimmed.chars().take(MAX_NOTES_CHARS - 1).collect();
        truncated.push('…');
        truncated
    } else {
        prefix
    }
}

fn select_windows_asset(assets: &[GitHubAssetPayload]) -> Option<&GitHubAssetPayload> {
    assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().contains("windows-x64.exe"))
        .or_else(|| {
            assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower.ends_with(".exe") && (lower.contains("windows") || lower.contains("x64"))
            })
        })
        .or_else(|| {
            assets.iter().find(|a| {
                let lower = a.name.to_ascii_lowercase();
                lower.starts_with("foliokey") && lower.ends_with(".exe")
            })
        })
}

fn no_update_result(current_version: &str, checked_at_ms: u64) -> UpdateCheckResultDto {
    UpdateCheckResultDto {
        current_version: current_version.to_owned(),
        latest_version: current_version.to_owned(),
        has_update: false,
        published_at: None,
        release_url: REPO_RELEASES_URL.to_owned(),
        download_url: None,
        checksums_url: None,
        asset_size_bytes: None,
        asset_sha256: None,
        notes_plain: String::new(),
        checked_at_ms,
    }
}

/// Parses a GitHub Releases `/latest` JSON payload into a sanitized desktop DTO.
pub fn parse_github_release_response(
    body: &[u8],
    current_version: &str,
    checked_at_ms: u64,
) -> AppResult<UpdateCheckResultDto> {
    let release: GitHubReleasePayload = serde_json::from_slice(body)
        .map_err(|_| AppError::InvalidInput("获取版本信息失败，请稍后重试".to_owned()))?;

    if release.draft || release.prerelease {
        return Ok(no_update_result(current_version, checked_at_ms));
    }

    let Some((major, minor, patch)) = parse_semver_triplet(&release.tag_name) else {
        return Ok(no_update_result(current_version, checked_at_ms));
    };

    let latest_version = format!("{major}.{minor}.{patch}");
    let has_update = is_newer_version(current_version, &release.tag_name);

    let release_url = validate_allowed_url(&release.html_url)
        .unwrap_or_else(|_| REPO_RELEASES_URL.to_owned());

    let windows_asset = select_windows_asset(&release.assets);
    let download_url = windows_asset.and_then(|a| validate_allowed_url(&a.browser_download_url).ok());
    let asset_size_bytes = windows_asset.and_then(|a| a.size);
    let asset_sha256 = windows_asset.and_then(|a| parse_sha256_digest(a.digest.as_deref()));

    let checksums_url = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .and_then(|a| validate_allowed_url(&a.browser_download_url).ok());

    let published_at = release
        .published_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let notes_plain = truncate_notes_plain(release.body.as_deref().unwrap_or(""));

    Ok(UpdateCheckResultDto {
        current_version: current_version.to_owned(),
        latest_version,
        has_update,
        published_at,
        release_url,
        download_url,
        checksums_url,
        asset_size_bytes,
        asset_sha256,
        notes_plain,
        checked_at_ms,
    })
}

/// Checks the latest stable FolioKey release via Windows native WinHTTP (zero external HTTP crate).
pub fn check_latest_release(checked_at_ms: u64) -> AppResult<UpdateCheckResultDto> {
    let body = fetch_latest_release_json()?;
    parse_github_release_response(&body, env!("CARGO_PKG_VERSION"), checked_at_ms)
}

/// Opens a validated official FolioKey GitHub URL in the system default browser.
pub fn open_allowed_url(raw_url: &str) -> AppResult<()> {
    let safe_url = validate_allowed_url(raw_url)?;
    open_url_platform(&safe_url)
}

#[cfg(windows)]
fn to_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
fn map_winhttp_error(context: &str, code: u32) -> AppError {
    use windows::Win32::Networking::WinHttp::{
        ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_CONNECTION_ERROR,
        ERROR_WINHTTP_NAME_NOT_RESOLVED, ERROR_WINHTTP_SECURE_CERT_CN_INVALID,
        ERROR_WINHTTP_SECURE_CERT_DATE_INVALID, ERROR_WINHTTP_SECURE_CERT_REVOKED,
        ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE, ERROR_WINHTTP_SECURE_CHANNEL_ERROR,
        ERROR_WINHTTP_SECURE_FAILURE, ERROR_WINHTTP_SECURE_FAILURE_PROXY,
        ERROR_WINHTTP_SECURE_INVALID_CA, ERROR_WINHTTP_SECURE_INVALID_CERT, ERROR_WINHTTP_TIMEOUT,
    };

    let win32_code = if (code & 0xFFFF_0000) == 0x8007_0000 {
        code & 0xFFFF
    } else {
        code
    };

    let msg = match win32_code {
        ERROR_WINHTTP_TIMEOUT => "请求超时，请检查网络后重试".to_owned(),
        ERROR_WINHTTP_NAME_NOT_RESOLVED
        | ERROR_WINHTTP_CANNOT_CONNECT
        | ERROR_WINHTTP_CONNECTION_ERROR => "网络连接失败，请检查网络后重试".to_owned(),
        ERROR_WINHTTP_SECURE_CERT_CN_INVALID
        | ERROR_WINHTTP_SECURE_CERT_DATE_INVALID
        | ERROR_WINHTTP_SECURE_CERT_REVOKED
        | ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE
        | ERROR_WINHTTP_SECURE_CHANNEL_ERROR
        | ERROR_WINHTTP_SECURE_FAILURE
        | ERROR_WINHTTP_SECURE_FAILURE_PROXY
        | ERROR_WINHTTP_SECURE_INVALID_CA
        | ERROR_WINHTTP_SECURE_INVALID_CERT => "HTTPS 证书校验失败".to_owned(),
        _ => format!("{context}（错误码 {win32_code}）"),
    };
    AppError::Io(msg)
}

#[cfg(windows)]
fn fetch_latest_release_json() -> AppResult<Vec<u8>> {
    use core::ffi::c_void;
    use std::mem::size_of;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::GetLastError;
    use windows::Win32::Networking::WinHttp::{
        WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest,
        WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse,
        WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts, INTERNET_DEFAULT_HTTPS_PORT,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
        WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE,
        WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2, WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        WINHTTP_OPTION_DISABLE_FEATURE, WINHTTP_OPTION_REDIRECT_POLICY,
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER, WINHTTP_OPTION_SECURE_PROTOCOLS,
        WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
    };

    struct WinHttpHandle(*mut c_void);

    impl Drop for WinHttpHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // Safety: `self.0` was returned by a WinHTTP open/connect/request call and is closed once.
                unsafe {
                    let _ = WinHttpCloseHandle(self.0);
                }
            }
        }
    }

    let ua_wide = to_wide_nul(USER_AGENT);
    let session_raw = unsafe {
        let h = WinHttpOpen(
            PCWSTR(ua_wide.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if h.is_null() {
            WinHttpOpen(
                PCWSTR(ua_wide.as_ptr()),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            )
        } else {
            h
        }
    };
    if session_raw.is_null() {
        let code = unsafe { GetLastError().0 };
        return Err(map_winhttp_error("初始化网络组件失败", code));
    }
    let session = WinHttpHandle(session_raw);

    unsafe {
        if let Err(err) =
            WinHttpSetTimeouts(session.0, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS, TIMEOUT_MS)
        {
            return Err(map_winhttp_error(
                "设置请求超时失败",
                err.code().0 as u32,
            ));
        }

        // Enforce TLS 1.2+ (allowing TLS 1.3 when supported by the host Windows build).
        let tls_12_13: u32 =
            WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
        if WinHttpSetOption(
            Some(session.0.cast_const()),
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            Some(&tls_12_13.to_ne_bytes()),
        )
        .is_err()
        {
            let tls_12: u32 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
            if let Err(err) = WinHttpSetOption(
                Some(session.0.cast_const()),
                WINHTTP_OPTION_SECURE_PROTOCOLS,
                Some(&tls_12.to_ne_bytes()),
            ) {
                return Err(map_winhttp_error("配置安全传输协议失败", err.code().0 as u32));
            }
        }
    }

    let host_wide = to_wide_nul(GITHUB_API_HOST);
    let connect_raw = unsafe {
        WinHttpConnect(
            session.0,
            PCWSTR(host_wide.as_ptr()),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        )
    };
    if connect_raw.is_null() {
        let code = unsafe { GetLastError().0 };
        return Err(map_winhttp_error("连接服务器失败", code));
    }
    let connect = WinHttpHandle(connect_raw);

    let path_wide = to_wide_nul(GITHUB_LATEST_RELEASE_PATH);
    let request_raw = unsafe {
        WinHttpOpenRequest(
            connect.0,
            w!("GET"),
            PCWSTR(path_wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        )
    };
    if request_raw.is_null() {
        let code = unsafe { GetLastError().0 };
        return Err(map_winhttp_error("创建请求失败", code));
    }
    let request = WinHttpHandle(request_raw);

    unsafe {
        // Strictly forbid automatic redirects and cookies on anonymous update checks.
        let redirect_policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_REDIRECT_POLICY,
            Some(&redirect_policy.to_ne_bytes()),
        )
        .map_err(|_| AppError::Io("无法初始化更新请求，请稍后重试".to_owned()))?;

        let disable_features: u32 = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(
            Some(request.0.cast_const()),
            WINHTTP_OPTION_DISABLE_FEATURE,
            Some(&disable_features.to_ne_bytes()),
        )
        .map_err(|_| AppError::Io("无法初始化更新请求，请稍后重试".to_owned()))?;

        let headers_utf16: Vec<u16> = REQUEST_HEADERS.encode_utf16().collect();
        WinHttpSendRequest(request.0, Some(&headers_utf16), None, 0, 0, 0)
            .map_err(|err| map_winhttp_error("发送请求失败", err.code().0 as u32))?;

        WinHttpReceiveResponse(request.0, std::ptr::null_mut())
            .map_err(|err| map_winhttp_error("读取响应失败", err.code().0 as u32))?;

        let mut status_code: u32 = 0;
        let mut status_len = size_of::<u32>() as u32;
        let mut header_index: u32 = 0;
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            PCWSTR::null(),
            Some((&mut status_code as *mut u32).cast::<c_void>()),
            &mut status_len,
            &mut header_index,
        )
        .map_err(|err| map_winhttp_error("读取响应状态失败", err.code().0 as u32))?;

        match status_code {
            200 => {}
            403 | 429 => {
                return Err(AppError::Io("请求过于频繁，请稍后重试".to_owned()));
            }
            404 => {
                return Err(AppError::Io("暂未找到已发布版本".to_owned()));
            }
            300..=399 => {
                return Err(AppError::Io("请求被重定向，已中止检查".to_owned()));
            }
            other => {
                return Err(AppError::Io(format!("检查更新失败（HTTP {other}）")));
            }
        }

        let mut body: Vec<u8> = Vec::with_capacity(8 * 1024);
        let mut chunk = vec![0u8; READ_CHUNK_BYTES];
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(TOTAL_READ_TIMEOUT_SECS);
        loop {
            if std::time::Instant::now() >= deadline {
                return Err(AppError::Io("请求超时，请检查网络后重试".to_owned()));
            }

            let mut available: u32 = 0;
            WinHttpQueryDataAvailable(request.0, &mut available)
                .map_err(|err| map_winhttp_error("读取响应数据失败", err.code().0 as u32))?;
            if std::time::Instant::now() >= deadline {
                return Err(AppError::Io("请求超时，请检查网络后重试".to_owned()));
            }
            if available == 0 {
                break;
            }

            let to_read = usize::try_from(available)
                .unwrap_or(READ_CHUNK_BYTES)
                .min(chunk.len());
            if body.len().saturating_add(to_read) > MAX_UPDATE_RESPONSE_BYTES {
                return Err(AppError::Io("更新信息体积超出限制，已中止检查".to_owned()));
            }

            let mut read_bytes: u32 = 0;
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast::<c_void>(),
                to_read as u32,
                &mut read_bytes,
            )
            .map_err(|err| map_winhttp_error("读取响应数据失败", err.code().0 as u32))?;
            if read_bytes == 0 {
                break;
            }

            let n = read_bytes as usize;
            if n > to_read {
                return Err(AppError::Io("读取响应异常，请稍后重试".to_owned()));
            }
            if body.len().saturating_add(n) > MAX_UPDATE_RESPONSE_BYTES {
                return Err(AppError::Io("更新信息体积超出限制，已中止检查".to_owned()));
            }
            let Some(slice) = chunk.get(..n) else {
                return Err(AppError::Io("读取响应异常，请稍后重试".to_owned()));
            };
            body.extend_from_slice(slice);
        }

        Ok(body)
    }
}

#[cfg(not(windows))]
fn fetch_latest_release_json() -> AppResult<Vec<u8>> {
    Err(AppError::Io("当前平台暂不支持内置检查更新".to_owned()))
}

#[cfg(windows)]
fn open_url_platform(safe_url: &str) -> AppResult<()> {
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let url_wide = to_wide_nul(safe_url);
    // Safety: `url_wide` is a valid NUL-terminated UTF-16 string and `safe_url` passed strict whitelist validation.
    let hinst = unsafe {
        ShellExecuteW(
            HWND(std::ptr::null_mut()),
            w!("open"),
            PCWSTR(url_wide.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (hinst.0 as isize) > 32 {
        Ok(())
    } else {
        Err(AppError::Io("无法打开系统默认浏览器".to_owned()))
    }
}

#[cfg(not(windows))]
fn open_url_platform(safe_url: &str) -> AppResult<()> {
    let _ = safe_url;
    Err(AppError::Io("当前平台暂不支持打开外部链接".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_comparison() {
        assert_eq!(parse_semver_triplet("0.4.0"), Some((0, 4, 0)));
        assert_eq!(parse_semver_triplet("v0.4.1"), Some((0, 4, 1)));
        assert_eq!(parse_semver_triplet("V1.2.3+build.45"), Some((1, 2, 3)));
        assert_eq!(parse_semver_triplet("v0.5.0-alpha.1"), None);
        assert_eq!(parse_semver_triplet("0.5.0-rc1"), None);
        assert_eq!(parse_semver_triplet("0.5"), None);
        assert_eq!(parse_semver_triplet("0.5.a"), None);
        assert_eq!(parse_semver_triplet(""), None);

        assert!(is_newer_version("0.4.0", "v0.4.1"));
        assert!(is_newer_version("0.4.0", "v0.10.0"));
        assert!(is_newer_version("0.4.0", "1.0.0+meta"));
        assert!(!is_newer_version("0.4.0", "v0.4.0"));
        assert!(!is_newer_version("0.4.0", "v0.3.9"));
        assert!(!is_newer_version("0.4.0", "v0.5.0-beta.1"));
    }

    #[test]
    fn url_whitelist_accepts_only_official_repo_https() {
        assert!(validate_allowed_url("https://github.com/Antelope-E/FolioKey").is_ok());
        assert!(validate_allowed_url("https://github.com/Antelope-E/FolioKey/").is_ok());
        assert!(validate_allowed_url(
            "https://github.com/Antelope-E/FolioKey/releases/tag/v0.4.1"
        )
        .is_ok());
        assert!(validate_allowed_url(
            "https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/FolioKey-v0.4.1-windows-x64.exe"
        )
        .is_ok());
        assert!(validate_allowed_url(
            "https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/SHA256SUMS.txt"
        )
        .is_ok());

        for bad in [
            "",
            "http://github.com/Antelope-E/FolioKey",
            "https://github.com/Antelope-E/FolioKey-evil",
            "https://github.com/Antelope-E/FolioKey/releases/tag/v1\n",
            "https://github.com/Antelope-E/FolioKey/releases/tag/v1 next",
            "https://github.com/Antelope-E/FolioKey/../other",
            "https://github.com/Antelope-E/FolioKey\\releases",
            "https://github.com/Antelope-E/FolioKey/%2e%2e/%2e%2e/evil/repo",
            "https://github.com/Antelope-E/FolioKey/.%2e/%2e./evil/repo",
            "https://github.com/Antelope-E/FolioKey/releases/..%2f..%2f..%2fevil/repo",
            "https://github.com/Antelope-E/FolioKey/releases/%5c..",
            "https://github.com/Antelope-E/FolioKey/releases/%252e%252e/evil",
            "https://github.com/Antelope-E/FolioKey/releases%00",
            "https://github.com/Antelope-E/FolioKey/\"--flag",
            "https://github.com/Antelope-E/FolioKey/releases?x=1",
            "https://github.com/Antelope-E/FolioKey//releases",
            "https://github.com/Antelope-E/FolioKey#frag",
            "https://github.com/Antelope-E/FolioKey/releases/%ZZ",
            "https://github.com/Antelope-E/FolioKey/releases/a@b",
            "https://github.com/Antelope-E/FolioKey/releases/中文",
            "https://example.com/Antelope-E/FolioKey",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
        ] {
            assert!(validate_allowed_url(bad).is_err(), "should reject: {bad}");
        }
    }

    #[test]
    fn parse_sha256_digest_handles_multibyte_utf8_and_spaced_prefix() {
        let valid_sha = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90";
        assert_eq!(parse_sha256_digest(Some("校验码12345")), None);
        assert_eq!(parse_sha256_digest(Some("校验码:12345")), None);
        assert_eq!(
            parse_sha256_digest(Some(&format!("SHA256: {valid_sha}"))),
            Some(valid_sha.to_ascii_lowercase())
        );
    }

    #[cfg(windows)]
    #[test]
    fn map_winhttp_error_unwraps_hresult_codes() {
        assert!(map_winhttp_error("x", 0x8007_2EE2).to_string().contains("超时"));
        assert!(map_winhttp_error("x", 0x8007_2F0D).to_string().contains("证书"));
        assert!(map_winhttp_error("x", 0x8007_2EE7)
            .to_string()
            .contains("网络连接失败"));
    }

    #[test]
    fn parse_github_release_extracts_assets_digest_and_truncates_notes() -> AppResult<()> {
        let valid_sha = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90";
        let long_notes = "更".repeat(1_800);
        let payload = serde_json::json!({
            "tag_name": "v0.4.1+win",
            "html_url": "https://github.com/Antelope-E/FolioKey/releases/tag/v0.4.1",
            "published_at": "2026-12-23T08:00:00Z",
            "body": long_notes,
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "FolioKey-v0.4.1-windows-x64.exe",
                    "size": 12345678,
                    "browser_download_url": "https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/FolioKey-v0.4.1-windows-x64.exe",
                    "digest": format!("sha256:{valid_sha}")
                },
                {
                    "name": "SHA256SUMS.txt",
                    "size": 256,
                    "browser_download_url": "https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/SHA256SUMS.txt"
                }
            ]
        });

        let dto = parse_github_release_response(
            payload.to_string().as_bytes(),
            "0.4.0",
            1_700_000_123_456,
        )?;
        assert!(dto.has_update);
        assert_eq!(dto.current_version, "0.4.0");
        assert_eq!(dto.latest_version, "0.4.1");
        assert_eq!(dto.published_at.as_deref(), Some("2026-12-23T08:00:00Z"));
        assert_eq!(dto.asset_size_bytes, Some(12_345_678));
        assert_eq!(
            dto.asset_sha256.as_deref(),
            Some(valid_sha.to_ascii_lowercase().as_str())
        );
        assert_eq!(
            dto.download_url.as_deref(),
            Some("https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/FolioKey-v0.4.1-windows-x64.exe")
        );
        assert_eq!(
            dto.checksums_url.as_deref(),
            Some("https://github.com/Antelope-E/FolioKey/releases/download/v0.4.1/SHA256SUMS.txt")
        );
        assert_eq!(dto.notes_plain.chars().count(), MAX_NOTES_CHARS);
        assert!(dto.notes_plain.ends_with('…'));
        assert_eq!(dto.checked_at_ms, 1_700_000_123_456);

        let untrusted_asset = serde_json::json!({
            "tag_name": "v0.4.2",
            "html_url": "https://evil.example/release",
            "draft": false,
            "prerelease": false,
            "assets": [
                {
                    "name": "FolioKey-v0.4.2-windows-x64.exe",
                    "size": 100,
                    "browser_download_url": "https://evil.example/payload.exe",
                    "digest": "sha256:not-a-valid-hex"
                }
            ]
        });
        let dto2 = parse_github_release_response(untrusted_asset.to_string().as_bytes(), "0.4.0", 9)?;
        assert!(dto2.has_update);
        assert_eq!(dto2.release_url, REPO_RELEASES_URL);
        assert_eq!(dto2.download_url, None);
        assert_eq!(dto2.asset_sha256, None);
        Ok(())
    }

    #[test]
    fn parse_github_release_ignores_draft_and_prerelease() -> AppResult<()> {
        for case in [
            serde_json::json!({ "tag_name": "v9.0.0", "draft": true, "prerelease": false }),
            serde_json::json!({ "tag_name": "v9.0.0", "draft": false, "prerelease": true }),
            serde_json::json!({ "tag_name": "v9.0.0-beta.1", "draft": false, "prerelease": false }),
        ] {
            let dto = parse_github_release_response(case.to_string().as_bytes(), "0.4.0", 42)?;
            assert!(!dto.has_update);
            assert_eq!(dto.latest_version, "0.4.0");
            assert_eq!(dto.download_url, None);
        }
        Ok(())
    }
}
