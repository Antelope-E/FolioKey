# Security Policy / 安全政策

## Supported Versions / 支持版本

| Version | Status | Notes |
| :--- | :--- | :--- |
| `1.0.x` | Supported | General availability (GA) release line (Core, FFI, Windows Desktop, Android Client) |
| `0.4.x` | Unsupported | Superseded by `1.0.0` |
| `0.3.x` | Unsupported | Superseded by `1.0.0` |
| `0.2.0` | Unsupported | Private pre-release (never publicly distributed) / 私有预发布阶段（未公开发行） |
| `0.1.0-core` | Unsupported | Private pre-release (never publicly distributed) / 私有预发布阶段（未公开发行） |

---

## Cryptographic Primitives Inventory

FolioKey relies on vetted open-source cryptographic implementations in Rust and platform-native hardware keystores. FolioKey has **not yet undergone an independent third-party security audit**.

- **Master Key Derivation**: `scrypt` (default `N = 65,536`, `r = 8`, `p = 2`, 64 MiB memory, 4× prior work factor; remains compatible with importing and exporting standard Aegis Vault v1 files; 32-byte random salt and strict import DoS limits: `log2(N) <= 20`, `r <= 32`, `p <= 16`, `<= 256 MiB` RAM, and `<= 16` slots).
- **At-Rest Vault & Metadata Encryption**:
  - Aegis Vault v1 (DB v3) encryption via `AES-256-GCM` with 96-bit random nonces (`OsRng`) and 128-bit detached authentication tags.
  - Companion `sync_meta.enc` encryption via the `FKSM\x02` authenticated binary container: every write generates a fresh random 32-byte salt and derives an independent `AES-256-GCM` key from the vault master key using `HKDF-SHA256`, binding the header as AAD to protect entry/folder version vectors, deletion tombstones, and LWW ordering/favorite metadata independently of Aegis JSON. Legacy `FKSM\x01` files migrate transparently on write; corrupted metadata supports user-confirmed archive-and-rebuild unlock.
- **LAN Pairing & Transport Encryption**:
  - Ephemeral `X25519` ECDH key exchange combined with a 32-byte pre-shared `link_key` generated at pairing time; ephemeral `X25519` private keys are zeroized immediately after each session ends to provide forward secrecy.
  - Session and directional key derivation via `HKDF-SHA256` (`RFC 5869`) bound to peer identities and handshake transcripts.
  - Mutual handshake authentication via `HMAC-SHA256` and per-frame directional `AES-256-GCM` encryption with 64-bit monotonic sequence numbers (`[1B frame_type][8B seq]`) to reject replay and reordering.
  - Private-subnet gating restricts LAN sync traffic to private local networks, paired peers support immediate out-of-band revocation, and mobile-initiated reverse LAN signaling operates over a domain-separated authenticated channel without requiring Android to open any inbound TCP listening port.
- **Memory Hygiene**: `zeroize` / `Zeroizing<T>` wrappers for master keys, OTP secrets, temporary pairing keys, and QR buffers; two-pass exact-sized serialization (`CountingWriter`) into pre-allocated `Zeroizing` buffers to avoid plaintext heap-reallocation leftovers; full memory erasure inside `VaultSession` on lock or drop.
- **Platform Key Wrapping & Host Defense**:
  - **Windows**: Optional DPAPI quick unlock (`CryptProtectData` / `CryptUnprotectData`) is **disabled by default (explicit opt-in)** and uses domain-separated entropy per purpose (`FolioKey.Windows.DPAPI.QuickUnlock.v2` for quick unlock, `FolioKey.SyncPeers.v1` for paired LAN peer keys, with legacy `v1` read support for migration). Additional host hardening includes screen-capture protection enabled by default (`SetWindowDisplayAffinity`), auto-lock on `Win+L` session lock and suspend/resume, `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories` DLL sideloading defense, and Release WebView2 environment sanitization with minimal Tauri capabilities.
  - **Android**: Android Keystore / StrongBox (`AES-256-GCM`, `foliokey_quick_unlock_v2` strictly bound to `BIOMETRIC_STRONG` via `BiometricPrompt.CryptoObject`; `foliokey_sync_peers_v1` for paired LAN peer link keys) with transient Keystore exception handling to prevent accidental key deletion, `FLAG_SECURE` enforced across the main window and all dialogs, background auto-lock, Android 10+ sensitive clipboard catch-up clearing after process kill, `networkSecurityConfig` disallowing cleartext traffic (`cleartextTrafficPermitted="false"`), and 16 KB page-aligned native libraries.

---

## Explicit Security Boundaries & Threat Model

### What FolioKey Protects Against

1. **Offline Vault Theft & Tampering**: Encrypted vault files (`scrypt N = 65,536, r = 8, p = 2`), rolling backups, and `FKSM\x02` `sync_meta.enc` resist offline brute-forcing and undetected ciphertext tampering.
2. **LAN Eavesdropping, Replay & Unauthorized Peers**: Passive sniffers and unpaired LAN hosts cannot decrypt vault snapshots, inject frames, replay prior messages, or spoof a paired peer without the paired `link_key`; private-subnet gating limits exposure outside local networks and revoked peers are cut off immediately out-of-band.
3. **Casual Shoulder-Surfing, Capture & Clipboard Leakage**:
   - Windows enables `SetWindowDisplayAffinity` screen-capture protection by default, locks automatically on `Win+L` and system suspend/resume, flags clipboard writes with `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, and `CanUploadToCloudClipboard`, and auto-clears by sequence number (`GetClipboardSequenceNumber`) and immediately on lock or exit.
   - Android marks clips with `EXTRA_IS_SENSITIVE` (with catch-up clearing after process kill on Android 10+), enforces `FLAG_SECURE` across the main window and all dialogs, locks in the background, disables cleartext traffic via `networkSecurityConfig`, and excludes app data from cloud/device backups (`android:allowBackup="false"` and XML exclusion rules).
4. **DLL Sideloading & Runtime Tampering (Windows)**: Release builds link with `/DEPENDENTLOADFLAG:0x800`, call `SetDefaultDllDirectories`, sanitize WebView2 environment variables, and restrict Tauri IPC capabilities to the minimum required surface.
5. **In-Memory Redaction When Locked**: Locking or closing the app zeroizes decrypted master keys and secrets in `VaultSession` and FFI handles; list views exposed to the UI omit raw OTP secrets and private notes.

### Explicit Security Boundaries (Outside the Threat Model)

1. **Compromised Host OS / Root / Kernel Access**: If an attacker already holds administrator/root privileges, kernel debuggers, or malicious accessibility/screen-capture permissions on an unlocked device, no local user-space authenticator can prevent live memory inspection or UI capture while unlocked.
2. **Windows DPAPI Same-User Boundary**: Quick Unlock is **off by default**. If you explicitly enable it on Windows, the unlock secret is sealed with DPAPI under the current Windows user account using domain-separated entropy. Any process running under that same Windows user session on the same machine can invoke `CryptUnprotectData` with that user's credentials. Keep Quick Unlock disabled if you share a Windows user account or require master password entry on every unlock.
3. **Physical Observation During QR Pairing or Export**: Pairing relies on trust-on-first-scan of the one-time `foliokey-pair://` QR code (`180s` TTL). Ensure no unauthorized person or camera captures the screen while pairing or displaying offline migration QR codes.
4. **Local Network Presence Visibility**: When mDNS automatic discovery is enabled, local subnet broadcasts advertise device online availability to other hosts on the same LAN.
5. **User-Disabled Protections & Plaintext Exports**: Disabling `FLAG_SECURE`, disabling Windows screen-capture protection, setting clipboard auto-clear timeout to `0`, or exporting unencrypted Aegis JSON backups weakens local confidentiality by explicit user choice.

---

## Reporting a Vulnerability / 漏洞负责任披露

**Please do NOT open public GitHub issues for security vulnerabilities.**

1. Open the repository's **Security** tab on GitHub and submit a private report via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/Antelope-E/FolioKey/security/advisories/new)**.
2. Include the affected module (`core`, `ffi`, `desktop`, or `android`), version (`1.0.x`), reproduction steps or proof-of-concept, and security impact.
3. **Response Expectation**: Maintainers make a best-effort commitment to acknowledge private vulnerability reports within **72 hours** and coordinate remediation and responsible disclosure with the reporter.
4. **Never include real 2FA secrets, live OTP codes, personal vault dumps, or private contact emails** in any public issue or report; keep all communication inside GitHub Security Advisories.

---

## 中文安全政策要点

- **受支持版本**：当前仅维护正式发布分支 `1.0.x`；历史公开版本（`0.4.x`、`0.3.x`）及私有预发布版本（`0.2.0`、`0.1.0-core`）均不再提供安全维护。
- **明确的安全边界与威胁模型**：
  - **有效防护范围**：离线保险库默认升级至 `scrypt (N = 65,536, r = 8, p = 2)`（64 MiB，兼容标准 Aegis v1）；独立同步元数据升级至 `FKSM\x02`（随机 32B 盐 + `HKDF-SHA256` 派生独立 AEAD 密钥，自动迁移 `FKSM\x01`，损坏支持确认后归档重建）；局域网同步具备前向安全（会话结束即 `zeroize` 临时 `X25519` 私钥）、私有网段门控、防重放与即时带外撤销；Windows 快捷解锁默认关闭（显式开启并按用途域分离熵值）、默认防截屏/录屏（`SetWindowDisplayAffinity`）、`Win+L`/休眠自动锁、`/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories` 防 DLL 侧加载、Release WebView2 环境变量清洗与最小化能力、剪贴板防监听与退出清空；Android 硬件强生物识别 `CryptoObject` 与瞬态异常防误删、主窗口与全弹窗 `FLAG_SECURE`、后台自动锁、Android 10+ 敏感剪贴板防强杀补清、`networkSecurityConfig` 禁明文流量、`allowBackup=false` 与 16 KB 页对齐原生库。
  - **超出防护边界的情形**：宿主机已被 Root/管理员攻破或存在内核级调试/恶意无障碍抓屏权限时，任何用户态验证器都无法阻止已解锁期间的内存读取；若用户显式开启 Windows「快捷解锁」，其保护边界仍受限于当前 Windows 登录账户的 DPAPI 边界，共用账户场景建议保持关闭；开启 mDNS 自动发现时会在同一局域网子网内广播设备在线态；一次性配对二维码（180 秒有效）与离线导出二维码期间需注意防范物理偷拍；用户主动关闭防截屏保护或导出明文备份时须自行保管文件安全。
- **漏洞私密上报与响应预期**：请勿在公开 Issue 或安全报告中附带真实密钥与私人联系邮箱，统一通过 **[GitHub Security Advisories 私有漏洞报告](https://github.com/Antelope-E/FolioKey/security/advisories/new)** 私密沟通。维护者将尽力在 **72 小时内** 初步确认并与报告者协同修复与负责任披露。
