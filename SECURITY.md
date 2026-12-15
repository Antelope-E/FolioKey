# Security Policy / 安全政策

## Supported Versions / 支持版本

| Version | Status | Notes |
| :--- | :--- | :--- |
| `0.3.x` | Supported | First public release line (Core, FFI, Windows Desktop, Android Client) |
| `0.2.0` | Unsupported | Private pre-release (never publicly distributed) / 私有预发布阶段（未公开发行） |
| `0.1.0-core` | Unsupported | Private pre-release (never publicly distributed) / 私有预发布阶段（未公开发行） |

---

## Cryptographic Primitives Inventory

FolioKey relies on vetted open-source cryptographic implementations in Rust and platform-native hardware keystores. FolioKey has **not yet undergone an independent third-party security audit**.

- **Master Key Derivation**: `scrypt` (default `N = 32,768`, `r = 8`, `p = 1` chosen for Aegis Vault v1 specification compatibility, with 32-byte random salt and strict import DoS limits: `log2(N) <= 20`, `r <= 32`, `p <= 16`, `<= 256 MiB` RAM, and `<= 16` slots).
- **At-Rest Vault & Metadata Encryption**:
  - Aegis Vault v1 (DB v3) encryption via `AES-256-GCM` with 96-bit random nonces (`OsRng`) and 128-bit detached authentication tags.
  - Companion `sync_meta.enc` encryption via `AES-256-GCM` inside an authenticated binary envelope (`FKSM` magic header + version byte bound as AAD) to protect entry/folder version vectors, deletion tombstones, and LWW ordering/favorite metadata independently of Aegis JSON.
- **LAN Pairing & Transport Encryption**:
  - Ephemeral `X25519` ECDH key exchange combined with a 32-byte pre-shared `link_key` generated at pairing time; ephemeral `X25519` private keys are zeroized immediately after each session ends to provide forward secrecy.
  - Session and directional key derivation via `HKDF-SHA256` (`RFC 5869`) bound to peer identities and handshake transcripts.
  - Mutual handshake authentication via `HMAC-SHA256` and per-frame directional `AES-256-GCM` encryption with 64-bit monotonic sequence numbers (`[1B frame_type][8B seq]`) to reject replay and reordering.
  - Mobile-initiated reverse LAN signaling runs over a domain-separated authenticated channel without requiring Android to open any inbound TCP listening port.
- **Memory Hygiene**: `zeroize` / `Zeroizing<T>` wrappers for master keys, OTP secrets, temporary pairing keys, and QR buffers; two-pass exact-sized serialization (`CountingWriter`) into pre-allocated `Zeroizing` buffers to avoid plaintext heap-reallocation leftovers; full memory erasure inside `VaultSession` on lock or drop.
- **Platform Key Wrapping**:
  - **Windows**: Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) with domain entropy (`FolioKey.Windows.DPAPI.v1`) for optional quick unlock and local metadata/peer key sealing.
  - **Android**: Android Keystore / StrongBox (`AES-256-GCM`, `foliokey_quick_unlock_v2` strictly bound to `BIOMETRIC_STRONG` via `BiometricPrompt.CryptoObject`; `foliokey_sync_peers_v1` for paired LAN peer link keys).

---

## Explicit Security Boundaries & Threat Model

### What FolioKey Protects Against

1. **Offline Vault Theft & Tampering**: Encrypted vault files, rolling backups, and `sync_meta.enc` resist offline brute-forcing (`scrypt`) and undetected ciphertext tampering (`AES-256-GCM`).
2. **LAN Eavesdropping, Replay & Unauthorized Peers**: Passive sniffers and unpaired LAN hosts cannot decrypt vault snapshots, inject frames, replay prior messages, or spoof a paired peer without the paired `link_key`.
3. **Casual Shoulder-Surfing & Clipboard Leakage**:
   - Windows clipboard writes apply `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, and `CanUploadToCloudClipboard`, then auto-clear by sequence number (`GetClipboardSequenceNumber`) and immediately on lock or exit.
   - Android marks clips with `EXTRA_IS_SENSITIVE`, enables `FLAG_SECURE` by default against screenshots and task-switcher previews, and excludes app data from cloud/device backups (`android:allowBackup="false"` and XML exclusion rules).
4. **In-Memory Redaction When Locked**: Locking or closing the app zeroizes decrypted master keys and secrets in `VaultSession` and FFI handles; list views exposed to the UI omit raw OTP secrets and private notes.

### Explicit Security Boundaries (Outside the Threat Model)

1. **Compromised Host OS / Root / Kernel Access**: If an attacker already holds administrator/root privileges, kernel debuggers, or malicious accessibility/screen-capture permissions on an unlocked device, no local user-space authenticator can prevent live memory inspection or UI capture while unlocked.
2. **Windows DPAPI Same-User Boundary**: Enabling **Quick Unlock** on Windows seals the unlock secret with DPAPI under the current Windows user account. Any process running under that same Windows user session on the same machine can invoke `CryptUnprotectData` with that user's credentials. Disable Quick Unlock if you share a Windows user account or require master password entry on every unlock.
3. **Physical Observation During QR Pairing or Export**: Pairing relies on trust-on-first-scan of the one-time `foliokey-pair://` QR code (`180s` TTL). Ensure no unauthorized person or camera captures the screen while pairing or displaying offline migration QR codes.
4. **Local Network Presence Visibility**: When mDNS automatic discovery is enabled, local subnet broadcasts advertise device online availability to other hosts on the same LAN.
5. **User-Disabled Protections & Plaintext Exports**: Disabling `FLAG_SECURE`, setting clipboard auto-clear timeout to `0`, or exporting unencrypted Aegis JSON backups weakens local confidentiality by explicit user choice.

---

## Reporting a Vulnerability / 漏洞负责任披露

**Please do NOT open public GitHub issues for security vulnerabilities.**

1. Open the repository's **Security** tab on GitHub and submit a private report via **[GitHub Security Advisories (Private Vulnerability Reporting)](https://github.com/Antelope-E/FolioKey/security/advisories/new)**.
2. Include the affected module (`core`, `ffi`, `desktop`, or `android`), version (`0.3.x`), reproduction steps or proof-of-concept, and security impact.
3. **Response Expectation**: Maintainers make a best-effort commitment to acknowledge private vulnerability reports within **72 hours** and coordinate remediation and responsible disclosure with the reporter.
4. **Never include real 2FA secrets, live OTP codes, personal vault dumps, or private contact emails** in any public issue or report; keep all communication inside GitHub Security Advisories.

---

## 中文安全政策要点

- **受支持版本**：当前仅对首个公开发行分支 `0.3.x` 提供安全更新；此前的 `0.2.0` 与 `0.1.0-core` 为未公开发行的私有预发布阶段，不再提供维护。
- **明确的安全边界与威胁模型**：
  - **有效防护范围**：离线保险库文件与同步元数据防暴力破解及防篡改；局域网同步通过会话结束即擦除临时 X25519 私钥保障前向安全，并防窃听、防重放、防未配对伪造；Windows 防 `Win+V`/云剪贴板/监听抓拍及退出清空；Android 强生物识别绑定硬件 Keystore/StrongBox、默认 `FLAG_SECURE` 防截屏并彻底禁止系统云备份；锁定或退出时自动擦除内存会话密钥。
  - **超出防护边界的情形**：宿主机已被 Root/管理员攻破或存在内核级调试/恶意无障碍抓屏权限时，任何用户态验证器都无法阻止已解锁期间的内存读取；Windows 开启「快捷解锁」遵循当前登录账户的 DPAPI 同账户边界，共用账户场景建议关闭；开启 mDNS 自动发现时会在同一局域网子网内广播设备在线态；一次性配对二维码（180 秒有效）与离线导出二维码期间需注意防范物理偷拍；用户主动关闭 `FLAG_SECURE` 或导出明文备份时须自行保管文件安全。
- **漏洞私密上报与响应预期**：请勿在公开 Issue 或安全报告中附带真实密钥与私人联系邮箱，统一通过 **[GitHub Security Advisories 私有漏洞报告](https://github.com/Antelope-E/FolioKey/security/advisories/new)** 私密沟通。维护者将尽力在 **72 小时内** 初步确认并与报告者协同修复与负责任披露。
