# Changelog

All notable changes to FolioKey are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-23

First general availability (GA) release of FolioKey.

### Cryptography & Vault Reliability
- Upgraded the default vault key derivation parameters to `scrypt (N = 65,536, r = 8, p = 2)` (64 MiB memory, 4× prior work factor) while retaining full import/export compatibility with standard Aegis Vault v1.
- Upgraded encrypted sync metadata storage to the `FKSM\x02` container format, generating a fresh random 32-byte salt on every write and deriving an independent `AES-256-GCM` key from the vault master key via `HKDF-SHA256`, with transparent migration from legacy `FKSM\x01`.
- Added user-confirmed archive-and-rebuild unlock recovery when companion sync metadata is corrupted, avoiding lockouts while preserving the corrupted file for inspection.
- Enforced bounded parsing and stricter local KDF validation guards across vault and sync metadata deserialization.

### Windows Desktop Hardening & UX
- Changed optional Windows DPAPI quick unlock to **disabled by default (explicit opt-in)** and separated DPAPI entropy by purpose (`QuickUnlock.v2`, `SyncPeers.v1`).
- Enabled screen-capture and recording protection by default via `SetWindowDisplayAffinity`, and added automatic vault locking on `Win+L` session lock and system suspend/resume.
- Added DLL sideloading defenses (`/DEPENDENTLOADFLAG:0x800` linker flag and `SetDefaultDllDirectories`), sanitized WebView2 environment variables in Release builds, and minimized Tauri IPC capabilities.
- Polished vault interaction reliability, input guards, and error feedback across desktop dialogs and settings.

### LAN Sync Protocol Hardening
- Enforced private-subnet gating on LAN sync traffic, tightened frame and timestamp bounds against replay and skew attacks, and added immediate out-of-band peer revocation.

### Android Security & Lifecycle
- Hardened hardware-backed biometric unlock (`BIOMETRIC_STRONG` `CryptoObject`) with transient Keystore exception handling to prevent accidental key deletion.
- Enforced `FLAG_SECURE` across the main window and all modal dialogs, added background auto-lock, and implemented Android 10+ sensitive clipboard catch-up clearing after process kill.
- Added `networkSecurityConfig` disallowing cleartext network traffic (`cleartextTrafficPermitted="false"`) and packaged 16 KB page-aligned native libraries.
- Enforced release keystore verification by default in Gradle Release builds (providing `android/keystore.properties.example` and explicit `-PallowDebugSigningForRelease=true` for local unsigned checks).

### Compatibility & Upgrade Notes
- **Seamless upgrade from `v0.3.x` / `v0.4.0`**: Existing vaults, paired LAN peers, and settings load automatically.
- **One-way format upgrades**: `sync_meta.enc` upgrades transparently from `FKSM\x01` to `FKSM\x02` on the next write; vaults re-saved with upgraded `scrypt` parameters (`N = 65,536, r = 8, p = 2`) remain compatible with standard Aegis Vault v1 readers supporting those parameters, though older FolioKey versions expecting `FKSM\x01` cannot read `FKSM\x02` metadata.
- **Windows DPAPI Quick Unlock**: Existing DPAPI quick-unlock blobs migrate cleanly to domain-separated entropy; new installations keep Quick Unlock turned off unless explicitly enabled in Settings.

## [0.4.0] - 2026-12-22

### Added
- **Windows**: Added a `Settings → About` tab and direct sidebar version shortcut (preserving the existing bottom-left `2×2` action layout); implemented host-side GitHub Releases update checking over native WinHTTP (manual trigger by default, optional daily auto-check disabled by default, 5s per-stage and 15s total read timeouts, 256 KiB response limit, redirects and cookies disabled, strict allowlisted external link opening, and plaintext release notes display); added `crash.log` status inspection, folder open, and clear actions.
- **Android**: Added a dedicated About & Updates section below Data & Sync in Settings; implemented GitHub Releases update checking over native `HttpsURLConnection` (manual trigger by default, auto-check disabled by default, without `REQUEST_INSTALL_PACKAGES` permission, strict allowlisted handoff to the system browser for downloads); added read-only `crash.log` viewing, copying, and clearing.

### Fixed & Security
- Fixed a byte-slicing panic on Windows when `assets[].digest` contains multibyte UTF-8 characters and fixed WinHTTP `HRESULT` error-code mapping.
- Tightened URL allowlists on both platforms to reject percent-encoded path traversal and unexpected query or fragment components.
- Fixed leftover background lock-screen exemptions when Android external link validation or launch fails, and added a foreground gate for delayed cold-start update checks.
- Switched `crash.log` reads on both platforms to bounded tail reads, with process-level mutex locking and `otpauth://` / `foliokey-pair://` redaction on Windows.
- Updated Windows to advance `last_update_check_ms` only when an update check succeeds, and guarded Android release-note truncation against splitting UTF-16 surrogate pairs.

## [0.3.2] - 2026-12-22

### Fixed
- **Core & FFI**: Changed LAN signaling disconnection to non-blocking immediate shutdown to avoid blocking calling threads when backgrounding or closing half-open connections; automatically deduplicated and normalized duplicate or blank entry UUIDs on vault load and import; enforced a dedicated 64 KiB frame size limit on LAN signaling control channels.
- **Android**: Fixed LAN sync teardown vs. vault-lock races, Android 14+ LAN discovery shutdown races, and crashes from uncaught exceptions during CameraX QR frame analysis; added uncaught exception handling for global coroutines and automatic recovery from corrupted preferences storage; hardened biometric prompt lifecycle checks, safe clipboard exception handling, and avatar color indexing bounds, plus strictly redacted local crash logging (no exception messages or sensitive data).
- **Windows**: Fixed host crashes when global shortcut plugin registration degrades or is unavailable; replaced raw thread spawning for delayed clipboard clearing and added a 3-second shutdown timeout when stopping local services on exit; added root-level and modal-level frontend error boundaries (with one-click safe vault lock recovery), null/runtime environment guards, and strictly redacted local crash logging.

## [0.3.1] - 2026-12-15

### Fixed
- **Windows**: Fixed bottom linear countdown bars detaching from the physical bottom edge on ungrouped or shorter cards in multi-column grids and eliminated press-scale jitter by anchoring the progress bar directly to the outer card container.
- **Windows & Android**: Unified the privacy visibility state machine across both platforms into a consistent one-way temporary peek model, resolving global-toggle vs. per-card state inversion and stale-override bugs; aligned desktop header and card eye icons to reflect current state and hid redundant per-card hide controls when global plaintext visibility is active (desktop card eye button and Android card overflow menu hide action).
- **Android**: Hardened bottom edge-flush progress bar layout on multi-column cards so the countdown bar stays anchored across all density configurations.

## [0.3.0] - 2026-12-15

### Added
- **Windows ↔ Android End-to-End Encrypted LAN Sync**:
  - Local TCP sync host on Windows with `mDNS` discovery (`_foliokey-sync._tcp.local.`) and network interface prioritization favoring physical LAN interfaces over virtual/tunnel adapters.
  - Mutual peer pairing via one-time QR codes (`foliokey-pair://`) using ephemeral `X25519` key exchange, `HKDF-SHA256` key derivation, `HMAC-SHA256` handshake authentication, and sequenced `AES-256-GCM` transport frames.
  - Mobile-initiated reverse LAN signaling (zero listening ports on Android): unlocked mobile devices maintain an authenticated foreground presence channel so desktop users can see online peers, trigger on-demand sync, and automatically notify online devices after local vault changes.
  - Cross-device synchronization of favorites, custom entry ordering, and per-parent folder ordering alongside strongly eventually consistent conflict resolution.
- **Native Android Client (Kotlin + Jetpack Compose + UniFFI)**:
  - Offline vault management and OTP generation backed by the shared Rust core over UniFFI `0.29`.
  - Purely offline CameraX + ZXing QR code scanning for standard `otpauth://` accounts and one-time desktop pairing codes.
  - Material 3 adaptive multi-density vault grid, long-press drag-and-drop reordering, and tri-state Light / Dark / System theming.

### Changed
- Unified visual hierarchy, dark-mode surface contrast, hairline borders, and non-stacking top-center pill status notifications across Windows and Android.
- Streamlined entry editing and lock/onboarding password flows with visibility toggles, strength indicators, and collapsible advanced OTP parameters.
- Consolidated repository licensing under `GPL-3.0-only` with explicit trademark reservation (`TRADEMARK.md`), bilingual documentation, and security reporting policies.

### Security
- Android quick unlock binds encrypted credentials to Class 3 strong biometrics (`BIOMETRIC_STRONG`) via Android Keystore / StrongBox `CryptoObject`; paired LAN peer link keys are stored in separate Keystore-backed AES-256-GCM envelopes.
- Android enables `FLAG_SECURE` by default to prevent screenshots and task-switcher previews and disables Android cloud backup and device transfer (`android:allowBackup="false"`).
- Windows seals paired LAN peer link keys via Windows DPAPI and wipes ephemeral pairing keys and QR matrices immediately upon expiry or dismissal without displaying plaintext pairing strings.

## [0.2.0] - 2026-12-14

### Added
- **Windows Desktop Client (Tauri v2 + React)**:
  - Local encrypted vault lifecycle with Aegis v1 (DB v3) import/export, rolling local backups, and optional Windows DPAPI quick unlock.
  - Tri-state Light / Dark / System semantic theme with flicker-free Win32 DWM titlebar synchronization and minimalist monochrome icon set.
  - Hardware-accelerated high-refresh-rate countdown indicators, single-source 1 Hz clock, next-period code pre-display and direct copy, and wipe-on-close offline migration QR codes.
  - Long-press drag-and-drop reordering for entries and sibling folders, collapsible sidebar, container-query responsive grid density, and full keyboard navigation.
  - Slide-over live-apply settings drawer, global hotkey recorder, tri-state privacy masking, launch-at-startup, and silent start-to-tray support.
  - Standard Windows PE version metadata and `asInvoker` execution manifest.

### Security
- Protected Windows clipboard writes flag copied tokens against `Win+V` clipboard history, cloud clipboard sync, and clipboard monitors, with sequence-verified timed clearing and immediate clearing on vault lock or exit.

## [0.1.0-core] - 2026-12-14

### Added
- **Shared Rust Core (`foliokey-core`)**:
  - Aegis Vault v1 (DB v3) compatible encryption and decryption engine (`scrypt` + detached-tag `AES-256-GCM`), supporting multi-slot password tolerance, automatic migration from plaintext and DB v1/v2 formats, and standards-compliant export.
  - Offline RFC 6238 TOTP (`SHA1` / `SHA256` / `SHA512`), RFC 4226 HOTP, and 5-character Steam Guard generator with tolerant Base32 sanitization and round-trip `otpauth://` URI parsing/export.
  - Slash-delimited collapsible multi-level folder tree over standard DB v3 groups with segment-safe cascade rename/delete, non-standard OTP metadata preservation, and multi-strategy backup merging.
  - Version-vector bidirectional sync merger with deletion tombstones, deterministic conflict copies, and encrypted companion sync metadata storage.

### Security
- Enforced strict `scrypt` memory, work-factor, and slot-count limits to mitigate denial-of-service vault payloads.
- Implemented two-pass exact-sized serialization into zeroized buffers and full memory erasure on vault session lock or drop.
