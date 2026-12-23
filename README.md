<div align="center">
  <img src="./desktop/public/icon.svg" alt="FolioKey Logo" width="88" height="88" />
  <h1>FolioKey</h1>
  <p><strong>Offline-first, Aegis-compatible cross-platform 2FA authenticator for Windows &amp; Android with end-to-end encrypted LAN sync</strong></p>
  <p><strong>English</strong> | <a href="./README_zh.md">简体中文</a></p>
  <p>
    <a href="https://github.com/Antelope-E/FolioKey/releases/latest"><img src="https://img.shields.io/badge/Version-v1.0.0-2563EB?style=flat-square" alt="Version v1.0.0" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-D97706?style=flat-square" alt="License: GPL-3.0-only" /></a>
    <a href="#architecture"><img src="https://img.shields.io/badge/Rust-Core%20%2B%20UniFFI-DE5833?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
    <a href="#2-windows-desktop-tauri-v2"><img src="https://img.shields.io/badge/Tauri-v2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
    <a href="#3-android-native-client"><img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=black" alt="Android / Jetpack Compose" /></a>
    <a href="#security--cryptography-overview"><img src="https://img.shields.io/badge/Format-Aegis%20Compatible-6366F1?style=flat-square" alt="Aegis Compatible" /></a>
  </p>
  <p>
    <a href="#core-highlights">Highlights</a> ·
    <a href="#screenshots">Screenshots</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#security--cryptography-overview">Security</a> ·
    <a href="#download">Download</a> ·
    <a href="#build--test-from-source">Build</a> ·
    <a href="#known-limitations">Limitations</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./CONTRIBUTING.md">Contributing</a>
  </p>
</div>

> [!WARNING]
> **`v1.0.0` is the first general availability (GA) release of FolioKey.** FolioKey has **not yet undergone an independent third-party security audit** — always retain an independent encrypted backup before importing or migrating critical 2FA accounts.

<p align="center">
  <img src="./docs/assets/preview-hero.png" alt="FolioKey Windows light/dark desktop and Android client preview" width="100%" />
</p>

---

## Core Highlights

- **Offline-First, Local-Only Vault**: Zero cloud servers, zero accounts, and zero telemetry. Vault entries, folder hierarchies, and companion sync metadata are encrypted locally and erased from memory on lock or exit via `zeroize`.
- **Aegis Vault v1 (DB v3) Read/Write Compatibility**: Native read/write support for Aegis encrypted vaults (`scrypt` `N = 2^16 / 65,536, r = 8, p = 2`, 64 MiB + detached-tag `AES-256-GCM`, DB v3), plaintext and DB v1/v2 migration, and standard encrypted backup export.
- **Complete Offline OTP Engine**: Supports RFC 6238 **TOTP** (`SHA1` / `SHA256` / `SHA512`), RFC 4226 **HOTP**, and **Steam Guard** 5-character tokens, plus round-trip `otpauth://` URI parsing and export.
- **Windows ↔ Android E2EE LAN Sync**:
  - The desktop TCP sync listener opens only when explicitly enabled or pairing, with **mDNS** (`_foliokey-sync._tcp.local.`) discovery, private-subnet gating, and interface ranking favoring physical LAN adapters over virtual or tunnel interfaces (such as WSL or Docker).
  - Mutual peer authentication combines ephemeral `X25519` key exchange (ephemeral private keys are zeroized immediately after each session ends for forward secrecy), a persistent `link_key`, `HKDF-SHA256`, `HMAC-SHA256`, directional `AES-256-GCM` frames with monotonic sequence numbers, replay protection, and immediate out-of-band peer revocation.
  - **Distinct merge semantics**: entries and folder hierarchy achieve strong eventual consistency via version vectors, deletion tombstones, and deterministic conflict copies; favorites and custom ordering (entry order and per-parent folder order) converge using **last-write-wins (LWW)**.
- **Mobile-Initiated Reverse Signaling (Zero Listening Ports on Android)**: Android never opens an inbound TCP listening port. While unlocked in the foreground, it maintains an authenticated reverse LAN signaling channel so Windows shows live peer presence, triggers on-demand sync, and debounces local edits (`2.5s`) to notify online phones.
- **Desktop & Mobile Privacy Controls**:
  - **Windows (Tauri v2 + React)**: DPAPI quick unlock disabled by default (explicit opt-in) with domain-separated entropy per purpose, screen-capture protection enabled by default (`SetWindowDisplayAffinity`), auto-lock on `Win+L` session lock and suspend/resume, `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories` DLL sideloading defense, Release WebView2 environment sanitization with minimal Tauri capabilities, clipboard writes flagged against `Win+V` history/cloud sync/monitors with sequence-checked auto-clear, native Win32 DWM light/dark titlebar synchronization, and drag-and-drop card/folder reordering.
  - **Android (Jetpack Compose + Material 3)**: Purely offline CameraX + ZXing QR scanner, Class 3 strong biometric quick unlock bound to Android Keystore / StrongBox (`CryptoObject`) with transient exception handling to prevent accidental key deletion, `FLAG_SECURE` across the main window and all dialogs, background auto-lock, Android 10+ sensitive clipboard catch-up clearing after process kill, `networkSecurityConfig` disallowing cleartext traffic, `allowBackup="false"`, and 16 KB page-aligned native libraries.

---

## Screenshots

### End-to-End Encrypted LAN Sync (Windows ↔ Android)

<p align="center">
  <img src="./docs/assets/preview-lan-sync.png" alt="FolioKey Windows and Android end-to-end encrypted LAN sync preview" width="100%" />
</p>

### Android Multi-Density & Multi-Column Vault Views

<p align="center">
  <img src="./docs/assets/preview-android-layouts.png" alt="FolioKey Android multi-density and multi-column vault layout preview" width="100%" />
</p>

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-en-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-en-light.svg" />
    <img alt="FolioKey Architecture" src="./docs/assets/architecture-en-light.svg" width="100%" />
  </picture>
</p>

```text
FolioKey/
├── core/            # Shared Rust security core (Aegis crypto, OTP, folder tree, version-vector merge, LAN protocol)
├── ffi/             # UniFFI 0.29 bridge exporting zeroized session handles & LAN sync client to Android
├── desktop/         # Windows desktop app (Vite + React + TypeScript + Tailwind CSS + Tauri v2 + Rust TCP/mDNS host)
├── android/         # Native Android client (Kotlin + Jetpack Compose + Material 3 + CameraX / ZXing + Keystore)
├── SECURITY.md      # Cryptographic inventory, threat model boundaries & private vulnerability reporting
├── CONTRIBUTING.md  # Contribution workflow, security and code quality standards & GPL-3.0-only compliance
├── TRADEMARK.md     # Brand/icon rights reservation (GPLv3 §7(e)) & anti-collision package policy
├── CHANGELOG.md     # User-facing release history
└── LICENSE          # GNU General Public License v3.0 only
```

---

## Security & Cryptography Overview

| Domain | Mechanism & Primitives | Protection Scope |
| :--- | :--- | :--- |
| **Vault At-Rest** | `scrypt` (`N = 2^16 / 65,536`, `r = 8`, `p = 2`, 64 MiB, 4× prior work factor; compatible with importing and exporting standard Aegis Vault v1; strict DoS bounds on import) + `AES-256-GCM` (12B nonce, 16B detached tag) | Aegis v1/DB v3 compatible encryption; two-pass exact-sized serialization into `Zeroizing` buffers and zeroized in-memory vault session |
| **Sync Metadata** | Separate encrypted `sync_meta.enc` using `FKSM\x02` container (random 32-byte salt per write + `HKDF-SHA256` deriving an independent AEAD key from the vault master key, AAD-bound `AES-256-GCM`) | Transparent migration from legacy `FKSM\x01`; user-confirmed archive-and-rebuild unlock on metadata corruption; protects version vectors, tombstones, and LWW ordering/favorite metadata independently of standard Aegis JSON |
| **LAN Transport** | Ephemeral `X25519` ECDH + `link_key` + `HKDF-SHA256` + `HMAC-SHA256` + `AES-256-GCM` (`[1B type][8B seq]`) | Forward secrecy via immediate `zeroize` of ephemeral X25519 private keys upon session termination, private-subnet gating, mutual peer authentication, anti-MITM pairing QR, replay/reorder rejection, and immediate out-of-band revocation |
| **Windows Host** | DPAPI quick unlock off by default (explicit opt-in) with purpose-separated entropy; `SetWindowDisplayAffinity`; `Win+L` & suspend auto-lock; `/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories`; Release WebView2 env sanitization & minimal capabilities; clipboard exclusion flags & `GetClipboardSequenceNumber` clear | Reduces same-user credential exposure, blocks screen capture and DLL sideloading, blocks `Win+V` history/cloud sync/monitor capture, and wipes memory and clipboard on lock or exit |
| **Android Host** | Keystore / StrongBox (`BIOMETRIC_STRONG` `CryptoObject`) with transient error guard; `FLAG_SECURE` on main window & all dialogs; background auto-lock; Android 10+ sensitive clipboard catch-up clear; `networkSecurityConfig` disallowing cleartext; `allowBackup=false`; 16 KB page-aligned native libs | Hardware-bound quick unlock without accidental key loss, full-surface screenshot protection, process-kill clipboard cleanup, backup exclusion, and modern page-size compatibility |

For the complete cryptographic inventory, explicit security boundaries and threat model, and private vulnerability reporting instructions, read **[SECURITY.md](./SECURITY.md)**.

### Network Behavior & Permissions

| Purpose               | When It Connects                                  | Destination / Scope                                          | Default & Control                                            |
| :-------------------- | :------------------------------------------------ | :----------------------------------------------------------- | :----------------------------------------------------------- |
| **LAN Sync**          | Only when LAN sync or pairing is enabled          | Private subnet peers only (`mDNS` discovery when enabled; Android opens no listening port) | Off until explicitly enabled / paired                        |
| **Update Check**      | Manual click by default (no redirects or cookies) | Read-only requests to GitHub Releases API (`api.github.com`) | Optional daily auto-check **off by default**; Android has no `REQUEST_INSTALL_PACKAGES` |
| **Telemetry / Cloud** | Never                                             | None (zero analytics, accounts, or backend servers)          | Always none                                                  |

---

## Download

Prebuilt binaries and checksums are published on **[GitHub Releases (Latest)](https://github.com/Antelope-E/FolioKey/releases/latest)**:

- **Windows (`x64`)**: Portable single-file `.exe` (requires Microsoft Edge WebView2 Runtime). **Note:** The Windows binary is currently **not Authenticode code-signed**, so first launch may trigger a Windows SmartScreen prompt. Always verify download integrity against `SHA256SUMS.txt` before running.
- **Android (`arm64-v8a`)**: Release-signed `.apk` compatible with Android 8.0 (API 26) and above (signing certificate `CN=Antelope-E, O=FolioKey`).

---

## Build & Test from Source

> **Local Environment Note:** Never commit machine-specific path remappings or signing secrets. Keep local Cargo overrides (`.cargo/config.toml`), Android SDK paths (`android/local.properties`), and release signing credentials (`android/keystore.properties`) exclusively in files ignored by [`.gitignore`](./.gitignore). To avoid embedding local filesystem paths in Release binaries, you can optionally set `RUSTFLAGS="--remap-path-prefix=<local-src>=."` in your local build environment.

### 1. Rust Shared Core & FFI Tests

Prerequisites: **Latest Rust Stable (`1.88+` verified)**.

The shared Rust crates can be tested cross-platform immediately with no frontend build required:

```bash
cargo test --locked -p foliokey-core -p foliokey-ffi
```

> **Workspace test order:** Because `.gitignore` excludes `desktop/dist/` and `tauri::generate_context!()` embeds `desktop/dist/` at compile time, run `cd desktop && npm ci && npm run build` first before executing `cargo test --locked --workspace`.

### 2. Windows Desktop (Tauri v2)

Prerequisites: **Node.js `20 LTS` or `22 LTS`**, **Rust Stable (`1.88+`)**, **Visual Studio C++ Build Tools**, and **WebView2 Runtime**.

```bash
cd desktop
npm ci
npm run build

# Development run
npx @tauri-apps/cli@2 dev

# Release single-file build
npx @tauri-apps/cli@2 build --no-bundle
```

The compiled Release binary is written to the **repository root** at `target/release/foliokey-desktop.exe` (not under `desktop/src-tauri/target/`).

### 3. Android Native Client

Prerequisites: **JDK `17`**, **Android SDK (`compileSdk/targetSdk 35`, `minSdk 26`)**, **Android NDK (`r26d+` / `r27+`)** with `ANDROID_NDK_HOME` set, Rust target `aarch64-linux-android`, and `cargo-ndk`.

```bash
# 0. One-time Rust Android target and cargo-ndk setup
rustup target add aarch64-linux-android
cargo install cargo-ndk

# 1. REQUIRED before Gradle: build arm64-v8a libfoliokey_ffi.so into android/app/src/main/jniLibs/arm64-v8a/
#    (Skipping this step yields an APK that crashes at launch with UnsatisfiedLinkError.)
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p foliokey-ffi

# 2. Regenerate UniFFI Kotlin bindings whenever ANY file under ffi/src/ changes (including `///` doc comments!).
#    IMPORTANT: Because [profile.release] enables `strip = "symbols"`, do NOT run uniffi-bindgen against the
#    Release `.so`. Build an unstripped host debug library first:
cargo build -p foliokey-ffi
#    Windows host:
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/debug/foliokey_ffi.dll --config ffi/uniffi.toml \
  --language kotlin --out-dir android/app/src/main/java
#    Linux host (use target/debug/libfoliokey_ffi.dylib on macOS):
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/debug/libfoliokey_ffi.so --config ffi/uniffi.toml \
  --language kotlin --out-dir android/app/src/main/java

# 3. Build Android APK
cd android
#    Local development (no release keystore required):
.\gradlew.bat assembleDebug      # Linux/macOS: ./gradlew assembleDebug
#    Release build (enforces release signing by default):
.\gradlew.bat assembleRelease    # Linux/macOS: ./gradlew assembleRelease
#    Local unsigned release verification only (do NOT distribute):
.\gradlew.bat assembleRelease -PallowDebugSigningForRelease=true
```

> **UniFFI Checksum Reminder:** Any modification inside `ffi/src/` — including `///` doc comments — changes UniFFI interface checksums and requires regenerating `foliokey_ffi.kt` from an unstripped host debug library as shown above.

- **ABI Note:** `abiFilters` currently enables `arm64-v8a` only; test on a physical ARM64 Android device or an ARM64 emulator.
- **Release Signing:** Copy [`android/keystore.properties.example`](./android/keystore.properties.example) to `android/keystore.properties` (gitignored) and populate `storeFile` (resolved relative to `android/`), `storePassword`, `keyAlias`, and `keyPassword`. Release tasks fail fast when signing credentials are missing unless `-PallowDebugSigningForRelease=true` is passed explicitly.

---

## Known Limitations

- **Supported Platforms**: Currently supports **Windows x64** and **Android `arm64-v8a`** only; iOS, macOS, and Linux are not currently supported.
- **No Cloud Sync or Password Recovery**: All data stays local. If you forget the master password and have no unlocked device or backup, the encrypted vault cannot be recovered.
- **Security Audit & Signing**: Not yet independently audited; the Windows portable `.exe` is not Authenticode code-signed (verify `SHA256SUMS.txt` before running).
- **Import Sources & Migration**: Imports focus on Aegis JSON backups and `otpauth://` URIs. Existing `v0.3.x` / `v0.4.0` vaults retain `scrypt (N = 32,768)` until you change your master password; `FKSM\x02` sync metadata and Windows DPAPI `v2` migrations are one-way.
- **LAN Sync Network Scope**: Both devices must reside on the same mutually reachable private subnet. When automatic LAN discovery is enabled, `mDNS` broadcasts advertise device online presence to hosts on the local network.

---

## Roadmap

| Version | Milestone | Status |
| :--- | :--- | :--- |
| `v0.3.x` | Initial public release, desktop countdown & privacy toggle fixes, crash/ANR hardening & redacted crash logs | Released |
| `v0.4.0` | About section, GitHub Releases update checker, URL allowlist hardening & crash log viewer | Released |
| `v1.0.0` | General availability security hardening (`scrypt` 64 MiB, `FKSM\x02`, opt-in DPAPI, screen-capture & DLL defenses, 16 KB Android libs, Node 24 CI) | **Current** |
| `v1.x` | Ongoing maintenance, revocable quick-unlock tokens with periodic master-password re-verification, and optional custom vault storage enhancements | Planned |

See [CHANGELOG.md](./CHANGELOG.md) for detailed release notes.

---

## License & Trademark Notice

- **Source Code License:** FolioKey is free software licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** — see [LICENSE](./LICENSE).
- **Trademark & Brand Notice:** Pursuant to GNU GPL v3.0 Section 7(e), the `FolioKey` name and official icon assets are All Rights Reserved and are excluded from the GPLv3 code license. Unofficial modified redistributions must use a distinct name, artwork, and package identifier — see **[TRADEMARK.md](./TRADEMARK.md)**.

---

## Community & Acknowledgments

- Thanks to the **[LINUX DO](https://linux.do/)** community for discussion, testing feedback, and peer review of this project.
