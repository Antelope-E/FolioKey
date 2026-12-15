<div align="center">
  <img src="./desktop/public/icon.svg" alt="FolioKey Logo" width="88" height="88" />
  <h1>FolioKey</h1>
  <p><strong>Offline-first, Aegis-compatible cross-platform 2FA authenticator for Windows &amp; Android with end-to-end encrypted LAN sync</strong></p>
  <p><strong>English</strong> | <a href="./README_zh.md">简体中文</a></p>
  <p>
    <a href="https://github.com/Antelope-E/FolioKey/releases"><img src="https://img.shields.io/badge/Version-v0.3.0-2563EB?style=flat-square" alt="Version v0.3.0" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-D97706?style=flat-square" alt="License: GPL-3.0-only" /></a>
    <a href="#architecture"><img src="https://img.shields.io/badge/Rust-Core%20%2B%20UniFFI-DE5833?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
    <a href="#2-windows-desktop-tauri-v2"><img src="https://img.shields.io/badge/Tauri-v2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
    <a href="#3-android-native-client"><img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=black" alt="Android / Jetpack Compose" /></a>
    <a href="#security--cryptography-overview"><img src="https://img.shields.io/badge/Format-Aegis%20Compatible-6366F1?style=flat-square" alt="Aegis Compatible" /></a>
  </p>
  <p>
    <a href="#core-highlights">Highlights</a> ·
    <a href="#security--cryptography-overview">Security</a> ·
    <a href="#architecture">Architecture</a> ·
    <a href="#build--test-from-source">Build</a> ·
    <a href="./CHANGELOG.md">Changelog</a> ·
    <a href="./CONTRIBUTING.md">Contributing</a>
  </p>
</div>

---

## Core Highlights

- **Offline-First, Local-Only Vault**: Zero cloud servers, zero accounts, and zero telemetry. All vault entries, group trees, and companion sync metadata are encrypted locally and wiped from memory on lock or exit via `zeroize`.
- **Aegis Vault v1 (DB v3) Read/Write Compatibility**: Native read/write support for Aegis encrypted vaults (`scrypt` + `AES-256-GCM`, DB v3), plaintext and DB v1/v2 migration, and standard encrypted backup export.
- **Complete Offline OTP Engine**: Supports RFC 6238 **TOTP** (`SHA1` / `SHA256` / `SHA512`), RFC 4226 **HOTP**, and **Steam Guard** 5-character tokens, plus round-trip `otpauth://` URI parsing and export.
- **Windows ↔ Android E2EE LAN Sync**:
  - The desktop TCP sync listener runs only when explicitly enabled or pairing, with **mDNS** (`_foliokey-sync._tcp.local.`) discovery and interface ranking that prioritizes physical LAN adapters over virtual or tunnel interfaces (such as WSL or Docker).
  - Ephemeral `X25519` key exchange + persistent `link_key` + `HKDF-SHA256` + `HMAC-SHA256` mutual authentication, transferring snapshots inside directional `AES-256-GCM` frames with monotonic sequence numbers.
  - Strong eventual consistency using version vectors and deletion tombstones, deterministic conflict copies on concurrent edits, and bidirectional **last-write-wins (LWW)** sync of favorites, custom entry order, and per-parent folder order.
- **Mobile-Initiated Reverse Signaling (Zero Listening Ports on Android)**: Android never opens an inbound TCP listener; while unlocked in the foreground, it maintains an authenticated reverse LAN signaling channel so Windows shows live peer online status, triggers on-demand sync, and debounces local edits (`2.5s`) to notify online phones.
- **Purely Offline QR Scanning & Migration**: CameraX + ZXing scans `otpauth://` accounts and one-time `foliokey-pair://` pairing QR codes completely offline; generated pairing and migration QR buffers are wiped on close or expiration.

### Platform Capability Matrix

| Capability | Windows Desktop (Tauri v2) | Android Native (Jetpack Compose) |
| :--- | :--- | :--- |
| **Vault & OTP Core** | Shared `foliokey-core` (Aegis v1/DB v3, TOTP/HOTP/Steam) | Shared `foliokey-core` via UniFFI `0.29` |
| **Quick Unlock** | Optional Windows DPAPI (same-user boundary) | Class 3 Strong Biometric + Keystore / StrongBox |
| **Clipboard Protection** | `Win+V` / cloud / monitor exclusion + sequence-checked auto-clear | `EXTRA_IS_SENSITIVE` + ownership-checked clear |
| **Visual & Screen Privacy** | Tri-state privacy mask, DWM titlebar, hardware-accelerated high-refresh-rate countdown rings | `FLAG_SECURE` by default, `allowBackup="false"`, Material 3 adaptive grid |
| **LAN Sync Role** | Local TCP + mDNS host, online peer presence & active trigger | Zero listening ports; offline QR pairing & reverse LAN signaling |
| **Workspace Interaction** | Collapsible sidebar, multi-column responsive grid, drag-and-drop reorder, global hotkey | Multi-density grid, long-press drag reorder, offline CameraX + ZXing scanner |

---

## Architecture

```text
┌────────────────────────────┐          ┌────────────────────────────┐
│ Windows Desktop (Tauri v2) │ E2EE LAN │ Android (Jetpack Compose)  │
│ React UI · DPAPI · TCP Host│◄────────►│ CameraX · Keystore · Sync  │
└──────────────┬─────────────┘  Signal  └─────────────┬──────────────┘
               │                                      ▼
               │                         ┌──────────────────────────┐
               │                         │  foliokey-ffi (UniFFI)   │
               │                         └────────────┬─────────────┘
               └───────────────────┬──────────────────┘
                                   ▼
            ┌─────────────────────────────────────────────┐
            │      foliokey-core (Shared Rust Core)       │
            │   Aegis Crypto · OTP · Folders · LAN Sync   │
            └─────────────────────────────────────────────┘
```

```text
FolioKey/
├── core/            # Shared Rust security core (Aegis crypto, OTP, folder tree, version-vector merge, LAN protocol)
├── ffi/             # UniFFI 0.29 bridge exporting zeroized session handles & LAN sync client to Android
├── desktop/         # Windows desktop app (Vite + React + TypeScript + Tailwind CSS + Tauri v2 + Rust TCP/mDNS host)
├── android/         # Native Android client (Kotlin + Jetpack Compose + Material 3 + CameraX / ZXing + Keystore)
├── SECURITY.md      # Cryptographic inventory, threat model boundaries & private vulnerability reporting
├── CONTRIBUTING.md  # Contribution workflow, coding redlines & GPL-3.0-only compliance
├── TRADEMARK.md     # Reserved brand name, icon & application ID policy (GPLv3 §7(e))
├── CHANGELOG.md     # User-facing release history
└── LICENSE          # GNU General Public License v3.0 only
```

---

## Security & Cryptography Overview

| Domain | Mechanism & Primitives | Protection Scope |
| :--- | :--- | :--- |
| **Vault At-Rest** | `scrypt` (`N=2^15`, `r=8`, `p=1`, strict DoS bounds) + `AES-256-GCM` (12B nonce, 16B detached tag) | Aegis v1/DB v3 compatible encryption; two-pass exact-sized serialization into `Zeroizing` buffers and zeroized in-memory vault session |
| **Sync Metadata** | Separate encrypted `sync_meta.enc` using an authenticated binary envelope (`AAD`, `AES-256-GCM`) | Protects version vectors, tombstones, and ordering metadata independently of standard Aegis JSON |
| **LAN Transport** | `X25519` ECDH + `link_key` + `HKDF-SHA256` + `HMAC-SHA256` + `AES-256-GCM` (`[1B type][8B seq]`) | Forward secrecy, mutual peer authentication, anti-MITM pairing QR, replay and reorder rejection |
| **Windows Host** | Windows DPAPI (`CryptProtectData`), clipboard exclusion flags, `GetClipboardSequenceNumber` clear | Same-user quick unlock; blocks `Win+V` history, cloud sync, and monitor capture; lock/exit wipe |
| **Android Host** | Keystore / StrongBox (`BIOMETRIC_STRONG`), `FLAG_SECURE`, `EXTRA_IS_SENSITIVE`, `allowBackup=false` | Hardware-bound quick unlock, anti-screenshot/recents protection, cloud and device backup exclusion |

For the complete cryptographic inventory, explicit security boundaries and threat model, and private vulnerability reporting instructions, read **[SECURITY.md](./SECURITY.md)**.

---

## Build & Test from Source

> **Local Environment Note:** Never commit machine-specific path remappings or signing secrets. Keep local Cargo overrides (`.cargo/config.toml`), Android SDK paths (`android/local.properties`), and release signing credentials (`android/keystore.properties`) exclusively in files ignored by [`.gitignore`](./.gitignore).

### 1. Rust Shared Core & FFI Tests

Prerequisites: **Latest Rust Stable (`1.88+` verified)**.

The shared Rust crates can be tested cross-platform immediately with no frontend build required:

```bash
cargo test -p foliokey-core -p foliokey-ffi
```

> **Workspace test order:** Because `.gitignore` excludes `desktop/dist/` and `tauri::generate_context!()` embeds `desktop/dist/` at compile time, run `cd desktop && npm install && npm run build` first before executing `cargo test --workspace`.

### 2. Windows Desktop (Tauri v2)

Prerequisites: **Node.js `20 LTS` or `22 LTS`**, **Rust Stable (`1.88+`)**, **Visual Studio C++ Build Tools**, and **WebView2 Runtime**.

```bash
cd desktop
npm install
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

# 2. Only when FFI signatures change: regenerate UniFFI Kotlin bindings
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/aarch64-linux-android/release/libfoliokey_ffi.so \
  --language kotlin --out-dir android/app/src/main/java

# 3. Build Android Release APK
cd android
# Windows PowerShell / CMD:
.\gradlew.bat assembleRelease
# Linux / macOS:
./gradlew assembleRelease
```

- **ABI Note:** `abiFilters` currently enables `arm64-v8a` only; test on a physical ARM64 Android device or an ARM64 emulator.
- **Release Signing:** Provide local `android/keystore.properties` (gitignored) with four required keys: `storeFile`, `storePassword`, `keyAlias`, and `keyPassword`. If omitted, `assembleRelease` falls back to Debug signing; pass `-PstrictReleaseSigning=true` to fail hard when release keystore credentials are missing.

---

## Roadmap

| Version | Milestone | Status |
| :--- | :--- | :--- |
| `v0.1.0-core` | Shared Rust Aegis crypto, OTP engine, folder tree, version-vector merge & zeroized in-memory vault session | Completed |
| `v0.2.0` | Windows Tauri v2 desktop app, DPAPI quick unlock, protected clipboard & hardware-accelerated UI | Completed |
| `v0.3.0` | Windows E2EE LAN host, Android Jetpack Compose client, reverse LAN signaling & order/favorite sync | **Current** |
| `v0.4.x` | Revocable quick-unlock tokens with periodic master-password re-verification, optional custom vault path & offline keyfile hardening | Planned |

See [CHANGELOG.md](./CHANGELOG.md) for detailed release notes and [Releases](https://github.com/Antelope-E/FolioKey/releases) for official builds.

---

## License & Trademark Notice

- **Source Code License:** FolioKey is free software licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** — see [LICENSE](./LICENSE).
- **Trademark & Brand Notice:** Pursuant to GNU GPL v3.0 Section 7(e), the `FolioKey` name, official icon assets, and application identifier `com.antelopee.foliokey` are reserved and are not licensed under GPLv3. Unofficial modified redistributions must use a distinct name, artwork, and package identifier — see **[TRADEMARK.md](./TRADEMARK.md)**.
