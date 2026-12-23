# Contributing to FolioKey / 贡献指南

Thank you for contributing to FolioKey! Please review the licensing rules, architecture boundaries, and mandatory security checks below before opening a pull request.

---

## Licensing & Brand Compliance / 协议与品牌合规

- By submitting a pull request, you agree that your contributions are licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** (see [LICENSE](./LICENSE)).
- **Do not introduce third-party code or dependencies incompatible with `GPL-3.0-only`.**
- Official brand names, icons, and the application ID `com.antelopee.foliokey` are governed by [TRADEMARK.md](./TRADEMARK.md).

---

## Repository Modules / 仓库模块划分

- `core/` (`foliokey-core`): Pure Rust domain, Aegis v1 (DB v3) crypto, OTP generation, folder tree, version-vector merge engine, LAN E2EE wire protocol, and memory-safe vault session.
- `ffi/` (`foliokey-ffi`): UniFFI `0.29` bridge exporting zeroized session handles and the Android LAN sync client.
- `desktop/` (`foliokey-desktop`): Tauri v2 + React/TypeScript Windows desktop client and LAN sync TCP/mDNS host.
- `android/`: Native Kotlin + Jetpack Compose + Material 3 Android client with offline CameraX/ZXing QR scanner and Keystore integration.

---

## Pull Request Workflow / PR 流程

1. Fork the repository and create a focused branch from `main`.
2. Use concise **Conventional Commits** (e.g., `feat(core): ...`, `fix(android): ...`, `docs: ...`).
3. Keep PRs focused; do not mix unrelated formatting diffs or generated build artifacts.
4. Sync both `README.md` and `README_zh.md` whenever user-facing features, security behavior, or build steps change.
5. Complete [`.github/PULL_REQUEST_TEMPLATE.md`](./.github/PULL_REQUEST_TEMPLATE.md) clearly stating verified platforms and tests.

---

## Security & Code Quality Standards / 安全与代码质量规范

1. **Zero Panics in `core/` and `ffi/`**:
   - Both crates enforce `#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo, clippy::unimplemented)]`.
   - Always propagate typed errors via `Result`.
2. **Cryptography, Sync Protocol & FFI Standards**:
   - Preserve `zeroize` / `Zeroizing<T>` memory erasure on all key material, passwords, OTP secrets, temporary pairing keys, and serialization buffers.
   - Never expose raw OTP secrets or private notes through list summary DTOs.
   - Any change to cryptography, `sync.rs`, `sync_protocol.rs`, or `ffi/` **must** include dedicated unit/integration tests covering failure and boundary cases.
3. **Strict Privacy & Secret Hygiene**:
   - **Never** commit plaintext secrets, real 2FA tokens, real Aegis vault dumps (`*aegis*.json`), signing keystores (`*.jks`, `*.keystore`, `*.p12`, `keystore.properties`), `local.properties`, `.cargo/config.toml`, compiled binaries (`*.exe`, `*.apk`, `*.aab`, `*.so`), or machine-specific local paths.

---

## Mandatory Pre-PR Verification / 提交前必检命令

1. **Rust Shared Core & FFI (cross-platform, no frontend needed)**:
   ```bash
   cargo test --locked -p foliokey-core -p foliokey-ffi
   cargo clippy --locked -p foliokey-core -p foliokey-ffi --all-targets -- -D warnings
   ```
2. **Full Rust Workspace (requires `desktop/dist/` built first)**:
   ```bash
   cd desktop
   npm ci
   npm run build
   cd ..
   cargo test --locked --workspace
   cargo clippy --locked -p foliokey-desktop --all-targets -- -D warnings
   ```
3. **Android Native Client (when modifying `ffi/` or `android/`)**:
   - Ensure `ANDROID_NDK_HOME` is set, `rustup target add aarch64-linux-android` and `cargo install cargo-ndk` are installed, and compile the native library into `android/app/src/main/jniLibs/arm64-v8a/` first:
     ```bash
     cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p foliokey-ffi
     ```
   - **UniFFI Binding Regeneration**: Any edit under `ffi/src/` (including `///` doc comments) changes UniFFI interface checksums and requires regenerating `android/app/src/main/java/com/antelopee/foliokey/ffi/foliokey_ffi.kt`. Because `[profile.release]` enables `strip = "symbols"`, **do NOT run `uniffi-bindgen` against the Release `.so`**; build an unstripped host debug library first (`cargo build -p foliokey-ffi`) and pass `--config ffi/uniffi.toml` along with `target/debug/foliokey_ffi.dll` (Windows), `target/debug/libfoliokey_ffi.so` (Linux), or `target/debug/libfoliokey_ffi.dylib` (macOS).
   - Verify Gradle compilation without committing `.so` binaries or local keystore files (copy `android/keystore.properties.example` to `android/keystore.properties` for release signing, or pass `-PallowDebugSigningForRelease=true` for local unsigned checks):
     ```bash
     cd android
     # Windows:
     .\gradlew.bat compileDebugKotlin compileReleaseKotlin lintDebug -PallowDebugSigningForRelease=true
     # Linux / macOS:
     ./gradlew compileDebugKotlin compileReleaseKotlin lintDebug -PallowDebugSigningForRelease=true
     ```
