## Summary / 变更摘要

Describe what this PR changes and why.

## Target Modules / 涉及模块

- [ ] `core/` (Rust shared core)
- [ ] `ffi/` (UniFFI bridge)
- [ ] `desktop/` (Windows Tauri v2 + React)
- [ ] `android/` (Kotlin + Jetpack Compose)
- [ ] Documentation / Community Templates

## Checklist / 提交前核查清单

- [ ] **GPL-3.0-only Compliance**: I agree to license my contributions under `GPL-3.0-only` and have not introduced GPLv3-incompatible third-party code.
- [ ] **Bilingual Docs Sync**: `README.md` and `README_zh.md` (and `SECURITY.md` / `CONTRIBUTING.md` if applicable) are updated consistently when user-facing behavior or build steps change.
- [ ] **Rust Tests**: `cargo test -p foliokey-core -p foliokey-ffi` passes, and `cargo test --workspace` passes after building `desktop/dist/`.
- [ ] **No Panics & Memory Safety**: `core/` and `ffi/` contain zero `unwrap()`, `expect()`, `panic!`, `todo!`, or `unimplemented!`, and sensitive buffers preserve `zeroize` erasure with accompanying unit tests.
- [ ] **Privacy Hygiene**: No plaintext secrets, real vault fixtures, signing keystores, compiled binaries (`.exe`/`.apk`/`.so`), or machine-specific local paths are included.
- [ ] **Platform Build Checks**: Desktop (`npm run build`) and/or Android (`cargo ndk` + `compileReleaseKotlin` / `assembleRelease`) verified cleanly if those modules were changed.
