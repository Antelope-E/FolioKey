<div align="center">
  <img src="./desktop/public/icon.svg" alt="FolioKey Logo" width="88" height="88" />
  <h1>FolioKey</h1>
  <p><strong>离线优先、兼容 Aegis 格式的 Windows &amp; Android 跨端双因素身份验证器（支持端到端加密局域网同步）</strong></p>
  <p><a href="./README.md">English</a> | <strong>简体中文</strong></p>
  <p>
    <a href="https://github.com/Antelope-E/FolioKey/releases/latest"><img src="https://img.shields.io/badge/Version-v1.0.0-2563EB?style=flat-square" alt="Version v1.0.0" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-D97706?style=flat-square" alt="License: GPL-3.0-only" /></a>
    <a href="#monorepo-架构"><img src="https://img.shields.io/badge/Rust-Core%20%2B%20UniFFI-DE5833?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
    <a href="#2-windows-桌面端tauri-v2"><img src="https://img.shields.io/badge/Tauri-v2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
    <a href="#3-android-原生客户端"><img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=black" alt="Android / Jetpack Compose" /></a>
    <a href="#安全设计与密码学概览"><img src="https://img.shields.io/badge/Format-Aegis%20Compatible-6366F1?style=flat-square" alt="Aegis Compatible" /></a>
  </p>
  <p>
    <a href="#核心亮点">核心亮点</a> ·
    <a href="#实机预览">实机预览</a> ·
    <a href="#monorepo-架构">架构</a> ·
    <a href="#安全设计与密码学概览">安全设计</a> ·
    <a href="#下载与安装">下载与安装</a> ·
    <a href="#从源码构建与测试">构建与测试</a> ·
    <a href="#已知限制">已知限制</a> ·
    <a href="./CHANGELOG.md">更新日志</a> ·
    <a href="./CONTRIBUTING.md">参与贡献</a>
  </p>
</div>

> [!WARNING]
> **`v1.0.0` 为 FolioKey 首个正式 GA 发布版本。** FolioKey **尚未经过独立第三方安全审计**，导入或迁移重要 2FA 密钥前，请务必保留独立的加密备份。

<p align="center">
  <img src="./docs/assets/preview-hero.png" alt="FolioKey Windows 明暗双主题桌面端与 Android 原生客户端实机预览" width="100%" />
</p>

---

## 核心亮点

- **纯本地离线安全保险库**：不设云端服务器、账号体系与任何遥测上报。全部密钥、多级目录与同步元数据均在本地加密托管，并在锁定或退出时通过 `zeroize` 擦除内存。
- **完整兼容 Aegis Vault v1（DB v3）加密读写与迁移**：原生支持 Aegis 加密保险库格式（默认 `scrypt` `N = 2^16 / 65,536, r = 8, p = 2`、64 MiB + 分离 Tag 的 `AES-256-GCM`，DB v3），完全兼容导入与导出标准 Aegis Vault v1 及 DB v1/v2 迁移。
- **完整离线 OTP 与链接引擎**：原生支持 RFC 6238 **TOTP**（`SHA1` / `SHA256` / `SHA512`）、RFC 4226 **HOTP**（计数器步进）与 **Steam Guard** 5 位令牌，支持 `otpauth://` 往返解析与导出。
- **Windows ↔ Android 局域网端到端加密同步**：
  - 桌面端仅在用户显式启用或配对时开启本地 TCP 监听，支持 **mDNS**（`_foliokey-sync._tcp.local.`）自动发现、私有网段门控，并优先选择物理局域网网卡（将 WSL、Docker 及虚拟隧道网卡置于低优先级）。
  - 基于临时 `X25519` 密钥交换（每次会话结束后立即通过 `zeroize` 擦除临时私钥以实现前向安全）、持久 `link_key`、`HKDF-SHA256` 与 `HMAC-SHA256` 双向鉴权，全信道采用带单调递增序号的 `AES-256-GCM` 密文帧，具备防重放与即时带外撤销能力。
  - **清晰的合并语义边界**：**条目与多级目录结构**采用版本向量、删除墓碑与确定性冲突副本保证强最终一致；**收藏状态与自定义排序**（账号顺序及按父路径分桶的目录顺序）采用**最新写入优先（LWW）**策略。
- **移动端主动反向信令（手机零监听端口）**：Android 端不开启任何入站 TCP 监听端口；前台解锁后自动维持加密反向信令通道，Windows 设置抽屉可实时查看在线态并一键触发同步，桌面端变更亦在 `2.5s` 防抖后静默通知在线手机。
- **跨端系统级纵深隐私防护**：
  - **Windows（Tauri v2 + React）**：DPAPI 快捷解锁默认关闭（显式按需开启）并按用途域分离熵值；默认开启防截屏/防录屏（`SetWindowDisplayAffinity`）、`Win+L` 锁屏与休眠自动锁；启用 `/DEPENDENTLOADFLAG:0x800` 与 `SetDefaultDllDirectories` 防 DLL 侧加载；Release 版清洗 WebView2 环境变量并最小化 Tauri 权限能力；剪贴板屏蔽 `Win+V` 历史/云同步/监听并按序列号定时清空；原生 Win32 DWM 标题栏同步与拖拽排序。
  - **Android（Jetpack Compose + Material 3）**：纯离线 CameraX + ZXing 扫码、强生物识别绑定 Keystore / StrongBox `CryptoObject`（兼容瞬态异常防止误删密钥）、主窗口与全部弹窗全覆盖 `FLAG_SECURE`、后台自动锁、Android 10+ 敏感剪贴板防强杀补清、`networkSecurityConfig` 禁止明文流量、`allowBackup="false"` 及 16 KB 页对齐原生库。

---

## 实机预览

### Windows ↔ Android 局域网端到端加密同步

<p align="center">
  <img src="./docs/assets/preview-lan-sync.png" alt="FolioKey Windows 与 Android 局域网端到端加密同步实机预览" width="100%" />
</p>

### Android 多密度与多列自适应视图

<p align="center">
  <img src="./docs/assets/preview-android-layouts.png" alt="FolioKey Android 多密度与多列自适应布局实机预览" width="100%" />
</p>

---

## Monorepo 架构

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./docs/assets/architecture-zh-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./docs/assets/architecture-zh-light.svg" />
    <img alt="FolioKey 架构图" src="./docs/assets/architecture-zh-light.svg" width="100%" />
  </picture>
</p>

```text
FolioKey/
├── core/            # Rust 共享安全内核（Aegis 加解密、OTP、多级目录树、版本向量合并与同步协议）
├── ffi/             # 基于 UniFFI 0.29 的跨语言桥接层（向 Android 导出内存安全会话句柄与同步客户端）
├── desktop/         # Windows 桌面端（Vite + React + TypeScript + Tailwind CSS + Tauri v2 + Rust 同步服务端）
├── android/         # Android 原生客户端（Kotlin + Jetpack Compose + Material 3 + CameraX / ZXing + Keystore）
├── SECURITY.md      # 密码学清单、明确的安全边界与漏洞私密披露流程
├── CONTRIBUTING.md  # 贡献流程、安全与代码质量规范及 GPL-3.0-only 合规说明
├── TRADEMARK.md     # 商标/图标保留声明（GPLv3 §7(e)）与非商标性包名防冲突政策
├── CHANGELOG.md     # 面向用户与审计员的变更日志
└── LICENSE          # GNU General Public License v3.0 only
```

---

## 安全设计与密码学概览

| 安全域 | 核心原语与机制 | 防护目标 |
| :--- | :--- | :--- |
| **保险库静态加密** | `scrypt`（默认 `N = 2^16 / 65,536, r = 8, p = 2`，64 MiB，4× 算力，完全兼容导入与导出标准 Aegis Vault v1；导入时设严格 DoS 阈值）+ `AES-256-GCM`（12B Nonce，16B 分离 Tag） | 兼容 Aegis v1/DB v3；两遍定长序列化写入安全内存，搭配内存安全会话管理防止明文残留 |
| **同步元数据加密** | 独立 `sync_meta.enc`（`FKSM\x02` 容器：每次写入随机 32 字节盐 + `HKDF-SHA256` 从保险库主密钥派生独立 AEAD 密钥，带认证头 `AAD`） | 自动无感迁移历史 `FKSM\x01`；元数据损坏时支持经二次确认归档重建解锁；独立保护版本向量、墓碑及收藏/排序 LWW 状态 |
| **局域网传输加密** | 临时 `X25519` ECDH + `link_key` + `HKDF-SHA256` + `HMAC-SHA256` + `AES-256-GCM`（`[1B type][8B seq]`） | 会话结束立即 `zeroize` 擦除临时私钥保障前向安全；私有网段门控、双向鉴权、一次性扫码防 MITM、防重放与即时带外撤销 |
| **Windows 宿主防护** | DPAPI 快捷解锁默认关闭（显式按需开启）并按用途域分离熵值；默认 `SetWindowDisplayAffinity` 防截屏/录屏；`Win+L` 锁屏与休眠自动锁；`/DEPENDENTLOADFLAG:0x800` + `SetDefaultDllDirectories` 防 DLL 侧加载；Release WebView2 环境清洗与能力最小化；剪贴板排除标记与序列号清空 | 降低同账户凭据暴露风险，阻断截屏录屏与 DLL 侧加载，屏蔽 `Win+V` 历史/云同步/监听程序，锁定或退出立即擦除 |
| **Android 宿主防护** | Keystore / StrongBox（`BIOMETRIC_STRONG` `CryptoObject`）与瞬态异常防误删；主窗口与全弹窗 `FLAG_SECURE`；后台自动锁；Android 10+ 敏感剪贴板防强杀补清；`networkSecurityConfig` 禁明文流量；`allowBackup=false`；16 KB 页对齐原生库 | 硬件绑定快捷解锁防误删，全界面防截屏，进程被杀后恢复补清剪贴板，彻底排除云备份并兼容 16 KB 页大小设备 |

完整的密码学清单、明确的安全边界与威胁模型及漏洞私密披露流程请参阅 **[SECURITY.md](./SECURITY.md)**。

### 网络行为与权限说明

| 用途            | 触发时机                                  | 目标范围                                                     | 默认状态与开关                                               |
| :-------------- | :---------------------------------------- | :----------------------------------------------------------- | :----------------------------------------------------------- |
| **局域网同步**  | 仅在启用同步或配对时                      | 仅限私有局域网子网设备（开启自动发现时使用 `mDNS`；Android 零入站监听端口） | 显式开启/配对后生效                                          |
| **检查更新**    | 默认仅手动点击触发（禁用重定向与 Cookie） | 仅向 GitHub Releases API（`api.github.com`）发起只读请求     | 自动每日检查**默认关闭**；Android 不申请 `REQUEST_INSTALL_PACKAGES` |
| **遥测 / 云端** | 从不                                      | 无（零统计、零账号、零自建后端）                             | 始终无                                                       |

---

## 下载与安装

预编译安装包与校验清单发布于 **[GitHub Releases（最新版）](https://github.com/Antelope-E/FolioKey/releases/latest)**：

- **Windows（`x64`）**：便携单文件 `.exe`（依赖 Microsoft Edge WebView2 Runtime）。**提示**：当前未购买 Authenticode 代码签名证书，首次运行可能触发 Windows SmartScreen 拦截提示；建议在运行前对照 `SHA256SUMS.txt` 校验文件下载完整性。
- **Android（`arm64-v8a`）**：正式发布签名 `.apk`（兼容 Android 8.0 / API 26 及以上，签名证书 `CN=Antelope-E, O=FolioKey`）。

---

## 从源码构建与测试

> **本地环境提示**：切勿提交本机路径映射或签名凭据。Cargo 本地覆写配置（`.cargo/config.toml`）、Android SDK 路径（`android/local.properties`）与正式签名配置（`android/keystore.properties`）请务必仅保留在已被 [`.gitignore`](./.gitignore) 忽略的本地文件中。如需在 Release 二进制中移除本机源码路径，可在本地构建环境中按需配置 `RUSTFLAGS="--remap-path-prefix=<local-src>=."`。

### 1. Rust 共享内核与 FFI 测试

前置工具链：**最新 Rust Stable（已验证 `1.88+`）**。

共享内核与 FFI 跨平台单测无需前端构建即可直接运行通过：

```bash
cargo test --locked -p foliokey-core -p foliokey-ffi
```

> **全工作区测试顺序说明**：因 `.gitignore` 忽略 `desktop/dist/`，而 `tauri::generate_context!()` 在编译期依赖该目录，运行 `cargo test --locked --workspace` 前请先进入 `desktop/` 执行 `npm ci && npm run build` 生成 `desktop/dist/`。

### 2. Windows 桌面端（Tauri v2）

前置工具链：**Node.js `20 LTS` 或 `22 LTS`**、**Rust Stable（`1.88+`）**、**Visual Studio C++ 生成工具**与 **WebView2 运行时**。

```bash
cd desktop
npm ci
npm run build

# 本地开发调试
npx @tauri-apps/cli@2 dev

# 单文件 Release 构建
npx @tauri-apps/cli@2 build --no-bundle
```

单文件 Release 产物输出在**仓库根目录**下的 `target/release/foliokey-desktop.exe`（而非 `desktop/src-tauri/target/`）。

### 3. Android 原生客户端

前置工具链：**JDK `17`**、**Android SDK（`compileSdk/targetSdk 35`，`minSdk 26`）**、**Android NDK（`r26d+` / `r27+`）** 并配置 `ANDROID_NDK_HOME` 环境变量、`aarch64-linux-android` Rust 目标与 `cargo-ndk`。

```bash
# 0. 首次安装 Android Rust 目标与 cargo-ndk
rustup target add aarch64-linux-android
cargo install cargo-ndk

# 1. Gradle 构建前必做：为 arm64-v8a 编译 libfoliokey_ffi.so 至 android/app/src/main/jniLibs/arm64-v8a/
#    （缺少该 .so 文件时，编出的 APK 启动会抛出 UnsatisfiedLinkError）
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p foliokey-ffi

# 2. 当 ffi/src/ 有任何修改时（包括 `///` 文档注释！），必须重新生成 UniFFI Kotlin 绑定。
#    重要提示：因 [profile.release] 启用了 `strip = "symbols"`，不可直接对 Release `.so` 运行 uniffi-bindgen，
#    必须先编译未剥离符号表的宿主调试动态库：
cargo build -p foliokey-ffi
#    Windows 宿主：
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/debug/foliokey_ffi.dll --config ffi/uniffi.toml \
  --language kotlin --out-dir android/app/src/main/java
#    Linux 宿主（macOS 请使用 target/debug/libfoliokey_ffi.dylib）：
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/debug/libfoliokey_ffi.so --config ffi/uniffi.toml \
  --language kotlin --out-dir android/app/src/main/java

# 3. 构建 Android 安装包
cd android
#    无发布密钥的本地开发：
.\gradlew.bat assembleDebug      # Linux/macOS：./gradlew assembleDebug
#    正式 Release 构建（默认强制校验正式签名）：
.\gradlew.bat assembleRelease    # Linux/macOS：./gradlew assembleRelease
#    仅限本地未签名验证（请勿对外分发）：
.\gradlew.bat assembleRelease -PallowDebugSigningForRelease=true
```

> **UniFFI 校验和提醒**：修改 `ffi/src/` 下的任何内容（包括 `///` 文档注释）都会改变 UniFFI 接口校验和，必须使用上方未 strip 的宿主调试动态库重新生成 `foliokey_ffi.kt`。

- **ABI 说明**：当前 `abiFilters` 仅启用 `arm64-v8a`，请使用 ARM64 真机或 ARM64 模拟器运行验证。
- **正式签名配置**：将 [`android/keystore.properties.example`](./android/keystore.properties.example) 复制为 `android/keystore.properties`（已被忽略），填写 4 个必填键：`storeFile`（相对 `android/` 解析）、`storePassword`、`keyAlias`、`keyPassword`。未配置时 Release 任务默认中止失败；仅本地验证时可显式传入 `-PallowDebugSigningForRelease=true`。

---

## 已知限制

- **支持平台范围**：当前仅支持 **Windows x64** 与 **Android `arm64-v8a`**，暂不支持 iOS、macOS 与 Linux。
- **无云同步与找回机制**：全部数据仅存本地；若忘记主密码且无其他已解锁设备或独立备份，保险库无法恢复。
- **审计与签名状态**：尚未经过独立第三方安全审计；Windows 便携 `.exe` 未做 Authenticode 商业代码签名（运行前请对照 `SHA256SUMS.txt` 校验）。
- **导入来源与单向迁移**：导入导出主要围绕 Aegis JSON 备份与 `otpauth://` 链接；老版本保险库保留原 `scrypt (N = 32,768)` 直至修改主密码，`FKSM\x02` 同步元数据与 Windows DPAPI `v2` 快捷解锁均为单向迁移。
- **局域网同步网络条件**：双端需位于同一可互通私有局域网子网；开启自动发现时，mDNS 广播会在局域网内暴露设备在线状态。

---

## 演进路线

| 版本 | 里程碑内容 | 状态 |
| :--- | :--- | :--- |
| `v0.3.x` | 首个公开版、桌面端倒计时与防窥显隐修复、双端闪退/ANR 加固与脱敏崩溃日志 | 已发布 |
| `v0.4.0` | 关于页、GitHub Releases 检查更新、外链白名单加固与崩溃日志管理 | 已发布 |
| `v1.0.0` | 正式 GA 安全加固里程碑（`scrypt` 64 MiB、`FKSM\x02`、默认关闭 DPAPI、防截屏与防 DLL 侧加载、16 KB 对齐原生库、Node 24 CI） | **当前版本** |
| `v1.x` | 持续维护、可吊销快捷解锁令牌与定期主密码复验及可选自定义存储路径增强 | 规划中 |

详细变更记录请参阅 [CHANGELOG.md](./CHANGELOG.md)。

---

## 开源协议与商标声明

- **源码开源协议**：本项目源码基于 **GNU General Public License v3.0 only（`GPL-3.0-only`）** 开源，完整条款见 [LICENSE](./LICENSE)。
- **商标与品牌保留声明**：依据 GNU GPL v3.0 第 7(e) 条，`FolioKey` 品牌名称与官方图标资产保留所有权利（All Rights Reserved），不包含在 GPL 代码授权范围内；非官方修改版再分发时须更换应用名、图标与包名，详情请参阅 **[TRADEMARK.md](./TRADEMARK.md)**。

---

## 社区与致谢

- 感谢 **[LINUX DO](https://linux.do/)** 社区的交流、反馈与协议审查建议。
