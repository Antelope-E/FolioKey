<div align="center">
  <img src="./desktop/public/icon.svg" alt="FolioKey Logo" width="88" height="88" />
  <h1>FolioKey</h1>
  <p><strong>离线优先、兼容 Aegis 格式的 Windows &amp; Android 跨端双因素身份验证器（支持端到端加密局域网同步）</strong></p>
  <p><a href="./README.md">English</a> | <strong>简体中文</strong></p>
  <p>
    <a href="https://github.com/Antelope-E/FolioKey/releases/latest"><img src="https://img.shields.io/badge/Version-v0.4.0-2563EB?style=flat-square" alt="Version v0.4.0" /></a>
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
> **`v0.3.0` 为首个公开发布版本**（此前的 `v0.1.0-core` 与 `v0.2.0` 为未公开发行的私有开发阶段里程碑）。FolioKey **尚未经过独立第三方安全审计**，导入或迁移重要 2FA 密钥前，请务必保留独立的加密备份。

<p align="center">
  <img src="./docs/assets/preview-hero.png" alt="FolioKey Windows 明暗双主题桌面端与 Android 原生客户端实机预览" width="100%" />
</p>

---

## 核心亮点

- **纯本地离线安全保险库**：不设云端服务器、账号体系与任何遥测上报。全部密钥、多级目录与同步元数据均在本地加密托管，并在锁定或退出时通过 `zeroize` 擦除内存。
- **完整兼容 Aegis Vault v1（DB v3）加密读写与迁移**：原生支持 Aegis 加密保险库格式（`scrypt` + 分离 Tag 的 `AES-256-GCM`，DB v3），支持导入明文及 DB v1/v2 备份并按标准加密格式导出。
- **完整离线 OTP 与链接引擎**：原生支持 RFC 6238 **TOTP**（`SHA1` / `SHA256` / `SHA512`）、RFC 4226 **HOTP**（计数器步进）与 **Steam Guard** 5 位令牌，支持 `otpauth://` 往返解析与导出。
- **Windows ↔ Android 局域网端到端加密同步**：
  - 桌面端仅在用户显式启用或配对时开启本地 TCP 监听，支持 **mDNS**（`_foliokey-sync._tcp.local.`）自动发现，并优先选择物理局域网网卡（将 WSL、Docker 及虚拟隧道网卡置于低优先级）。
  - 基于临时 `X25519` 密钥交换（每次会话结束后立即通过 `zeroize` 擦除临时私钥以实现前向安全）、持久 `link_key`、`HKDF-SHA256` 与 `HMAC-SHA256` 双向鉴权，全信道采用带单调递增序号的 `AES-256-GCM` 密文帧。
  - **清晰的合并语义边界**：**条目与多级目录结构**采用版本向量、删除墓碑与确定性冲突副本保证强最终一致；**收藏状态与自定义排序**（账号顺序及按父路径分桶的目录顺序）采用**最新写入优先（LWW）**策略。
- **移动端主动反向信令（手机零监听端口）**：Android 端不开启任何入站 TCP 监听端口；前台解锁后自动维持加密反向信令通道，Windows 设置抽屉可实时查看在线态并一键触发同步，桌面端变更亦在 `2.5s` 防抖后静默通知在线手机。
- **跨端系统级隐私防护与交互**：
  - **Windows（Tauri v2 + React）**：可选 Windows DPAPI 快捷解锁、屏蔽 `Win+V` 历史/云同步/监听的序列号校验定时清空剪贴板、原生 Win32 DWM 标题栏主题同步、纯 CSS 合成倒计时环及卡片/目录拖拽排序。
  - **Android（Jetpack Compose + Material 3）**：纯离线 CameraX + ZXing 扫码、Class 3 强生物识别绑定 Keystore / StrongBox 快捷解锁、默认开启 `FLAG_SECURE` 防截屏并彻底禁止系统云备份（`allowBackup="false"`）。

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
├── CONTRIBUTING.md  # 贡献流程、质量安全红线与 GPL-3.0-only 合规说明
├── TRADEMARK.md     # 商标/图标保留声明（GPLv3 §7(e)）与非商标性包名防冲突政策
├── CHANGELOG.md     # 面向用户与审计员的变更日志
└── LICENSE          # GNU General Public License v3.0 only
```

---

## 安全设计与密码学概览

| 安全域 | 核心原语与机制 | 防护目标 |
| :--- | :--- | :--- |
| **保险库静态加密** | `scrypt`（默认 `N=2^15, r=8, p=1` 以兼容 Aegis Vault v1 规范，导入时设严格 DoS 阈值）+ `AES-256-GCM`（12B Nonce，16B 分离 Tag） | 兼容 Aegis v1/DB v3；两遍定长序列化写入安全内存，搭配内存安全会话管理防止明文残留 |
| **同步元数据加密** | 物理隔离 `sync_meta.enc`（带认证头的独立加密容器，`AES-256-GCM`） | 独立加密托管条目/目录的版本向量与墓碑及收藏/排序 LWW 状态，不污染标准 Aegis JSON |
| **局域网传输加密** | 临时 `X25519` ECDH + `link_key` + `HKDF-SHA256` + `HMAC-SHA256` + `AES-256-GCM`（`[1B type][8B seq]`） | 会话结束立即 `zeroize` 擦除临时 X25519 私钥实现前向安全；双向 peer 鉴权、一次性扫码防 MITM、单调序号防重放与乱序 |
| **Windows 宿主防护** | Windows DPAPI（`CryptProtectData`）、剪贴板排除标记、序列号校验清空 | 本机当前用户快捷解锁；屏蔽 `Win+V` 历史、云同步与监听程序；锁定/退出立即擦除 |
| **Android 宿主防护** | Keystore / StrongBox（`BIOMETRIC_STRONG`）、`FLAG_SECURE`、`EXTRA_IS_SENSITIVE`、`allowBackup=false` | 硬件绑定快捷解锁、防截屏与后台任务切换防窥、彻底排除系统云备份与设备迁移 |

完整的密码学清单、明确的安全边界与威胁模型及漏洞私密披露流程请参阅 **[SECURITY.md](./SECURITY.md)**。

---

## 下载与安装

预编译安装包与校验清单发布于 **[GitHub Releases（最新版）](https://github.com/Antelope-E/FolioKey/releases/latest)**：

- **Windows（`x64`）**：便携单文件 `.exe`（依赖系统内置 WebView2 Runtime）。**提示**：当前未购买 Authenticode 代码签名证书，首次运行可能触发 Windows SmartScreen 拦截提示；建议在运行前对照 `SHA256SUMS.txt` 校验文件下载完整性。
- **Android（`arm64-v8a`）**：正式发布签名 `.apk`（兼容 Android 8.0 / API 26 及以上，签名证书 `CN=Antelope-E, O=FolioKey`）。

---

## 从源码构建与测试

> **本地环境提示**：切勿提交本机路径映射或签名凭据。Cargo 本地覆写配置（`.cargo/config.toml`）、Android SDK 路径（`android/local.properties`）与正式签名配置（`android/keystore.properties`）请务必仅保留在已被 [`.gitignore`](./.gitignore) 忽略的本地文件中。

### 1. Rust 共享内核与 FFI 测试

前置工具链：**最新 Rust Stable（已验证 `1.88+`）**。

共享内核与 FFI 跨平台单测无需前端构建即可直接运行通过：

```bash
cargo test -p foliokey-core -p foliokey-ffi
```

> **全工作区测试顺序说明**：因 `.gitignore` 忽略 `desktop/dist/`，而 `tauri::generate_context!()` 在编译期依赖该目录，运行 `cargo test --workspace` 前请先进入 `desktop/` 执行 `npm install && npm run build` 生成 `desktop/dist/`。

### 2. Windows 桌面端（Tauri v2）

前置工具链：**Node.js `20 LTS` 或 `22 LTS`**、**Rust Stable（`1.88+`）**、**Visual Studio C++ 生成工具**与 **WebView2 运行时**。

```bash
cd desktop
npm install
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

# 2. 仅当 FFI 接口签名变更时重新生成 UniFFI Kotlin 绑定
cargo run -p foliokey-ffi --features bindgen-cli --bin uniffi-bindgen -- \
  generate --library target/aarch64-linux-android/release/libfoliokey_ffi.so \
  --language kotlin --out-dir android/app/src/main/java

# 3. 构建 Android 发布包
cd android
# Windows PowerShell / CMD：
.\gradlew.bat assembleRelease
# Linux / macOS：
./gradlew assembleRelease
```

- **ABI 说明**：当前 `abiFilters` 仅启用 `arm64-v8a`，请使用 ARM64 真机或 ARM64 模拟器运行验证。
- **正式签名配置**：本地创建被忽略的 `android/keystore.properties` 并填写 4 个必填键：`storeFile`、`storePassword`、`keyAlias`、`keyPassword`。未配置时 `assembleRelease` 将自动回退 Debug 签名；如需严格阻断回退，请附加参数 `-PstrictReleaseSigning=true`。

---

## 已知限制

- **支持平台范围**：当前仅支持 **Windows x64** 与 **Android `arm64-v8a`**，暂不支持 iOS、macOS 与 Linux。
- **局域网同步网络条件**：双端需位于同一可互通局域网子网；开启自动发现时，mDNS 广播会在局域网内暴露设备在线状态。

---

## 演进路线

| 版本 | 里程碑内容 | 状态 |
| :--- | :--- | :--- |
| `v0.1.0-core` | 共享 Rust Aegis 加解密、OTP 引擎、多级目录树、版本向量合并与内存安全会话管理 | 私有预发布阶段 |
| `v0.2.0` | Windows Tauri v2 桌面端、DPAPI 快捷解锁、防监控剪贴板与响应式界面 | 私有预发布阶段 |
| `v0.3.0` | Windows 局域网 E2EE 同步服务端、Android 原生客户端、反向加密信令与排序/收藏同步 | 首个公开版 |
| `v0.3.1` | 桌面端倒计时条布局修复与双端防窥显隐状态机统一 | 已发布 |
| `v0.3.2` | 双端闪退与 ANR 链路加固、重复 UUID 自动去重、前端错误边界与脱敏崩溃日志 | 已发布 |
| `v0.4.0` | 关于页、GitHub Releases 检查更新、外链白名单加固与崩溃日志管理 | **当前版本** |
| `v0.4.x` | 可吊销快捷解锁令牌与定期主密码复验、可选自定义存储路径与离线密钥增强 | 规划中 |

详细变更记录请参阅 [CHANGELOG.md](./CHANGELOG.md)。

---

## 开源协议与商标声明

- **源码开源协议**：本项目源码基于 **GNU General Public License v3.0 only（`GPL-3.0-only`）** 开源，完整条款见 [LICENSE](./LICENSE)。
- **商标与品牌保留声明**：依据 GNU GPL v3.0 第 7(e) 条，`FolioKey` 品牌名称与官方图标资产保留所有权利（All Rights Reserved），不包含在 GPL 代码授权范围内；非官方修改版再分发时须更换应用名、图标与包名，详情请参阅 **[TRADEMARK.md](./TRADEMARK.md)**。
