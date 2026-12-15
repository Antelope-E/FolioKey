<div align="center">
  <img src="./desktop/public/icon.svg" alt="FolioKey Logo" width="88" height="88" />
  <h1>FolioKey</h1>
  <p><strong>离线优先、兼容 Aegis 格式的 Windows &amp; Android 跨端双因素身份验证器（支持端到端加密局域网同步）</strong></p>
  <p><a href="./README.md">English</a> | <strong>简体中文</strong></p>
  <p>
    <a href="https://github.com/Antelope-E/FolioKey/releases"><img src="https://img.shields.io/badge/Version-v0.3.0-2563EB?style=flat-square" alt="Version v0.3.0" /></a>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0--only-D97706?style=flat-square" alt="License: GPL-3.0-only" /></a>
    <a href="#monorepo-架构"><img src="https://img.shields.io/badge/Rust-Core%20%2B%20UniFFI-DE5833?style=flat-square&logo=rust&logoColor=white" alt="Rust" /></a>
    <a href="#2-windows-桌面端tauri-v2"><img src="https://img.shields.io/badge/Tauri-v2-24C8DB?style=flat-square&logo=tauri&logoColor=white" alt="Tauri v2" /></a>
    <a href="#3-android-原生客户端"><img src="https://img.shields.io/badge/Android-Jetpack%20Compose-3DDC84?style=flat-square&logo=android&logoColor=black" alt="Android / Jetpack Compose" /></a>
    <a href="#安全设计与密码学概览"><img src="https://img.shields.io/badge/Format-Aegis%20Compatible-6366F1?style=flat-square" alt="Aegis Compatible" /></a>
  </p>
  <p>
    <a href="#核心亮点">核心亮点</a> ·
    <a href="#安全设计与密码学概览">安全设计</a> ·
    <a href="#monorepo-架构">架构</a> ·
    <a href="#从源码构建与测试">构建与测试</a> ·
    <a href="./CHANGELOG.md">更新日志</a> ·
    <a href="./CONTRIBUTING.md">参与贡献</a>
  </p>
</div>

---

## 核心亮点

- **纯本地离线安全保险库**：不设云端服务器、账号体系与任何遥测上报。全部密钥、多级目录与同步元数据均在本地加密托管，并在锁定或退出时通过 `zeroize` 擦除内存。
- **完整兼容 Aegis Vault v1（DB v3）加密读写与迁移**：原生支持 Aegis 加密保险库格式（`scrypt` + `AES-256-GCM`，DB v3），支持导入明文及 DB v1/v2 备份并按标准加密格式导出。
- **完整离线 OTP 与链接引擎**：原生支持 RFC 6238 **TOTP**（`SHA1` / `SHA256` / `SHA512`）、RFC 4226 **HOTP**（计数器步进）与 **Steam Guard** 5 位令牌，支持 `otpauth://` 往返解析与导出。
- **Windows ↔ Android 局域网端到端加密同步**：
  - 桌面端仅在用户显式启用或配对时开启本地 TCP 监听，支持 **mDNS**（`_foliokey-sync._tcp.local.`）自动发现，并优先选择物理局域网网卡（将 WSL、Docker 及虚拟隧道网卡置于低优先级）。
  - 基于 `X25519` 临时密钥交换、持久 `link_key`、`HKDF-SHA256` 与 `HMAC-SHA256` 双向鉴权，全信道采用带单调递增序号的 `AES-256-GCM` 密文帧。
  - 通过版本向量与删除墓碑实现强最终一致双向合并，并发修改自动保留确定性冲突副本，并支持**收藏状态、自定义账号排序与按父路径分桶的目录排序**按最新写入优先（LWW）双向同步。
- **移动端主动反向信令（手机零监听端口）**：Android 端不开启任何入站 TCP 监听端口；前台解锁后自动维持加密反向信令通道，Windows 设置抽屉可实时查看在线态并一键触发同步，桌面端变更亦在 `2.5s` 防抖后静默通知在线手机。
- **纯离线扫码与迁移**：CameraX + ZXing 全离线扫描 `otpauth://` 账号二维码及一次性 `foliokey-pair://` 配对二维码；生成的迁移与配对二维码关闭或过期后立即清空缓冲。

### 跨端核心能力对照

| 能力维度 | Windows 桌面端（Tauri v2） | Android 原生端（Jetpack Compose） |
| :--- | :--- | :--- |
| **保险库与 OTP 内核** | 共享 `foliokey-core`（Aegis v1/DB v3、TOTP/HOTP/Steam） | 经 UniFFI `0.29` 调用共享 `foliokey-core` |
| **快捷解锁** | 可选 Windows DPAPI（当前登录用户边界） | Class 3 强生物识别 + Keystore / StrongBox |
| **剪贴板防护** | 屏蔽 `Win+V` 历史/云同步/监听 + 序列号校验自动清空 | `EXTRA_IS_SENSITIVE` + 归属校验自动清空 |
| **视觉与防窥** | 三态防窥遮罩、DWM 标题栏、GPU 硬件加速高刷新率倒计时动效 | 默认 `FLAG_SECURE`、`allowBackup="false"`、Material 3 自适应网格 |
| **局域网同步角色** | 本地 TCP + mDNS 服务端、在线态展示与主动触发 | 零监听端口；离线扫码配对与反向加密信令 |
| **交互体验** | 可折叠侧栏、多列响应式网格、拖拽排序、全局快捷键 | 多密度网格、长按拖拽排序、纯离线 CameraX + ZXing 扫码 |

---

## Monorepo 架构

```text
┌────────────────────────────┐          ┌────────────────────────────┐
│ Windows 桌面端 (Tauri v2)  │ LAN 加密 │ Android 端 (Compose / M3)  │
│ React UI · DPAPI · TCP主机 │◄────────►│ 离线扫码 · Keystore · 同步 │
└──────────────┬─────────────┘ 反向信令 └─────────────┬──────────────┘
               │                                      ▼
               │                         ┌──────────────────────────┐
               │                         │ foliokey-ffi (UniFFI 桥) │
               │                         └────────────┬─────────────┘
               └───────────────────┬──────────────────┘
                                   ▼
            ┌─────────────────────────────────────────────┐
            │        foliokey-core (Rust 共享内核)        │
            │  Aegis 加解密 · OTP · 目录树 · 局域网同步   │
            └─────────────────────────────────────────────┘
```

```text
FolioKey/
├── core/            # Rust 共享安全内核（Aegis 加解密、OTP、多级目录树、版本向量合并与同步协议）
├── ffi/             # 基于 UniFFI 0.29 的跨语言桥接层（向 Android 导出内存安全会话句柄与同步客户端）
├── desktop/         # Windows 桌面端（Vite + React + TypeScript + Tailwind CSS + Tauri v2 + Rust 同步服务端）
├── android/         # Android 原生客户端（Kotlin + Jetpack Compose + Material 3 + CameraX / ZXing + Keystore）
├── SECURITY.md      # 密码学清单、明确的安全边界与漏洞私密披露流程
├── CONTRIBUTING.md  # 贡献流程、质量安全红线与 GPL-3.0-only 合规说明
├── TRADEMARK.md     # 品牌名、图标与应用包名保留声明（GPLv3 §7(e)）
├── CHANGELOG.md     # 面向用户与审计员的变更日志
└── LICENSE          # GNU General Public License v3.0 only
```

---

## 安全设计与密码学概览

| 安全域 | 核心原语与机制 | 防护目标 |
| :--- | :--- | :--- |
| **保险库静态加密** | `scrypt`（默认 `N=2^15, r=8, p=1`，含严格 DoS 阈值）+ `AES-256-GCM`（12B Nonce，16B 分离 Tag） | 兼容 Aegis v1/DB v3；两遍定长序列化写入安全内存，搭配内存安全会话管理防止明文残留 |
| **同步元数据加密** | 物理隔离 `sync_meta.enc`（带认证头的独立加密容器，`AES-256-GCM`） | 独立加密托管版本向量、墓碑与排序状态，不污染标准 Aegis JSON |
| **局域网传输加密** | `X25519` ECDH + `link_key` + `HKDF-SHA256` + `HMAC-SHA256` + `AES-256-GCM`（`[1B type][8B seq]`） | 前向安全、双向 peer 鉴权、一次性扫码防 MITM、单调序号防重放与乱序 |
| **Windows 宿主防护** | Windows DPAPI（`CryptProtectData`）、剪贴板排除标记、序列号校验清空 | 本机当前用户快捷解锁；屏蔽 `Win+V` 历史、云同步与监听程序；锁定/退出立即擦除 |
| **Android 宿主防护** | Keystore / StrongBox（`BIOMETRIC_STRONG`）、`FLAG_SECURE`、`EXTRA_IS_SENSITIVE`、`allowBackup=false` | 硬件绑定快捷解锁、防截屏与后台任务切换防窥、彻底排除系统云备份与设备迁移 |

完整的密码学清单、明确的安全边界与威胁模型及漏洞私密披露流程请参阅 **[SECURITY.md](./SECURITY.md)**。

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

## 演进路线

| 版本 | 里程碑内容 | 状态 |
| :--- | :--- | :--- |
| `v0.1.0-core` | 共享 Rust Aegis 加解密、OTP 引擎、多级目录树、版本向量合并与内存安全会话管理 | 已完成 |
| `v0.2.0` | Windows Tauri v2 桌面端、DPAPI 快捷解锁、防监控剪贴板与硬件加速动效界面 | 已完成 |
| `v0.3.0` | Windows 局域网 E2EE 同步服务端、Android 原生客户端、反向加密信令与排序/收藏同步 | **当前版本** |
| `v0.4.x` | 可吊销快捷解锁令牌与定期主密码复验、可选自定义存储路径与离线密钥增强 | 规划中 |

详细变更记录请参阅 [CHANGELOG.md](./CHANGELOG.md)，正式发行版请参阅 [GitHub Releases](https://github.com/Antelope-E/FolioKey/releases)。

---

## 开源协议与商标声明

- **源码开源协议**：本项目源码基于 **GNU General Public License v3.0 only（`GPL-3.0-only`）** 开源，完整条款见 [LICENSE](./LICENSE)。
- **商标与品牌保留声明**：依据 GNU GPL v3.0 第 7(e) 条，`FolioKey` 品牌名称、官方图标资产及应用包标识 `com.antelopee.foliokey` 保留权利，不属于 GPL 授权范围；任何非官方修改版再分发时须更换应用名、图标与包名，详情请参阅 **[TRADEMARK.md](./TRADEMARK.md)**。
