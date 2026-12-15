# Trademark, Brand Assets & Package Policy / 商标、图标与包名政策

## 1. Trademark & Reserved Brand Assets (GNU GPL v3.0 §7(e))

The source code of this repository is licensed under the **GNU General Public License v3.0 only (`GPL-3.0-only`)** (see [LICENSE](./LICENSE)). Pursuant to **Section 7(e)** of the GNU GPL v3.0, this license does **not** grant permission to use the project's trade names, trademarks, service marks, or official artwork.

The following brand assets are strictly reserved by the project maintainer (`Antelope-E`):

1. **Project and Product Name**: `FolioKey` (including confusingly similar variations).
2. **Official Icon Assets — All Rights Reserved**:
   - `desktop/public/icon.svg`
   - `desktop/src-tauri/icons/*`
   - `android/app/src/main/res/drawable/ic_launcher_*`

These official icon files are **All Rights Reserved** and are **excluded from the `GPL-3.0-only` source code license**.

### Scope of Rebranding Requirements

- **Modified Versions & Confusing Redistributions**: If you distribute **modified versions** of FolioKey, or distribute builds in any manner likely to imply official endorsement or cause confusion about origin, you **must** replace the `FolioKey` name and all official icon assets listed above with your own distinct name and artwork.
- **Unmodified Verbatim Redistribution**: Nothing in this policy restricts your right under GNU GPL v3.0 to study, copy, or redistribute **unmodified verbatim** copies of the source code in compliance with the GPLv3 license terms.
- **Truthful Attribution**: Factual, non-confusing statements noting lineage (such as *"Based on FolioKey"*) are permitted provided they do not imply official affiliation or endorsement.

---

## 2. Non-Trademark Anti-Collision Package Policy (`com.antelopee.foliokey`)

Separate from the trademark and artwork reservation above, changing the application/package identifier **`com.antelopee.foliokey`** in unofficial modified builds is a **non-trademark technical anti-collision policy**:

- On Android, two APKs sharing `applicationId = "com.antelopee.foliokey"` signed with different keys cannot be installed side-by-side or upgraded cleanly and will conflict with official releases.
- On Windows, sharing the same Tauri application identifier causes settings, vault directories, and single-instance locks to collide with official installations.

For these technical reasons, unofficial modified distributions should replace `com.antelopee.foliokey` with their own unique reverse-domain identifier.

---

## 中文要点说明

### 一、商标与官方图标保留声明（GNU GPL v3.0 §7(e)）

- 本仓库源代码遵循 **GNU GPL v3.0 only（`GPL-3.0-only`）** 开源，但依据 GPLv3 第 7(e) 条，代码授权**不涵盖**以下品牌与美术资产：
  1. **商标与产品名称**：`FolioKey`（及易引起混淆的衍生变体）；
  2. **官方图标资产（All Rights Reserved，保留所有权利，不包含在 GPL-3.0 代码授权内）**：`desktop/public/icon.svg`、`desktop/src-tauri/icons/*`、`android/app/src/main/res/drawable/ic_launcher_*`。
- **改名与换标适用范围**：仅适用于**修改版（modified versions）**或任何易引起来源混淆、暗示官方背书的再分发场景；**不限制**依据 GPLv3 条款进行的未修改原样再分发自由。允许如实注明衍生来源（如“基于 FolioKey 修改”）。

### 二、非商标性包名防冲突政策（`com.antelopee.foliokey`）

- 将应用包名 `com.antelopee.foliokey` 替换为自定义包名属于**非商标性的技术防冲突政策**：若非官方修改版复用同一包名，会在 Android 上与官方签名版本产生安装冲突或覆盖失败，并在 Windows 端引发配置与单实例锁冲突。因此建议所有非官方修改版均更换为独立的反向域名包标识。
