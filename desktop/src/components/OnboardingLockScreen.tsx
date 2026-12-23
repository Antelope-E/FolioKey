import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import {
  Eye,
  EyeOff,
  FileJson,
  KeyRound,
  Lock,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  createVault,
  initVaultFromAegis,
  pickAegisImportFile,
  probeAegisFile,
  unlockVault,
  unlockVaultRebuildSyncMeta,
  unlockVaultWithDpapi,
} from "../api";
import type { VaultStatusDto } from "../types";
import { BrandLogo } from "./ui/BrandLogo";
import { SegmentedControl } from "./ui/SegmentedControl";
import { ToggleSwitch } from "./ui/ToggleSwitch";

interface OnboardingLockScreenProps {
  vaultStatus: VaultStatusDto;
  autoAttemptDpapi: boolean;
  onUnlocked: (nextStatus: VaultStatusDto) => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function evaluatePasswordStrength(pwd: string): {
  level: 1 | 2 | 3;
  label: string;
} {
  let classes = 0;
  if (/[a-z]/.test(pwd)) classes += 1;
  if (/[A-Z]/.test(pwd)) classes += 1;
  if (/\d/.test(pwd)) classes += 1;
  if (/[^A-Za-z0-9]/.test(pwd)) classes += 1;
  if (pwd.length >= 12 && classes >= 3) {
    return { level: 3, label: "强" };
  }
  if (pwd.length >= 8 && classes >= 2) {
    return { level: 2, label: "中" };
  }
  return { level: 1, label: "弱" };
}

export function OnboardingLockScreen({
  vaultStatus,
  autoAttemptDpapi,
  onUnlocked,
  onToast,
}: OnboardingLockScreenProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const rebuildInputRef = useRef<HTMLInputElement>(null);
  const isUninitialized = vaultStatus.status === "uninitialized";
  const [initMode, setInitMode] = useState<"create" | "aegis">("create");

  // Create / Unlock password state
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirmPassword, setShowConfirmPassword] = useState(false);
  const [enableQuickUnlock, setEnableQuickUnlock] = useState(false);

  // Aegis initialization state
  const [aegisPath, setAegisPath] = useState("");
  const [aegisFileName, setAegisFileName] = useState("");
  const [aegisEncrypted, setAegisEncrypted] = useState<boolean | null>(null);
  const [aegisPassword, setAegisPassword] = useState("");
  const [showAegisPassword, setShowAegisPassword] = useState(false);

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const [rebuildModalOpen, setRebuildModalOpen] = useState(false);
  const [rebuildPassword, setRebuildPassword] = useState("");
  const [rebuildError, setRebuildError] = useState<string | null>(null);
  const [rebuilding, setRebuilding] = useState(false);
  const probeSeqRef = useRef(0);

  const clearSecretFields = () => {
    setPassword("");
    setConfirmPassword("");
    setAegisPassword("");
    setRebuildPassword("");
    setShowPassword(false);
    setShowConfirmPassword(false);
    setShowAegisPassword(false);
  };

  // DOM-level secret input wipe on unmount
  useLayoutEffect(() => {
    const root = containerRef.current;
    return () => {
      if (rebuildInputRef.current) {
        rebuildInputRef.current.value = "";
      }
      if (root) {
        const fields = root.querySelectorAll<
          HTMLInputElement | HTMLTextAreaElement
        >("input, textarea");
        for (const el of fields) {
          el.value = "";
        }
      }
    };
  }, []);

  // Wipe rebuild modal password DOM input when modal closes or component unmounts
  useLayoutEffect(() => {
    if (!rebuildModalOpen) {
      return;
    }
    const input = rebuildInputRef.current;
    return () => {
      if (input) {
        input.value = "";
      }
    };
  }, [rebuildModalOpen]);

  useEffect(() => {
    return () => {
      setPassword("");
      setConfirmPassword("");
      setAegisPassword("");
      setRebuildPassword("");
    };
  }, []);

  // Optional auto-unlock via Windows DPAPI on initial launch
  useEffect(() => {
    if (
      vaultStatus.status === "locked" &&
      vaultStatus.quick_unlock_available &&
      vaultStatus.auto_unlock_with_dpapi &&
      autoAttemptDpapi
    ) {
      let cancelled = false;
      setBusy(true);
      unlockVaultWithDpapi()
        .then((next) => {
          if (!cancelled) {
            clearSecretFields();
            onUnlocked(next);
          }
        })
        .catch((err) => {
          if (!cancelled) {
            const msg = String(err);
            setErrorMsg(`快捷解锁失败: ${msg}`);
            if (msg.includes("同步元数据已损坏")) {
              setRebuildPassword("");
              setRebuildError(null);
              setRebuildModalOpen(true);
            }
          }
        })
        .finally(() => {
          if (!cancelled) {
            setBusy(false);
          }
        });
      return () => {
        cancelled = true;
      };
    }
  }, [
    vaultStatus.status,
    vaultStatus.quick_unlock_available,
    vaultStatus.auto_unlock_with_dpapi,
    autoAttemptDpapi,
    onUnlocked,
  ]);

  // Native Tauri file drop for Aegis JSON initialization with disposal guard
  useEffect(() => {
    if (!isUninitialized) {
      return;
    }
    const win = getCurrentWebviewWindow();
    let unlisten: (() => void) | null = null;
    let disposed = false;

    win
      .onDragDropEvent((event) => {
        if (disposed) {
          return;
        }
        if (event.payload.type === "enter" || event.payload.type === "over") {
          setDragging(true);
        } else if (event.payload.type === "leave") {
          setDragging(false);
        } else if (event.payload.type === "drop") {
          setDragging(false);
          const dropped = event.payload.paths?.[0];
          if (dropped) {
            setInitMode("aegis");
            void handleSelectAegisPath(dropped);
          }
        }
      })
      .then((fn) => {
        if (disposed) {
          Promise.resolve(fn()).catch(() => {});
        } else {
          unlisten = fn;
        }
      })
      .catch(() => {});

    return () => {
      disposed = true;
      if (unlisten) {
        Promise.resolve(unlisten()).catch(() => {});
      }
    };
  }, [isUninitialized]);

  async function handleSelectAegisPath(path: string) {
    const seq = ++probeSeqRef.current;
    setErrorMsg(null);
    try {
      const probed = await probeAegisFile(path);
      if (seq !== probeSeqRef.current) {
        return;
      }
      setAegisPath(path);
      setAegisFileName(probed.file_name);
      setAegisEncrypted(probed.encrypted);
      if (!probed.encrypted) {
        setAegisPassword("");
      }
    } catch (err) {
      if (seq !== probeSeqRef.current) {
        return;
      }
      setAegisPath("");
      setAegisFileName("");
      setAegisEncrypted(null);
      setErrorMsg(`文件解析失败: ${String(err)}`);
    }
  }

  async function handlePickAegisFile() {
    const selected = await pickAegisImportFile();
    if (selected) {
      await handleSelectAegisPath(selected);
    }
  }

  async function handleCreateSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    if (!password) {
      setErrorMsg("请输入主密码");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg("两次输入的主密码不一致");
      return;
    }
    setBusy(true);
    try {
      const next = await createVault(password, enableQuickUnlock);
      clearSecretFields();
      onToast("success", "本地保险库已创建并加密落盘");
      onUnlocked(next);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleInitFromAegisSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    if (!aegisPath) {
      setErrorMsg("请先选择或拖入 Aegis 备份文件 (.json)");
      return;
    }
    if (aegisEncrypted && !aegisPassword) {
      setErrorMsg("该备份文件已加密，请输入原备份密码");
      return;
    }
    if (!password) {
      setErrorMsg("请为 FolioKey 设置本地主密码");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg("两次输入的新主密码不一致");
      return;
    }
    setBusy(true);
    try {
      const next = await initVaultFromAegis(
        aegisPath,
        aegisEncrypted ? aegisPassword : "",
        password,
        enableQuickUnlock
      );
      clearSecretFields();
      onToast("success", "已从备份完成导入并初始化保险库");
      onUnlocked(next);
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    if (!password) {
      setErrorMsg("请输入主密码");
      return;
    }
    setBusy(true);
    try {
      const next = await unlockVault(
        password,
        !vaultStatus.quick_unlock_available && enableQuickUnlock
      );
      clearSecretFields();
      onUnlocked(next);
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      if (msg.includes("同步元数据已损坏")) {
        setRebuildPassword(password);
        setRebuildError(null);
        setRebuildModalOpen(true);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleDpapiUnlock() {
    setErrorMsg(null);
    setBusy(true);
    try {
      const next = await unlockVaultWithDpapi();
      clearSecretFields();
      onUnlocked(next);
    } catch (err) {
      const msg = String(err);
      setErrorMsg(msg);
      if (msg.includes("同步元数据已损坏")) {
        setRebuildPassword("");
        setRebuildError(null);
        setRebuildModalOpen(true);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmRebuildSyncMeta(e: React.FormEvent) {
    e.preventDefault();
    setRebuildError(null);
    if (!rebuildPassword) {
      setRebuildError("请输入主密码以验证身份并重建同步元数据");
      return;
    }
    setRebuilding(true);
    try {
      const next = await unlockVaultRebuildSyncMeta(rebuildPassword);
      setRebuildModalOpen(false);
      clearSecretFields();
      onToast("info", "已归档损坏的同步元数据并完成重建解锁");
      onUnlocked(next);
    } catch (err) {
      setRebuildError(String(err));
    } finally {
      setRebuilding(false);
    }
  }

  const strength = password ? evaluatePasswordStrength(password) : null;

  return (
    <div
      ref={containerRef}
      className="h-screen w-screen bg-canvas flex justify-center overflow-y-auto p-4"
    >
      <div className="my-auto w-full max-w-md rounded-xl border border-hairline bg-modal p-6 shadow-2xl">
        <div className="flex items-center gap-3 mb-5">
          <BrandLogo className="h-10 w-10 shrink-0" />
          <div>
            <h1 className="text-base font-semibold text-ink tracking-tight">
              FolioKey
            </h1>
            <p className="text-xs text-inkSub">
              {isUninitialized
                ? "离线双因素密钥库 · 初次使用向导"
                : "保险库已锁定 · 验证主密码后访问动态码"}
            </p>
          </div>
        </div>

        {vaultStatus.shortcut_warning && (
          <div className="mb-4 rounded-lg border border-warn/35 bg-warn/10 px-3 py-2 text-[11px] text-warn">
            {vaultStatus.shortcut_warning}
          </div>
        )}

        {isUninitialized ? (
          <>
            <div className="mb-5">
              <SegmentedControl<"create" | "aegis">
                fullWidth
                size="md"
                value={initMode}
                onChange={(nextMode) => {
                  setInitMode(nextMode);
                  clearSecretFields();
                  setErrorMsg(null);
                }}
                options={[
                  { value: "create", label: "新建保险库" },
                  { value: "aegis", label: "从备份文件导入" },
                ]}
              />
            </div>

            {initMode === "create" ? (
              <form onSubmit={handleCreateSubmit} className="space-y-3.5">
                <div>
                  <label className="block text-xs text-inkSub mb-1.5">
                    设置主密码
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? "text" : "password"}
                      autoFocus
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="用于加密保护本地保险库"
                      className="w-full rounded-lg border border-hairline bg-input pl-3 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                      aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    >
                      {showPassword ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                  {strength && (
                    <div className="mt-1.5 flex items-center gap-2">
                      <div className="flex-1 grid grid-cols-3 gap-1">
                        {[1, 2, 3].map((step) => (
                          <span
                            key={step}
                            className={`h-1 rounded-full transition-colors ${
                              step <= strength.level
                                ? strength.level === 3
                                  ? "bg-success"
                                  : strength.level === 2
                                  ? "bg-warn"
                                  : "bg-danger"
                                : "bg-line/10"
                            }`}
                          />
                        ))}
                      </div>
                      <span className="text-[10px] text-inkSub shrink-0">
                        强度：{strength.label}
                      </span>
                    </div>
                  )}
                </div>
                <div>
                  <label className="block text-xs text-inkSub mb-1.5">
                    确认主密码
                  </label>
                  <div className="relative">
                    <input
                      type={showConfirmPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="再次输入主密码"
                      className="w-full rounded-lg border border-hairline bg-input pl-3 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                      aria-label={showConfirmPassword ? "隐藏确认密码" : "显示确认密码"}
                    >
                      {showConfirmPassword ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                </div>
                <div className="flex items-center justify-between gap-3 pt-1">
                  <span className="text-[11px] text-inkSub leading-relaxed">
                    启用系统凭据快捷解锁（仅限当前用户）
                  </span>
                  <ToggleSwitch
                    checked={enableQuickUnlock}
                    onChange={setEnableQuickUnlock}
                    label="启用系统凭据快捷解锁"
                  />
                </div>

                {errorMsg && (
                  <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger">
                    {errorMsg}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 py-2 text-xs font-medium text-white transition-colors"
                >
                  {busy ? "正在创建保险库…" : "创建并进入工作区"}
                </button>
              </form>
            ) : (
              <form onSubmit={handleInitFromAegisSubmit} className="space-y-3.5">
                <div
                  onClick={handlePickAegisFile}
                  className={`cursor-pointer rounded-lg border border-dashed p-3.5 text-center transition-colors ${
                    dragging
                      ? "border-accent bg-accent/10"
                      : "border-line/20 bg-input hover:border-accent/50"
                  }`}
                >
                  {aegisPath ? (
                    <div className="flex items-center justify-center gap-2 text-xs text-accent">
                      <FileJson className="h-4 w-4 shrink-0" />
                      <span className="truncate font-medium">
                        {aegisFileName}
                      </span>
                      <span className="rounded bg-line/[0.08] px-1.5 py-0.5 text-[10px] text-inkSub">
                        {aegisEncrypted ? "已加密" : "明文"}
                      </span>
                    </div>
                  ) : (
                    <div className="flex flex-col items-center gap-1.5 text-inkSub">
                      <Upload className="h-4 w-4 text-accent" />
                      <span className="text-xs">
                        点击选择或直接拖入 Aegis 备份文件 (.json)
                      </span>
                    </div>
                  )}
                </div>

                {aegisEncrypted && (
                  <div>
                    <label className="block text-xs text-inkSub mb-1.5">
                      备份文件密码
                    </label>
                    <div className="relative">
                      <input
                        type={showAegisPassword ? "text" : "password"}
                        value={aegisPassword}
                        onChange={(e) => setAegisPassword(e.target.value)}
                        placeholder="输入该备份文件的原加密密码"
                        className="w-full rounded-lg border border-hairline bg-input pl-3 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowAegisPassword((v) => !v)}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                        aria-label={showAegisPassword ? "隐藏备份密码" : "显示备份密码"}
                      >
                        {showAegisPassword ? (
                          <EyeOff className="h-3.5 w-3.5" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  </div>
                )}

                <div>
                  <label className="block text-xs text-inkSub mb-1.5">
                    设置本地主密码
                  </label>
                  <div className="relative">
                    <input
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="用于加密保护本地保险库"
                      className="w-full rounded-lg border border-hairline bg-input pl-3 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                      aria-label={showPassword ? "隐藏密码" : "显示密码"}
                    >
                      {showPassword ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                  {strength && (
                    <div className="mt-1.5 flex items-center gap-2">
                      <div className="flex-1 grid grid-cols-3 gap-1">
                        {[1, 2, 3].map((step) => (
                          <span
                            key={step}
                            className={`h-1 rounded-full transition-colors ${
                              step <= strength.level
                                ? strength.level === 3
                                  ? "bg-success"
                                  : strength.level === 2
                                  ? "bg-warn"
                                  : "bg-danger"
                                : "bg-line/10"
                            }`}
                          />
                        ))}
                      </div>
                      <span className="text-[10px] text-inkSub shrink-0">
                        强度：{strength.label}
                      </span>
                    </div>
                  )}
                </div>
                <div>
                  <label className="block text-xs text-inkSub mb-1.5">
                    确认本地主密码
                  </label>
                  <div className="relative">
                    <input
                      type={showConfirmPassword ? "text" : "password"}
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="再次输入本地主密码"
                      className="w-full rounded-lg border border-hairline bg-input pl-3 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={() => setShowConfirmPassword((v) => !v)}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                      aria-label={showConfirmPassword ? "隐藏确认密码" : "显示确认密码"}
                    >
                      {showConfirmPassword ? (
                        <EyeOff className="h-3.5 w-3.5" />
                      ) : (
                        <Eye className="h-3.5 w-3.5" />
                      )}
                    </button>
                  </div>
                </div>

                <div className="flex items-center justify-between gap-3 pt-0.5">
                  <span className="text-[11px] text-inkSub">
                    同时启用系统凭据快捷解锁
                  </span>
                  <ToggleSwitch
                    checked={enableQuickUnlock}
                    onChange={setEnableQuickUnlock}
                    label="同时启用系统凭据快捷解锁"
                  />
                </div>

                {errorMsg && (
                  <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger">
                    {errorMsg}
                  </div>
                )}

                <button
                  type="submit"
                  disabled={busy}
                  className="w-full rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 py-2 text-xs font-medium text-white transition-colors"
                >
                  {busy ? "正在导入并创建保险库…" : "导入并创建保险库"}
                </button>
              </form>
            )}
          </>
        ) : (
          <form onSubmit={handleUnlockSubmit} className="space-y-3.5">
            {vaultStatus.quick_unlock_available && (
              <button
                type="button"
                disabled={busy}
                onClick={handleDpapiUnlock}
                className="w-full flex items-center justify-center gap-2 rounded-lg border border-accent/40 bg-accent/15 hover:bg-accent/25 disabled:opacity-50 py-2.5 text-xs font-medium text-accent transition-colors"
              >
                <ShieldCheck className="h-4 w-4" />
                <span>使用系统凭据快捷解锁</span>
              </button>
            )}

            <div>
              <label className="block text-xs text-inkSub mb-1.5">
                主密码
              </label>
              <div className="relative">
                <KeyRound className="h-3.5 w-3.5 text-inkMuted absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type={showPassword ? "text" : "password"}
                  autoFocus
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="输入主密码并按 Enter 解锁"
                  className="w-full rounded-lg border border-hairline bg-input pl-8 pr-9 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-inkMuted hover:text-ink"
                  aria-label={showPassword ? "隐藏密码" : "显示密码"}
                >
                  {showPassword ? (
                    <EyeOff className="h-3.5 w-3.5" />
                  ) : (
                    <Eye className="h-3.5 w-3.5" />
                  )}
                </button>
              </div>
            </div>

            {!vaultStatus.quick_unlock_available && (
              <div className="flex items-center justify-between gap-3">
                <span className="text-[11px] text-inkSub">
                  解锁后启用系统凭据快捷解锁
                </span>
                <ToggleSwitch
                  checked={enableQuickUnlock}
                  onChange={setEnableQuickUnlock}
                  label="解锁后启用系统凭据快捷解锁"
                />
              </div>
            )}

            {errorMsg && (
              <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger">
                {errorMsg}
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full flex items-center justify-center gap-2 rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 py-2 text-xs font-medium text-white transition-colors"
            >
              <Lock className="h-3.5 w-3.5" />
              <span>{busy ? "正在解锁保险库…" : "解锁保险库"}</span>
            </button>
          </form>
        )}
      </div>

      {rebuildModalOpen && (
        <div
          onClick={() => {
            if (!rebuilding) {
              setRebuildModalOpen(false);
              setRebuildPassword("");
              setRebuildError(null);
            }
          }}
          className="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-sm rounded-xl border border-hairline bg-modal p-5 shadow-2xl space-y-3.5 fk-modal-in"
          >
            <h2 className="text-sm font-semibold text-ink">
              归档并重建同步元数据
            </h2>
            <p className="text-xs text-inkSub leading-relaxed">
              检测到本地同步元数据已损坏或与当前设备不匹配（常见于跨设备迁移）。确认后将归档损坏文件并从加密主库重建元数据；您的账号密钥不受影响，但此前未同步的删除记录可能需要重新核对。
            </p>
            <form onSubmit={handleConfirmRebuildSyncMeta} className="space-y-3">
              <div>
                <label className="block text-[11px] text-inkSub mb-1">
                  验证主密码
                </label>
                <input
                  ref={rebuildInputRef}
                  type="password"
                  autoFocus
                  value={rebuildPassword}
                  onChange={(e) => setRebuildPassword(e.target.value)}
                  placeholder="输入主密码以继续"
                  className="w-full rounded-lg border border-hairline bg-input px-3 py-2 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                />
              </div>
              {rebuildError && (
                <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-xs text-danger">
                  {rebuildError}
                </div>
              )}
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  disabled={rebuilding}
                  onClick={() => {
                    setRebuildModalOpen(false);
                    setRebuildPassword("");
                    setRebuildError(null);
                  }}
                  className="rounded-lg border border-hairline bg-card hover:bg-cardHover disabled:opacity-50 px-3.5 py-1.5 text-xs text-inkSub hover:text-ink transition-colors"
                >
                  取消
                </button>
                <button
                  type="submit"
                  disabled={rebuilding}
                  className="rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 px-3.5 py-1.5 text-xs font-medium text-white transition-colors"
                >
                  {rebuilding ? "正在重建…" : "确认归档并解锁"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
