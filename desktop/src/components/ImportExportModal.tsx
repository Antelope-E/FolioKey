import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { getCurrentWebviewWindow } from "@tauri-apps/api/webviewWindow";
import { CheckCircle2, Download, FileJson, Upload, X } from "lucide-react";
import {
  exportAegisFile,
  importAegisFile,
  pickAegisExportPath,
  pickAegisImportFile,
  probeAegisFile,
} from "../api";
import type { ImportConflictPolicy, ImportSummary } from "../types";

interface ImportExportModalProps {
  mode: "import" | "export";
  onClose: () => void;
  onImported: () => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

export function ImportExportModal({
  mode,
  onClose,
  onImported,
  onToast,
}: ImportExportModalProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const probeSeqRef = useRef(0);
  const [filePath, setFilePath] = useState("");
  const [fileName, setFileName] = useState("");
  const [encrypted, setEncrypted] = useState<boolean | null>(null);
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [policy, setPolicy] = useState<ImportConflictPolicy>("SkipExisting");
  const [summary, setSummary] = useState<ImportSummary | null>(null);
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const handleClose = useCallback(() => {
    if (busy) {
      return;
    }
    setPassword("");
    setConfirmPassword("");
    const root = containerRef.current;
    if (root) {
      const fields = root.querySelectorAll<HTMLInputElement>(
        'input[type="password"]'
      );
      for (const el of fields) {
        el.value = "";
      }
    }
    onClose();
  }, [busy, onClose]);

  // DOM-level secret input wipe on forced unmount
  useLayoutEffect(() => {
    const root = containerRef.current;
    return () => {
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

  useEffect(() => {
    return () => {
      setPassword("");
      setConfirmPassword("");
    };
  }, []);

  const probeSelectedFile = useCallback(async (chosen: string) => {
    const seq = ++probeSeqRef.current;
    setErrorMsg(null);
    setSummary(null);
    try {
      const probed = await probeAegisFile(chosen);
      if (seq !== probeSeqRef.current) {
        return;
      }
      setFilePath(chosen);
      setFileName(probed.file_name);
      setEncrypted(probed.encrypted);
      if (!probed.encrypted) {
        setPassword("");
      }
    } catch (err) {
      if (seq !== probeSeqRef.current) {
        return;
      }
      setErrorMsg(`文件解析失败: ${String(err)}`);
    }
  }, []);

  useEffect(() => {
    if (mode !== "import") {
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
            void probeSelectedFile(dropped);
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
  }, [mode, probeSelectedFile]);

  async function handleChooseImportFile() {
    const chosen = await pickAegisImportFile();
    if (chosen) {
      await probeSelectedFile(chosen);
    }
  }

  async function handleChooseExportPath() {
    setErrorMsg(null);
    const chosen = await pickAegisExportPath();
    if (chosen) {
      setFilePath(chosen);
      const parts = chosen.split(/[\\/]/);
      setFileName(parts[parts.length - 1] || chosen);
    }
  }

  async function handleImportSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (summary) {
      return;
    }
    setErrorMsg(null);
    if (!filePath) {
      setErrorMsg("请先选择或拖入 Aegis 备份 .json 文件");
      return;
    }
    if (encrypted && !password) {
      setErrorMsg("该备份文件已加密，请输入解密口令");
      return;
    }
    setBusy(true);
    try {
      const res = await importAegisFile(
        filePath,
        encrypted ? password : "",
        policy
      );
      setSummary(res);
      setPassword("");
      onImported();
      onToast("success", "Aegis 备份导入完成并已写入本地保险库");
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleExportSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    if (!filePath) {
      setErrorMsg("请先选择导出目标路径");
      return;
    }
    if (!password) {
      setErrorMsg("请设置导出文件加密密码");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMsg("两次输入的导出密码不一致");
      return;
    }
    setBusy(true);
    try {
      await exportAegisFile(filePath, password);
      onToast("success", "已成功导出加密备份文件");
      handleClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      ref={containerRef}
      onClick={() => {
        if (!busy) {
          handleClose();
        }
      }}
      className="fixed inset-0 z-40 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md max-h-[90vh] rounded-xl border border-hairline bg-modal flex flex-col shadow-2xl overflow-hidden fk-modal-in"
      >
        <div className="px-4 py-3 border-b border-hairline flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2">
            {mode === "import" ? (
              <Download className="h-4 w-4 text-accent" />
            ) : (
              <Upload className="h-4 w-4 text-accent" />
            )}
            <h3 className="text-sm font-semibold text-ink">
              {mode === "import"
                ? "导入备份文件 (.json)"
                : "导出加密备份 (.json)"}
            </h3>
          </div>
          <button
            type="button"
            disabled={busy}
            onClick={handleClose}
            className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] disabled:opacity-45 transition-colors"
            aria-label="关闭导入导出弹窗"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {mode === "import" ? (
          <form
            onSubmit={handleImportSubmit}
            className="p-4 overflow-y-auto space-y-3.5 text-xs"
          >
            <button
              type="button"
              onClick={handleChooseImportFile}
              className={`w-full rounded-lg border border-dashed p-3.5 text-center transition-colors ${
                dragging
                  ? "border-accent bg-accent/10"
                  : "border-line/20 bg-input hover:border-accent/50"
              }`}
            >
              {filePath ? (
                <div className="flex items-center justify-center gap-2 text-accent">
                  <FileJson className="h-4 w-4 shrink-0" />
                  <span className="truncate font-medium">{fileName}</span>
                  <span className="rounded bg-line/[0.08] px-1.5 py-0.5 text-[10px] text-inkSub">
                    {encrypted ? "加密库" : "明文库"}
                  </span>
                </div>
              ) : (
                <span className="text-inkSub">
                  点击选择或直接拖入 Aegis 备份文件 (.json)
                </span>
              )}
            </button>

            {encrypted && !summary && (
              <div>
                <label className="block text-inkSub mb-1">备份解密口令</label>
                <input
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="输入导入文件对应的解密密码"
                  className="w-full rounded-lg border border-hairline bg-input px-3 py-2 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                />
              </div>
            )}

            <div>
              <label className="block text-inkSub mb-1.5">
                重复账号处理方式
              </label>
              <div className="space-y-1.5">
                {[
                  {
                    value: "SkipExisting" as const,
                    label: "跳过已有",
                    desc: "保留本地现有账号，忽略重复项",
                  },
                  {
                    value: "OverwriteExisting" as const,
                    label: "覆盖已有",
                    desc: "使用导入文件中的数据更新本地已有账号",
                  },
                  {
                    value: "KeepBoth" as const,
                    label: "保留双份",
                    desc: "重复账号作为独立副本一并保留",
                  },
                ].map((opt) => {
                  const selected = policy === opt.value;
                  return (
                    <button
                      key={opt.value}
                      type="button"
                      disabled={Boolean(summary)}
                      onClick={() => setPolicy(opt.value)}
                      className={`w-full flex items-start gap-2.5 rounded-lg border px-3 py-2 text-left transition-colors disabled:opacity-60 ${
                        selected
                          ? "border-accent/50 bg-accent/10"
                          : "border-hairline bg-card hover:border-line/20"
                      }`}
                    >
                      <span
                        className={`mt-0.5 h-3.5 w-3.5 rounded-full border flex items-center justify-center shrink-0 ${
                          selected
                            ? "border-accent bg-accent"
                            : "border-line/25"
                        }`}
                      >
                        {selected && (
                          <span className="h-1.5 w-1.5 rounded-full bg-white" />
                        )}
                      </span>
                      <div>
                        <div className="font-medium text-ink">{opt.label}</div>
                        <div className="text-[11px] text-inkSub">{opt.desc}</div>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>

            {summary && (
              <div className="rounded-lg border border-success/35 bg-success/10 p-3 space-y-1 text-success">
                <div className="flex items-center gap-1.5 font-semibold">
                  <CheckCircle2 className="h-4 w-4 text-success" />
                  <span>导入结果摘要</span>
                </div>
                <div className="grid grid-cols-3 gap-1 text-[11px] pt-1 tabular-nums text-ink">
                  <span>新增条目: {summary.added}</span>
                  <span>更新条目: {summary.updated}</span>
                  <span>跳过冲突: {summary.skipped}</span>
                  <span>保留副本: {summary.duplicated}</span>
                  <span>新增分组: {summary.groups_added}</span>
                  <span>合并分组: {summary.groups_merged}</span>
                </div>
              </div>
            )}

            {errorMsg && (
              <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-danger">
                {errorMsg}
              </div>
            )}

            <div className="pt-2 flex justify-end gap-2 border-t border-line/10">
              {summary ? (
                <>
                  <button
                    type="button"
                    onClick={handleChooseImportFile}
                    className="rounded-lg border border-line/15 bg-card hover:bg-cardHover px-4 py-1.5 text-inkSub hover:text-ink transition-colors"
                  >
                    重新选择文件
                  </button>
                  <button
                    type="button"
                    onClick={handleClose}
                    className="rounded-lg bg-accent hover:bg-accent/90 px-4 py-1.5 font-medium text-white transition-colors"
                  >
                    完成
                  </button>
                </>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleClose}
                    className="rounded-lg border border-line/15 bg-card hover:bg-cardHover disabled:opacity-50 px-4 py-1.5 text-inkSub hover:text-ink transition-colors"
                  >
                    取消
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 px-4 py-1.5 font-medium text-white active:scale-[0.97] transition-all duration-150"
                  >
                    {busy ? "导入中..." : "开始导入"}
                  </button>
                </>
              )}
            </div>
          </form>
        ) : (
          <form
            onSubmit={handleExportSubmit}
            className="p-4 overflow-y-auto space-y-3.5 text-xs"
          >
            <button
              type="button"
              onClick={handleChooseExportPath}
              className="w-full rounded-lg border border-dashed border-line/20 bg-input hover:border-accent/50 p-3.5 text-center transition-colors"
            >
              {filePath ? (
                <div className="flex items-center justify-center gap-2 text-accent">
                  <FileJson className="h-4 w-4 shrink-0" />
                  <span className="truncate font-medium">{fileName}</span>
                </div>
              ) : (
                <span className="text-inkSub">
                  点击选择导出文件路径 (.json)
                </span>
              )}
            </button>

            <div>
              <label className="block text-inkSub mb-1">导出文件加密密码</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="设置导出备份文件的加密密码"
                className="w-full rounded-lg border border-hairline bg-input px-3 py-2 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-inkSub mb-1">确认导出密码</label>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="再次输入导出密码"
                className="w-full rounded-lg border border-hairline bg-input px-3 py-2 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
              />
            </div>

            {errorMsg && (
              <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-danger">
                {errorMsg}
              </div>
            )}

            <div className="pt-2 flex justify-end gap-2 border-t border-line/10">
              <button
                type="button"
                disabled={busy}
                onClick={handleClose}
                className="rounded-lg border border-line/15 bg-card hover:bg-cardHover disabled:opacity-50 px-4 py-1.5 text-inkSub hover:text-ink transition-colors"
              >
                取消
              </button>
              <button
                type="submit"
                disabled={busy}
                className="rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 px-4 py-1.5 font-medium text-white active:scale-[0.97] transition-all duration-150"
              >
                {busy ? "加密导出中..." : "确认导出"}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
