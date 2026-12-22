import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  Eye,
  EyeOff,
  FolderPlus,
  Link2,
  RefreshCw,
  Star,
  X,
} from "lucide-react";
import {
  ensureFolder,
  getEntryDetail,
  parseOtpauthUri,
  upsertEntry,
} from "../api";
import type { FolderTree, VaultEntry } from "../types";
import { flattenFolderTree } from "../utils/otpFormat";
import { SegmentedControl } from "./ui/SegmentedControl";

interface EntryModalProps {
  editUuid: string | null;
  folderTree: FolderTree;
  defaultFolderPath: string | null;
  remoteConflict?: "updated" | "deleted" | null;
  onDismissConflict?: () => void;
  onClose: () => void;
  onSaved: () => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function generateUuidV4(): string {
  if (typeof crypto !== "undefined") {
    if (typeof crypto.randomUUID === "function") {
      try {
        return crypto.randomUUID();
      } catch {
        // Fall through to getRandomValues UUID v4 construction.
      }
    }
    if (typeof crypto.getRandomValues === "function") {
      const bytes = new Uint8Array(16);
      crypto.getRandomValues(bytes);
      bytes[6] = (bytes[6] & 0x0f) | 0x40;
      bytes[8] = (bytes[8] & 0x3f) | 0x80;
      const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
        ""
      );
      return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(
        12,
        16
      )}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    }
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (c) => {
    const r = Math.floor(Math.random() * 16);
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

function createEmptyEntry(): VaultEntry {
  return {
    type: "totp",
    uuid: generateUuidV4(),
    name: "",
    issuer: "",
    note: "",
    favorite: false,
    icon: null,
    icon_mime: null,
    info: {
      secret: "",
      algo: "SHA1",
      digits: 6,
      period: 30,
      counter: null,
      pin: null,
    },
    groups: [],
  };
}

function parseIntClamped(
  raw: string,
  min: number,
  max: number,
  fallback: number
): number {
  const trimmed = raw.trim();
  if (!trimmed) {
    return fallback;
  }
  const n = Number.parseInt(trimmed, 10);
  if (!Number.isFinite(n)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, n));
}

function hasNonStandardAdvancedParams(e: VaultEntry): boolean {
  const t = e.type.trim().toLowerCase();
  const algo = (e.info.algo || "SHA1").trim().toUpperCase();
  const digits = e.info.digits || 6;
  const period = e.info.period ?? 30;
  if (t === "hotp") {
    return true;
  }
  if (t === "steam") {
    return period !== 30;
  }
  return algo !== "SHA1" || digits !== 6 || period !== 30;
}

export function EntryModal({
  editUuid,
  folderTree,
  defaultFolderPath,
  remoteConflict = null,
  onDismissConflict,
  onClose,
  onSaved,
  onToast,
}: EntryModalProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const isEdit = editUuid !== null;
  const [entry, setEntry] = useState<VaultEntry>(createEmptyEntry);
  const [digitsDraft, setDigitsDraft] = useState("6");
  const [periodDraft, setPeriodDraft] = useState("30");
  const [counterDraft, setCounterDraft] = useState("0");

  const [loading, setLoading] = useState(isEdit);
  const [saving, setSaving] = useState(false);
  const [uriInput, setUriInput] = useState("");
  const [showSecret, setShowSecret] = useState(false);
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [newFolderInput, setNewFolderInput] = useState("");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [reloadSeq, setReloadSeq] = useState(0);

  const folderOptions = flattenFolderTree(folderTree);
  const isStandardType = ["totp", "hotp", "steam"].includes(
    entry.type.trim().toLowerCase()
  );

  const syncDraftsFromEntry = useCallback((next: VaultEntry) => {
    setDigitsDraft(String(next.info.digits || 6));
    setPeriodDraft(String(next.info.period ?? 30));
    setCounterDraft(String(next.info.counter ?? 0));
  }, []);

  const wipeSensitiveState = useCallback(() => {
    setUriInput("");
    setShowSecret(false);
    setEntry((prev) => ({
      ...prev,
      note: "",
      info: {
        ...prev.info,
        secret: "",
        pin: null,
      },
    }));
    const root = containerRef.current;
    if (root) {
      const fields = root.querySelectorAll<
        HTMLInputElement | HTMLTextAreaElement
      >("input, textarea");
      for (const el of fields) {
        el.value = "";
      }
    }
  }, []);

  const handleClose = useCallback(() => {
    wipeSensitiveState();
    onClose();
  }, [onClose, wipeSensitiveState]);

  // DOM-level secret input wipe on forced unmount (`Esc` / `vault-locked`)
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
      setUriInput("");
      setEntry(createEmptyEntry());
    };
  }, []);

  useEffect(() => {
    if (!editUuid) {
      if (defaultFolderPath) {
        const matched = folderOptions.find(
          (f) => f.fullPath === defaultFolderPath
        );
        if (matched && matched.groupUuids[0]) {
          setEntry((prev) => ({
            ...prev,
            groups: [matched.groupUuids[0]],
          }));
        }
      }
      return;
    }

    let cancelled = false;
    setLoading(true);
    getEntryDetail(editUuid)
      .then((loaded) => {
        if (!cancelled) {
          setEntry(loaded);
          syncDraftsFromEntry(loaded);
          setAdvancedOpen(hasNonStandardAdvancedParams(loaded));
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setErrorMsg(`加载条目详情失败: ${String(err)}`);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setLoading(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [editUuid, reloadSeq, syncDraftsFromEntry]);

  async function handleParseUri() {
    setErrorMsg(null);
    if (!uriInput.trim()) {
      setErrorMsg("请先粘贴 otpauth:// URI");
      return;
    }
    try {
      const parsed = await parseOtpauthUri(uriInput);
      setUriInput("");
      setAdvancedOpen(hasNonStandardAdvancedParams(parsed));
      setEntry((prev) => {
        const next: VaultEntry = {
          ...parsed,
          uuid: isEdit ? prev.uuid : parsed.uuid,
          favorite: prev.favorite,
          note: prev.note,
          groups: prev.groups,
        };
        syncDraftsFromEntry(next);
        return next;
      });
      onToast("info", "已解析 otpauth:// URI 并回填参数");
    } catch (err) {
      setErrorMsg(String(err));
    }
  }

  async function handleQuickCreateFolder() {
    const trimmed = newFolderInput.trim();
    if (!trimmed) {
      return;
    }
    try {
      const groupUuid = await ensureFolder(trimmed);
      setEntry((prev) => ({
        ...prev,
        groups: prev.groups.includes(groupUuid)
          ? prev.groups
          : [...prev.groups, groupUuid],
      }));
      setNewFolderInput("");
      onSaved();
      onToast("success", `已创建并选中分组「${trimmed}」`);
    } catch (err) {
      setErrorMsg(String(err));
    }
  }

  // Handles merged case-insensitive folder nodes that may own multiple group UUIDs.
  function toggleGroupOption(uuids: string[]) {
    if (uuids.length === 0) {
      return;
    }
    setEntry((prev) => {
      const uuidSet = new Set(uuids);
      const isSelected = prev.groups.some((g) => uuidSet.has(g));
      return {
        ...prev,
        groups: isSelected
          ? prev.groups.filter((g) => !uuidSet.has(g))
          : [...prev.groups, uuids[0]],
      };
    });
  }

  function handleTypeChange(nextType: string) {
    if (nextType === "hotp") {
      setAdvancedOpen(true);
    }
    setEntry((prev) => {
      let next: VaultEntry;
      if (nextType === "steam") {
        next = {
          ...prev,
          type: "steam",
          info: {
            ...prev.info,
            algo: "SHA1",
            digits: 5,
            period: prev.info.period ?? 30,
            counter: null,
          },
        };
      } else if (nextType === "hotp") {
        next = {
          ...prev,
          type: "hotp",
          info: {
            ...prev.info,
            algo: prev.info.algo || "SHA1",
            digits: prev.info.digits === 5 ? 6 : prev.info.digits || 6,
            period: null,
            counter: prev.info.counter ?? 0,
          },
        };
      } else {
        next = {
          ...prev,
          type: "totp",
          info: {
            ...prev.info,
            algo: prev.info.algo || "SHA1",
            digits: prev.info.digits === 5 ? 6 : prev.info.digits || 6,
            period: prev.info.period ?? 30,
            counter: null,
          },
        };
      }
      syncDraftsFromEntry(next);
      return next;
    });
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    const normalizedDigits =
      entry.type.toLowerCase() === "steam"
        ? 5
        : parseIntClamped(digitsDraft, 1, 10, 6);
    const normalizedPeriod = parseIntClamped(periodDraft, 1, 86400, 30);
    const normalizedCounter = parseIntClamped(
      counterDraft,
      0,
      Number.MAX_SAFE_INTEGER,
      0
    );

    const payloadEntry: VaultEntry = isStandardType
      ? {
          ...entry,
          info: {
            ...entry.info,
            digits: normalizedDigits,
            period:
              entry.type.toLowerCase() === "hotp" ? null : normalizedPeriod,
            counter:
              entry.type.toLowerCase() === "hotp" ? normalizedCounter : null,
          },
        }
      : entry;

    setDigitsDraft(String(normalizedDigits));
    setPeriodDraft(String(normalizedPeriod));
    setCounterDraft(String(normalizedCounter));
    setEntry(payloadEntry);

    setSaving(true);
    try {
      await upsertEntry(payloadEntry);
      onToast(
        "success",
        isEdit ? "条目已更新并加密保存" : "新条目已添加并加密保存"
      );
      onSaved();
      handleClose();
    } catch (err) {
      setErrorMsg(String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      ref={containerRef}
      className="fixed inset-0 z-40 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
    >
      <div className="w-full max-w-lg max-h-[90vh] rounded-xl border border-hairline bg-modal flex flex-col shadow-2xl overflow-hidden fk-modal-in">
        <div className="px-4 py-3 border-b border-hairline flex items-center justify-between shrink-0">
          <h3 className="text-sm font-semibold text-ink">
            {isEdit ? "编辑认证条目" : "新增认证条目"}
          </h3>
          <button
            type="button"
            onClick={handleClose}
            className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] transition-colors"
            aria-label="关闭条目弹窗"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-inkSub">
            正在读取条目信息…
          </div>
        ) : (
          <>
            <form
              id="fk-entry-form"
              onSubmit={handleSubmit}
              className="flex-1 min-h-0 p-4 overflow-y-auto space-y-3.5 text-xs"
            >
              {isEdit && remoteConflict && (
                <div className="rounded-lg border border-warn/40 bg-warn/10 p-3 space-y-2 text-[11px] text-warn">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="h-3.5 w-3.5 shrink-0 mt-0.5" />
                    <span>
                      {remoteConflict === "deleted"
                        ? "该条目已在局域网同步中被远端删除，继续保存将重新创建该条目。"
                        : "该条目刚刚已通过局域网同步更新，继续保存将覆盖远端最新版本。"}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pl-5">
                    {remoteConflict === "updated" ? (
                      <button
                        type="button"
                        onClick={() => {
                          setErrorMsg(null);
                          onDismissConflict?.();
                          setReloadSeq((v) => v + 1);
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-warn/40 bg-card hover:bg-cardHover px-2.5 py-1 font-medium text-ink transition-colors"
                      >
                        <RefreshCw className="h-3 w-3" />
                        <span>加载最新</span>
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={handleClose}
                        className="inline-flex items-center gap-1 rounded-md border border-warn/40 bg-card hover:bg-cardHover px-2.5 py-1 font-medium text-ink transition-colors"
                      >
                        <span>关闭窗口</span>
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => onDismissConflict?.()}
                      className="rounded-md border border-hairline bg-input hover:bg-cardHover px-2.5 py-1 text-inkSub hover:text-ink transition-colors"
                    >
                      忽略并保留当前编辑
                    </button>
                  </div>
                </div>
              )}

              {!isEdit && (
                <div className="rounded-lg border border-hairline bg-card p-3 space-y-2">
                  <label className="flex items-center gap-1.5 text-[11px] font-medium text-accent">
                    <Link2 className="h-3.5 w-3.5 text-accent" />
                    <span>粘贴 otpauth:// 链接快速导入</span>
                  </label>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={uriInput}
                      onChange={(e) => setUriInput(e.target.value)}
                      placeholder="otpauth://totp/GitHub:user?secret=..."
                      className="flex-1 rounded-md border border-hairline bg-input px-2.5 py-1.5 text-xs text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                    />
                    <button
                      type="button"
                      onClick={handleParseUri}
                      className="rounded-md border border-accent/40 bg-accent/15 hover:bg-accent/25 px-3 py-1.5 text-xs font-medium text-accent shrink-0 transition-colors"
                    >
                      解析回填
                    </button>
                  </div>
                </div>
              )}

              {!isStandardType && (
                <div className="rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-[11px] text-warn">
                  当前条目类型为 <code className="font-mono">{entry.type}</code>
                  （暂不支持修改核心参数，仅可编辑名称、备注与分组）。
                </div>
              )}

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-inkSub mb-1">发行商</label>
                  <input
                    type="text"
                    value={entry.issuer}
                    onChange={(e) =>
                      setEntry((p) => ({ ...p, issuer: e.target.value }))
                    }
                    placeholder="例如：GitHub / 阿里云"
                    className="w-full rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-inkSub mb-1">账号名</label>
                  <input
                    type="text"
                    value={entry.name}
                    onChange={(e) =>
                      setEntry((p) => ({ ...p, name: e.target.value }))
                    }
                    placeholder="例如：name@example.com"
                    className="w-full rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                  />
                </div>
              </div>

              {isStandardType && (
                <>
                  <div>
                    <label className="block text-inkSub mb-1.5">验证类型</label>
                    <SegmentedControl<"totp" | "hotp" | "steam">
                      fullWidth
                      value={
                        entry.type.toLowerCase() === "hotp"
                          ? "hotp"
                          : entry.type.toLowerCase() === "steam"
                          ? "steam"
                          : "totp"
                      }
                      options={[
                        { value: "totp", label: "时间码 (TOTP)" },
                        { value: "hotp", label: "计数码 (HOTP)" },
                        { value: "steam", label: "Steam" },
                      ]}
                      onChange={(nextType) => handleTypeChange(nextType)}
                    />
                  </div>

                  <div>
                    <label className="block text-inkSub mb-1">密钥</label>
                    <div className="relative">
                      <input
                        type={showSecret ? "text" : "password"}
                        value={entry.info.secret}
                        onChange={(e) =>
                          setEntry((p) => ({
                            ...p,
                            info: { ...p.info, secret: e.target.value },
                          }))
                        }
                        placeholder="输入服务方提供的密钥字符"
                        className="w-full font-mono rounded-lg border border-hairline bg-input pl-2.5 pr-8 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => setShowSecret((v) => !v)}
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-inkSub hover:text-ink"
                        title={showSecret ? "隐藏密钥" : "显示密钥"}
                      >
                        {showSecret ? (
                          <EyeOff className="h-3.5 w-3.5" />
                        ) : (
                          <Eye className="h-3.5 w-3.5" />
                        )}
                      </button>
                    </div>
                  </div>

                  <div className="rounded-lg border border-hairline bg-card/70">
                    <button
                      type="button"
                      onClick={() => setAdvancedOpen((v) => !v)}
                      className="w-full flex items-center justify-between gap-2 px-3 py-2 text-left text-[11px] hover:bg-line/[0.04] transition-colors rounded-lg"
                    >
                      <span className="font-medium text-inkSub flex items-center gap-1.5">
                        {advancedOpen ? (
                          <ChevronDown className="h-3.5 w-3.5 text-inkMuted" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-inkMuted" />
                        )}
                        <span>高级参数</span>
                      </span>
                      <span className="text-inkMuted tabular-nums truncate">
                        {entry.type.toLowerCase() === "hotp"
                          ? `${(entry.info.algo || "SHA1").toUpperCase()} · ${parseIntClamped(
                              digitsDraft,
                              1,
                              10,
                              6
                            )}位 · 计数 ${parseIntClamped(
                              counterDraft,
                              0,
                              Number.MAX_SAFE_INTEGER,
                              0
                            )}`
                          : `${(entry.info.algo || "SHA1").toUpperCase()} · ${
                              entry.type.toLowerCase() === "steam"
                                ? 5
                                : parseIntClamped(digitsDraft, 1, 10, 6)
                            }位 · ${parseIntClamped(
                              periodDraft,
                              1,
                              86400,
                              30
                            )}秒`}
                      </span>
                    </button>

                    <div
                      className="fk-collapse"
                      data-open={advancedOpen ? "true" : "false"}
                    >
                      <div className="fk-collapse-inner">
                        <div className="px-3 pb-3 pt-2 space-y-2.5 border-t border-hairline">
                          <div>
                            <label className="block text-[11px] text-inkSub mb-1">
                              哈希算法
                            </label>
                            <SegmentedControl<"SHA1" | "SHA256" | "SHA512">
                              fullWidth
                              disabled={entry.type.toLowerCase() === "steam"}
                              value={
                                entry.info.algo === "SHA256"
                                  ? "SHA256"
                                  : entry.info.algo === "SHA512"
                                  ? "SHA512"
                                  : "SHA1"
                              }
                              options={[
                                { value: "SHA1", label: "SHA1" },
                                { value: "SHA256", label: "SHA256" },
                                { value: "SHA512", label: "SHA512" },
                              ]}
                              onChange={(algo) =>
                                setEntry((p) => ({
                                  ...p,
                                  info: { ...p.info, algo },
                                }))
                              }
                            />
                          </div>

                          <div className="grid grid-cols-2 gap-2.5">
                            <div>
                              <label className="block text-[11px] text-inkSub mb-1">
                                位数
                              </label>
                              <input
                                type="text"
                                inputMode="numeric"
                                disabled={entry.type.toLowerCase() === "steam"}
                                value={digitsDraft}
                                onChange={(e) => {
                                  if (/^\d*$/.test(e.target.value)) {
                                    setDigitsDraft(e.target.value);
                                  }
                                }}
                                onBlur={() => {
                                  const v = parseIntClamped(
                                    digitsDraft,
                                    1,
                                    10,
                                    6
                                  );
                                  setDigitsDraft(String(v));
                                  setEntry((p) => ({
                                    ...p,
                                    info: { ...p.info, digits: v },
                                  }));
                                }}
                                className="w-full tabular-nums rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink disabled:opacity-50 focus:border-accent/60 focus:outline-none"
                              />
                            </div>

                            <div>
                              {entry.type.toLowerCase() === "hotp" ? (
                                <>
                                  <label className="block text-[11px] text-inkSub mb-1">
                                    计数器
                                  </label>
                                  <input
                                    type="text"
                                    inputMode="numeric"
                                    value={counterDraft}
                                    onChange={(e) => {
                                      if (/^\d*$/.test(e.target.value)) {
                                        setCounterDraft(e.target.value);
                                      }
                                    }}
                                    onBlur={() => {
                                      const v = parseIntClamped(
                                        counterDraft,
                                        0,
                                        Number.MAX_SAFE_INTEGER,
                                        0
                                      );
                                      setCounterDraft(String(v));
                                      setEntry((p) => ({
                                        ...p,
                                        info: { ...p.info, counter: v },
                                      }));
                                    }}
                                    className="w-full tabular-nums rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink focus:border-accent/60 focus:outline-none"
                                  />
                                </>
                              ) : (
                                <>
                                  <label className="block text-[11px] text-inkSub mb-1">
                                    周期 (秒)
                                  </label>
                                  <input
                                    type="text"
                                    inputMode="numeric"
                                    value={periodDraft}
                                    onChange={(e) => {
                                      if (/^\d*$/.test(e.target.value)) {
                                        setPeriodDraft(e.target.value);
                                      }
                                    }}
                                    onBlur={() => {
                                      const v = parseIntClamped(
                                        periodDraft,
                                        1,
                                        86400,
                                        30
                                      );
                                      setPeriodDraft(String(v));
                                      setEntry((p) => ({
                                        ...p,
                                        info: { ...p.info, period: v },
                                      }));
                                    }}
                                    className="w-full tabular-nums rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink focus:border-accent/60 focus:outline-none"
                                  />
                                </>
                              )}
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  </div>
                </>
              )}

              <div>
                <label className="block text-inkSub mb-1">备注</label>
                <textarea
                  rows={2}
                  value={entry.note}
                  onChange={(e) =>
                    setEntry((p) => ({ ...p, note: e.target.value }))
                  }
                  placeholder="可选备注或恢复提示"
                  className="w-full rounded-lg border border-hairline bg-input px-2.5 py-1.5 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none resize-none"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1.5">
                  <label className="text-inkSub">所属分组</label>
                  <button
                    type="button"
                    onClick={() =>
                      setEntry((p) => ({ ...p, favorite: !p.favorite }))
                    }
                    className={`flex items-center gap-1 rounded-md px-2 py-0.5 border text-[11px] transition-colors ${
                      entry.favorite
                        ? "border-warn/40 bg-warn/15 text-warn"
                        : "border-line/15 bg-input text-inkSub hover:text-ink"
                    }`}
                  >
                    <Star
                      className={`h-3 w-3 ${
                        entry.favorite ? "fill-warn text-warn" : ""
                      }`}
                    />
                    <span>{entry.favorite ? "已收藏" : "设为收藏"}</span>
                  </button>
                </div>

                <div className="rounded-lg border border-line/10 bg-input p-1.5 max-h-28 overflow-y-auto space-y-1">
                  {folderOptions.length === 0 ? (
                    <p className="text-[11px] text-inkMuted px-1.5 py-1">
                      暂无分组，可在下方快速新建
                    </p>
                  ) : (
                    folderOptions.map((opt) => {
                      const checked = opt.groupUuids.some((gid) =>
                        entry.groups.includes(gid)
                      );
                      return (
                        <button
                          key={opt.fullPath}
                          type="button"
                          disabled={opt.groupUuids.length === 0}
                          onClick={() => toggleGroupOption(opt.groupUuids)}
                          className="w-full flex items-center gap-2 px-2 py-1 rounded-md hover:bg-line/[0.06] text-left transition-colors"
                        >
                          <span
                            className={`h-4 w-4 rounded border flex items-center justify-center shrink-0 transition-colors ${
                              checked
                                ? "bg-accent border-accent text-white"
                                : "bg-modal border-line/20"
                            }`}
                          >
                            {checked && <Check className="h-3 w-3" />}
                          </span>
                          <span className="text-ink truncate">
                            {opt.fullPath}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>

                <div className="mt-2 flex gap-2">
                  <input
                    type="text"
                    value={newFolderInput}
                    onChange={(e) => setNewFolderInput(e.target.value)}
                    placeholder="快速新建分组路径（例如：工作/云平台）"
                    className="flex-1 rounded-lg border border-line/15 bg-input px-2.5 py-1 text-[11px] text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={handleQuickCreateFolder}
                    className="flex items-center gap-1 rounded-lg border border-line/15 bg-card hover:bg-cardHover px-2.5 py-1 text-[11px] text-ink"
                  >
                    <FolderPlus className="h-3 w-3 text-accent" />
                    <span>创建</span>
                  </button>
                </div>
              </div>

              {errorMsg && (
                <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-danger">
                  {errorMsg}
                </div>
              )}
            </form>

            {/* Sticky bottom action bar */}
            <div className="px-4 py-3 border-t border-hairline bg-sidebar flex justify-end gap-2 shrink-0 text-xs">
              <button
                type="button"
                onClick={handleClose}
                className="rounded-lg border border-line/15 bg-card hover:bg-cardHover px-4 py-1.5 text-inkSub hover:text-ink transition-colors"
              >
                取消
              </button>
              <button
                type="submit"
                form="fk-entry-form"
                disabled={saving}
                className="rounded-lg bg-accent hover:bg-accent/90 disabled:opacity-50 px-4 py-1.5 font-medium text-white active:scale-[0.97] transition-all duration-150"
              >
                {saving ? "保存中..." : "保存条目"}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
