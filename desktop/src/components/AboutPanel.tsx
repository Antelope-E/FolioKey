import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  ExternalLink,
  FolderOpen,
  Loader2,
  RefreshCw,
  Trash2,
} from "lucide-react";
import {
  clearCrashLog,
  getCrashLogStatus,
  openAllowedUrl,
  openCrashLogDir,
} from "../api";
import {
  APP_VERSION,
  REPO_URL,
  type AppSettings,
  type CrashLogStatusDto,
  type UpdateCheckResultDto,
  type UpdateSettingsPayload,
} from "../types";
import { BrandLogo } from "./ui/BrandLogo";
import { ToggleSwitch } from "./ui/ToggleSwitch";

interface AboutPanelProps {
  settings: AppSettings;
  updateInfo: UpdateCheckResultDto | null;
  checkingUpdate: boolean;
  updateError: string | null;
  onCheckUpdates: () => Promise<void>;
  onPatchSettings: (partial: UpdateSettingsPayload) => void;
  onToast: (kind: "success" | "error" | "info", text: string) => void;
}

function formatByteSize(bytes: number): string {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }
  if (bytes >= 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return "< 1 KB";
}

function formatPublishedDate(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  const datePart = raw.slice(0, 10);
  if (/^\d{4}-\d{2}-\d{2}$/.test(datePart)) {
    return datePart;
  }
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  const y = parsed.getFullYear();
  const m = String(parsed.getMonth() + 1).padStart(2, "0");
  const d = String(parsed.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

export function AboutPanel({
  settings,
  updateInfo,
  checkingUpdate,
  updateError,
  onCheckUpdates,
  onPatchSettings,
  onToast,
}: AboutPanelProps) {
  const [copiedRepo, setCopiedRepo] = useState(false);
  const [copiedSha, setCopiedSha] = useState(false);
  const [crashStatus, setCrashStatus] = useState<CrashLogStatusDto | null>(null);
  const [clearingLog, setClearingLog] = useState(false);

  useEffect(() => {
    let active = true;
    void getCrashLogStatus()
      .then((res) => {
        if (active) {
          setCrashStatus(res);
        }
      })
      .catch(() => {
        if (active) {
          setCrashStatus({ exists: false, size_bytes: 0 });
        }
      });
    return () => {
      active = false;
    };
  }, []);

  async function handleOpenUrl(url: string) {
    try {
      await openAllowedUrl(url);
    } catch (err) {
      onToast("error", String(err));
    }
  }

  async function handleCopyText(
    text: string,
    kind: "repo" | "sha"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      if (kind === "repo") {
        setCopiedRepo(true);
        window.setTimeout(() => setCopiedRepo(false), 1500);
      } else {
        setCopiedSha(true);
        window.setTimeout(() => setCopiedSha(false), 1500);
      }
    } catch {
      onToast("info", kind === "repo" ? REPO_URL : text);
    }
  }

  async function handleOpenCrashDir() {
    try {
      await openCrashLogDir();
    } catch (err) {
      onToast("error", String(err));
    }
  }

  async function handleClearCrashLog() {
    setClearingLog(true);
    try {
      const next = await clearCrashLog();
      setCrashStatus(next);
      onToast("success", "已清空崩溃日志");
    } catch (err) {
      onToast("error", String(err));
    } finally {
      setClearingLog(false);
    }
  }

  const publishedDate = updateInfo?.has_update
    ? formatPublishedDate(updateInfo.published_at)
    : null;
  const downloadTarget = updateInfo
    ? updateInfo.download_url ?? updateInfo.release_url
    : REPO_URL;

  return (
    <div className="space-y-3">
      {/* 1. Product & repository card */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-2.5">
        <div className="flex items-center gap-2.5">
          <BrandLogo className="h-7 w-7 shrink-0" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-sm font-semibold text-ink">FolioKey</span>
              <span className="rounded bg-line/[0.08] px-1.5 py-0.5 font-mono text-[10px] text-inkSub tabular-nums">
                v{APP_VERSION}
              </span>
              <span className="rounded border border-hairline px-1.5 py-0.5 font-mono text-[10px] text-inkMuted">
                GPL-3.0-only
              </span>
            </div>
            <div className="text-[11px] text-inkMuted mt-0.5">
              离线优先双因素验证器
            </div>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 rounded-md border border-hairline bg-elevated/60 px-2.5 py-1.5">
          <button
            type="button"
            onClick={() => void handleOpenUrl(REPO_URL)}
            className="inline-flex items-center gap-1.5 text-[11px] text-accent hover:underline min-w-0 truncate"
            title={REPO_URL}
          >
            <span className="truncate font-mono">
              github.com/Antelope-E/FolioKey
            </span>
            <ExternalLink className="h-3 w-3 shrink-0" />
          </button>
          <button
            type="button"
            onClick={() => void handleCopyText(REPO_URL, "repo")}
            title="复制仓库地址"
            className="flex items-center gap-1 rounded border border-hairline bg-card hover:bg-cardHover px-2 py-0.5 text-[11px] text-ink shrink-0"
          >
            {copiedRepo ? (
              <>
                <Check className="h-3 w-3 text-success" />
                <span>已复制</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>复制</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* 2. Version update check card */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div className="min-w-0">
            <div className="text-ink font-medium">版本更新</div>
            <div className="text-[11px] text-inkMuted mt-0.5">
              来源：GitHub Releases
            </div>
          </div>
          <button
            type="button"
            disabled={checkingUpdate}
            onClick={() => void onCheckUpdates()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-hairline bg-elevated hover:bg-cardHover disabled:opacity-60 px-3 py-1.5 text-[11px] font-medium text-ink transition-colors shrink-0"
          >
            {checkingUpdate ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin text-accent" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5 text-accent" />
            )}
            <span>{checkingUpdate ? "检查中..." : "检查更新"}</span>
          </button>
        </div>

        {updateError && (
          <div className="rounded-md border border-danger/35 bg-danger/10 px-2.5 py-2 text-[11px] text-danger break-words">
            {updateError}
          </div>
        )}

        {updateInfo && !updateInfo.has_update && !updateError && (
          <div className="rounded-md border border-success/30 bg-success/10 px-2.5 py-1.5 text-[11px] text-success">
            当前已是最新版本 (v{updateInfo.current_version})
          </div>
        )}

        {updateInfo?.has_update && (
          <div className="rounded-md border border-accent/35 bg-accent/[0.06] p-3 space-y-2.5">
            <div className="flex items-center justify-between gap-2 flex-wrap">
              <div className="text-xs font-semibold text-accent tabular-nums">
                发现新版本 v{updateInfo.latest_version}
              </div>
              {publishedDate && (
                <div className="text-[10px] text-inkMuted tabular-nums">
                  {publishedDate}
                </div>
              )}
            </div>

            {updateInfo.notes_plain.trim() && (
              <div className="max-h-40 overflow-y-auto whitespace-pre-wrap break-words rounded-md border border-hairline bg-card px-2.5 py-2 text-[11px] leading-relaxed text-inkSub">
                {updateInfo.notes_plain}
              </div>
            )}

            <div className="space-y-1 text-[11px] text-inkSub">
              {updateInfo.asset_size_bytes != null && (
                <div>
                  文件大小：
                  <span className="font-mono text-ink tabular-nums">
                    {formatByteSize(updateInfo.asset_size_bytes)}
                  </span>
                </div>
              )}

              {updateInfo.asset_sha256 ? (
                <div className="space-y-1">
                  <div className="text-inkMuted">SHA-256</div>
                  <div className="flex items-center gap-1.5 rounded border border-hairline bg-card px-2 py-1">
                    <code className="font-mono text-[10px] text-inkSub break-all flex-1">
                      {updateInfo.asset_sha256}
                    </code>
                    <button
                      type="button"
                      onClick={() =>
                        void handleCopyText(updateInfo.asset_sha256 ?? "", "sha")
                      }
                      title="复制 SHA-256"
                      className="p-1 rounded hover:bg-line/[0.08] text-inkSub hover:text-ink shrink-0"
                    >
                      {copiedSha ? (
                        <Check className="h-3 w-3 text-success" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  type="button"
                  onClick={() =>
                    void handleOpenUrl(
                      updateInfo.checksums_url ?? updateInfo.release_url
                    )
                  }
                  className="text-accent hover:underline"
                >
                  查看 SHA256SUMS.txt
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleOpenUrl(downloadTarget)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 px-3 py-1.5 text-[11px] font-medium text-white transition-colors"
              >
                <span>前往 GitHub 下载</span>
                <ExternalLink className="h-3 w-3" />
              </button>
              {downloadTarget !== updateInfo.release_url && (
                <button
                  type="button"
                  onClick={() => void handleOpenUrl(updateInfo.release_url)}
                  className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-card hover:bg-cardHover px-2.5 py-1.5 text-[11px] text-inkSub hover:text-ink transition-colors"
                >
                  <span>查看发布页</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>

      {/* 3. Auto check toggle card */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 flex items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="text-ink font-medium">启动时自动检查更新</div>
          <div className="text-[11px] text-inkMuted mt-0.5 leading-relaxed">
            每天最多检查一次
          </div>
        </div>
        <ToggleSwitch
          checked={settings.auto_check_updates}
          onChange={(auto_check_updates) =>
            onPatchSettings({ auto_check_updates })
          }
          label="启动时自动检查更新"
        />
      </div>

      {/* 4. Crash log card */}
      <div className="rounded-lg border border-hairline bg-card p-3.5 space-y-2.5">
        <div className="flex items-center justify-between gap-2">
          <div>
            <div className="text-ink font-medium">崩溃日志</div>
            <div className="text-[11px] text-inkMuted mt-0.5 tabular-nums">
              查看或清除异常记录 ·{" "}
              {crashStatus?.exists
                ? `已记录 (${formatByteSize(crashStatus.size_bytes)})`
                : "无记录"}
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => void handleOpenCrashDir()}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-elevated hover:bg-cardHover px-2.5 py-1.5 text-[11px] text-ink transition-colors"
            >
              <FolderOpen className="h-3.5 w-3.5 text-accent" />
              <span>打开目录</span>
            </button>
            <button
              type="button"
              disabled={clearingLog || !crashStatus?.exists}
              onClick={() => void handleClearCrashLog()}
              className="inline-flex items-center gap-1 rounded-lg border border-hairline bg-elevated hover:bg-danger/10 hover:text-danger hover:border-danger/30 disabled:opacity-45 disabled:hover:bg-elevated disabled:hover:text-ink disabled:hover:border-hairline px-2.5 py-1.5 text-[11px] text-ink transition-colors"
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>清空</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
