import { useState } from "react";
import { X } from "lucide-react";

export type FolderDialogState =
  | { kind: "create"; parentPath: string | null }
  | { kind: "rename"; oldPrefix: string }
  | { kind: "delete"; prefix: string }
  | { kind: "delete-entry"; uuid: string; label: string };

interface FolderActionModalProps {
  dialog: FolderDialogState;
  onClose: () => void;
  onConfirmCreate: (fullPath: string) => Promise<void>;
  onConfirmRename: (oldPrefix: string, newPrefix: string) => Promise<void>;
  onConfirmDeleteFolder: (prefix: string) => Promise<void>;
  onConfirmDeleteEntry: (uuid: string) => Promise<void>;
}

export function FolderActionModal({
  dialog,
  onClose,
  onConfirmCreate,
  onConfirmRename,
  onConfirmDeleteFolder,
  onConfirmDeleteEntry,
}: FolderActionModalProps) {
  const initialValue =
    dialog.kind === "create"
      ? dialog.parentPath
        ? `${dialog.parentPath}/`
        : ""
      : dialog.kind === "rename"
      ? dialog.oldPrefix
      : "";

  const [inputVal, setInputVal] = useState(initialValue);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    setBusy(true);
    try {
      if (dialog.kind === "create") {
        await onConfirmCreate(inputVal);
      } else if (dialog.kind === "rename") {
        await onConfirmRename(dialog.oldPrefix, inputVal);
      } else if (dialog.kind === "delete") {
        await onConfirmDeleteFolder(dialog.prefix);
      } else {
        await onConfirmDeleteEntry(dialog.uuid);
      }
      onClose();
    } catch (error) {
      setErr(String(error));
    } finally {
      setBusy(false);
    }
  }

  const title =
    dialog.kind === "create"
      ? "新建目录分组"
      : dialog.kind === "rename"
      ? "重命名分组（含子目录）"
      : dialog.kind === "delete"
      ? "删除分组标签"
      : "删除认证条目";

  return (
    <div
      onClick={() => {
        if (!busy) {
          onClose();
        }
      }}
      className="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-sm rounded-xl border border-hairline bg-modal shadow-2xl overflow-hidden fk-modal-in"
      >
        <div className="px-4 py-3 border-b border-hairline flex items-center justify-between">
          <h3 className="text-sm font-semibold text-ink">{title}</h3>
          <button
            type="button"
            disabled={busy}
            onClick={onClose}
            className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] disabled:opacity-45 transition-colors"
            aria-label="关闭确认弹窗"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-4 space-y-3 text-xs">
          {(dialog.kind === "create" || dialog.kind === "rename") && (
            <div>
              <label className="block text-inkSub mb-1.5">
                分组路径（使用 / 分隔多级目录）
              </label>
              <input
                type="text"
                autoFocus
                value={inputVal}
                onChange={(e) => setInputVal(e.target.value)}
                placeholder="例如：工作/云服务/生产环境"
                className="w-full rounded-lg border border-hairline bg-input px-3 py-2 text-ink placeholder-inkMuted focus:border-accent/60 focus:outline-none"
              />
            </div>
          )}

          {dialog.kind === "delete" && (
            <div className="rounded-lg border border-warn/35 bg-warn/10 p-3 text-warn leading-relaxed">
              确认删除分组{" "}
              <strong className="font-semibold break-all">
                {dialog.prefix}
              </strong>{" "}
              及其所有子目录标签？
              <br />
              <span className="text-[11px] opacity-85">
                注：仅移除分组标签，组内的全部密钥与动态码条目将被安全保留。
              </span>
            </div>
          )}

          {dialog.kind === "delete-entry" && (
            <div className="rounded-lg border border-danger/35 bg-danger/10 p-3 text-danger leading-relaxed">
              确认永久删除条目{" "}
              <strong className="font-semibold break-all">
                {dialog.label}
              </strong>
              ？
              <br />
              <span className="text-[11px] opacity-85">
                删除前会自动在本地保留一份备份。
              </span>
            </div>
          )}

          {err && (
            <div className="rounded-lg border border-danger/35 bg-danger/10 px-3 py-2 text-danger">
              {err}
            </div>
          )}

          <div className="pt-1 flex justify-end gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={onClose}
              className="rounded-lg border border-hairline bg-card hover:bg-cardHover disabled:opacity-50 px-3.5 py-1.5 text-inkSub hover:text-ink transition-colors"
            >
              取消
            </button>
            <button
              type="submit"
              disabled={busy}
              className={`rounded-lg px-3.5 py-1.5 font-medium text-white disabled:opacity-50 active:scale-[0.97] transition-all duration-150 ${
                dialog.kind === "delete" || dialog.kind === "delete-entry"
                  ? "bg-danger hover:bg-danger/90"
                  : "bg-accent hover:bg-accent/90"
              }`}
            >
              {busy ? "处理中..." : "确认"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
