import { AlertCircle, CheckCircle2, X } from "lucide-react";
import type { ToastMessage } from "../types";

interface ToastStackProps {
  toasts: ToastMessage[];
  onDismiss: (id: number) => void;
  onPause?: (id: number) => void;
  onResume?: (id: number) => void;
}

export function ToastStack({
  toasts,
  onDismiss,
  onPause,
  onResume,
}: ToastStackProps) {
  if (toasts.length === 0) {
    return null;
  }

  return (
    <div className="fixed top-3 left-1/2 -translate-x-1/2 z-50 pointer-events-none flex flex-col items-center">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          onMouseEnter={() => onPause?.(toast.id)}
          onMouseLeave={() => onResume?.(toast.id)}
          className={`pointer-events-auto h-[34px] max-w-[min(90vw,480px)] rounded-full border border-hairline bg-elevated/95 backdrop-blur-md shadow-lg px-3.5 text-xs text-ink flex items-center gap-2 select-none ${
            toast.exiting ? "fk-toast-out" : "fk-toast-in"
          }`}
        >
          {toast.kind === "success" ? (
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
          ) : toast.kind === "error" ? (
            <AlertCircle className="h-3.5 w-3.5 shrink-0 text-danger" />
          ) : (
            <span className="inline-flex h-3.5 w-3.5 shrink-0 items-center justify-center">
              <span className="h-2 w-2 rounded-full bg-accent" />
            </span>
          )}
          <span className="truncate leading-none">{toast.text}</span>
          <button
            type="button"
            onClick={() => onDismiss(toast.id)}
            className="text-inkMuted hover:text-ink transition-colors shrink-0 ml-0.5"
            aria-label="关闭提示"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
