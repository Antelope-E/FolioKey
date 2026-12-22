import React from "react";
import { AlertTriangle, Lock, RefreshCw, X } from "lucide-react";
import { lockVault } from "../api";

interface ErrorBoundaryProps {
  mode: "root" | "local";
  title?: string;
  resetKey?: string | number | boolean;
  onClose?: () => void;
  onReset?: () => void;
  children: React.ReactNode;
}

interface ErrorBoundaryState {
  hasError: boolean;
  errorName: string;
  locking: boolean;
  lockMessage: string | null;
}

function safeErrorName(error: unknown): string {
  if (error instanceof Error && typeof error.name === "string" && error.name.trim()) {
    return error.name.trim().slice(0, 64);
  }
  return "UnexpectedError";
}

export class ErrorBoundary extends React.Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  state: ErrorBoundaryState = {
    hasError: false,
    errorName: "",
    locking: false,
    lockMessage: null,
  };

  static getDerivedStateFromError(error: unknown): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      errorName: safeErrorName(error),
      lockMessage: null,
    };
  }

  componentDidCatch(error: Error): void {
    console.error("[FolioKey ErrorBoundary]", safeErrorName(error));
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({
        hasError: false,
        errorName: "",
        locking: false,
        lockMessage: null,
      });
    }
  }

  private handleReset = (): void => {
    this.setState({
      hasError: false,
      errorName: "",
      locking: false,
      lockMessage: null,
    });
    this.props.onReset?.();
  };

  private handleClose = (): void => {
    this.setState({
      hasError: false,
      errorName: "",
      locking: false,
      lockMessage: null,
    });
    this.props.onClose?.();
  };

  private handleSafeLock = async (): Promise<void> => {
    if (this.state.locking) {
      return;
    }
    this.setState({ locking: true, lockMessage: null });
    try {
      await lockVault();
      this.setState({
        locking: false,
        lockMessage: "保险库已安全锁定，可点击「重新加载界面」恢复。",
      });
    } catch {
      this.setState({
        locking: false,
        lockMessage: "锁定请求未完成，请尝试重新加载界面或关闭重启应用。",
      });
    }
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const { mode, title, onClose } = this.props;
    const { errorName, locking, lockMessage } = this.state;

    if (mode === "root") {
      return (
        <div className="h-screen w-screen bg-canvas text-ink flex items-center justify-center p-6">
          <div className="w-full max-w-md rounded-xl border border-hairline bg-modal p-6 shadow-2xl space-y-4">
            <div className="flex items-start gap-3">
              <div className="h-9 w-9 rounded-lg bg-danger/15 border border-danger/30 flex items-center justify-center shrink-0">
                <AlertTriangle className="h-4 w-4 text-danger" />
              </div>
              <div className="min-w-0">
                <h1 className="text-sm font-semibold text-ink">
                  界面渲染遇到异常
                </h1>
                <p className="text-xs text-inkSub mt-1 leading-relaxed">
                  本地保险库数据不受影响。异常标识：
                  <code className="ml-1 font-mono text-[11px] text-ink">
                    {errorName || "UnexpectedError"}
                  </code>
                </p>
              </div>
            </div>

            {lockMessage && (
              <div className="rounded-lg border border-hairline bg-card px-3 py-2 text-xs text-inkSub">
                {lockMessage}
              </div>
            )}

            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => window.location.reload()}
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 px-3 py-2 text-xs font-medium text-white transition-colors"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>重新加载界面</span>
              </button>
              <button
                type="button"
                disabled={locking}
                onClick={() => void this.handleSafeLock()}
                className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-danger/35 bg-danger/10 hover:bg-danger/15 disabled:opacity-50 px-3 py-2 text-xs font-medium text-danger transition-colors"
              >
                <Lock className="h-3.5 w-3.5" />
                <span>{locking ? "正在锁定…" : "安全锁定保险库"}</span>
              </button>
            </div>
          </div>
        </div>
      );
    }

    if (onClose) {
      return (
        <div
          onClick={this.handleClose}
          className="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="w-full max-w-sm rounded-xl border border-hairline bg-modal shadow-2xl overflow-hidden fk-modal-in"
          >
            <div className="px-4 py-3 border-b border-hairline flex items-center justify-between">
              <h3 className="text-sm font-semibold text-ink truncate">
                {title ? `${title} · 加载异常` : "窗口加载异常"}
              </h3>
              <button
                type="button"
                onClick={this.handleClose}
                className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] transition-colors"
                aria-label="关闭异常窗口"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-4 space-y-3 text-xs">
              <div className="flex items-start gap-2 rounded-lg border border-danger/30 bg-danger/10 px-3 py-2 text-danger">
                <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                <span>
                  该窗口出现渲染异常（{errorName || "UnexpectedError"}
                  ），已隔离保护主界面。
                </span>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={this.handleReset}
                  className="rounded-lg border border-hairline bg-card hover:bg-cardHover px-3.5 py-1.5 text-inkSub hover:text-ink transition-colors"
                >
                  重试
                </button>
                <button
                  type="button"
                  onClick={this.handleClose}
                  className="rounded-lg bg-accent hover:bg-accent/90 px-3.5 py-1.5 font-medium text-white transition-colors"
                >
                  关闭窗口
                </button>
              </div>
            </div>
          </div>
        </div>
      );
    }

    return (
      <div className="h-full min-h-[220px] flex items-center justify-center p-6">
        <div className="max-w-sm w-full rounded-xl border border-hairline bg-card p-5 text-center space-y-3">
          <div className="mx-auto h-9 w-9 rounded-lg bg-danger/15 border border-danger/30 flex items-center justify-center">
            <AlertTriangle className="h-4 w-4 text-danger" />
          </div>
          <div className="text-xs font-semibold text-ink">
            {title ? `${title}渲染异常` : "视图渲染异常"}
          </div>
          <div className="text-[11px] text-inkSub">
            异常标识：
            <code className="font-mono">{errorName || "UnexpectedError"}</code>
          </div>
          <button
            type="button"
            onClick={this.handleReset}
            className="inline-flex items-center gap-1.5 rounded-lg bg-accent hover:bg-accent/90 px-3.5 py-1.5 text-xs font-medium text-white transition-colors"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            <span>重新渲染</span>
          </button>
        </div>
      </div>
    );
  }
}
