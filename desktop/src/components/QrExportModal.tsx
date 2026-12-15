import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import { QrCode, ShieldAlert, X } from "lucide-react";
import { exportEntryQrMatrix } from "../api";
import type { EntrySummary } from "../types";

interface QrExportModalProps {
  entry: EntrySummary;
  onClose: () => void;
}

const CANVAS_CSS_SIZE = 220;
const QUIET_ZONE_MODULES = 4;

function wipeCanvas(canvas: HTMLCanvasElement | null) {
  if (!canvas) {
    return;
  }
  const ctx = canvas.getContext("2d");
  if (ctx && canvas.width > 0 && canvas.height > 0) {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
  }
  canvas.width = 0;
  canvas.height = 0;
}

export function QrExportModal({ entry, onClose }: QrExportModalProps) {
  const [status, setStatus] = useState<"loading" | "ready" | "error">(
    "loading"
  );
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);

  const wipeAndClose = useCallback(() => {
    wipeCanvas(canvasRef.current);
    onClose();
  }, [onClose]);

  // Draw immediately on fetch using an always-mounted <canvas> and wipe matrix bytes synchronously.
  // Safe under React.StrictMode double-invocation because `cancelled` cleanly discards stale runs
  // and the live run re-assigns `canvas.width`/`height` synchronously inside the same block.
  useEffect(() => {
    let cancelled = false;
    setStatus("loading");
    setErrorMsg(null);

    exportEntryQrMatrix(entry.uuid)
      .then((res) => {
        try {
          const canvas = canvasRef.current;
          if (cancelled || !canvas || res.size <= 0) {
            return;
          }

          const totalModules = res.size + QUIET_ZONE_MODULES * 2;
          const dpr = Math.max(1, Math.ceil(window.devicePixelRatio || 1));
          const pixelScale = Math.max(
            1,
            Math.floor((CANVAS_CSS_SIZE * dpr) / totalModules)
          );
          const backingSize = totalModules * pixelScale;

          canvas.width = backingSize;
          canvas.height = backingSize;

          const ctx = canvas.getContext("2d");
          if (!ctx) {
            setErrorMsg("无法初始化二维码画布上下文");
            setStatus("error");
            return;
          }

          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, backingSize, backingSize);

          ctx.fillStyle = "#000000";
          for (let y = 0; y < res.size; y++) {
            for (let x = 0; x < res.size; x++) {
              if (res.modules[y * res.size + x] === 1) {
                ctx.fillRect(
                  (x + QUIET_ZONE_MODULES) * pixelScale,
                  (y + QUIET_ZONE_MODULES) * pixelScale,
                  pixelScale,
                  pixelScale
                );
              }
            }
          }

          setStatus("ready");
        } finally {
          res.modules.fill(0);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setErrorMsg(String(err));
          setStatus("error");
        }
      });

    return () => {
      cancelled = true;
    };
  }, [entry.uuid]);

  // Only wipe the physical canvas on real unmount (`Esc`, close, or `vault-locked`).
  useLayoutEffect(() => {
    const canvas = canvasRef.current;
    return () => {
      wipeCanvas(canvas);
    };
  }, []);

  return (
    <div
      onClick={wipeAndClose}
      className="fixed inset-0 z-50 bg-black/55 backdrop-blur-[2px] flex items-center justify-center p-4 fk-backdrop-in"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-sm rounded-xl border border-hairline bg-modal shadow-2xl overflow-hidden fk-modal-in"
      >
        <div className="px-4 py-3 border-b border-hairline flex items-center justify-between">
          <div className="flex items-center gap-2 min-w-0">
            <QrCode className="h-4 w-4 text-accent shrink-0" />
            <h3 className="text-sm font-semibold text-ink truncate">
              离线迁移二维码
            </h3>
          </div>
          <button
            type="button"
            onClick={wipeAndClose}
            className="p-1 rounded-md text-inkSub hover:text-ink hover:bg-line/[0.06] transition-colors"
            aria-label="关闭二维码弹窗"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="p-5 flex flex-col items-center text-center space-y-3.5">
          <div className="min-w-0 w-full">
            <div className="text-xs font-semibold text-ink truncate">
              {entry.issuer || entry.name || "未命名账号"}
            </div>
            <div className="text-[11px] text-inkSub truncate mt-0.5">
              {entry.name || "—"}
            </div>
          </div>

          <div className="relative rounded-xl border border-hairline bg-white p-2 shadow-inner">
            <canvas
              ref={canvasRef}
              style={{ width: CANVAS_CSS_SIZE, height: CANVAS_CSS_SIZE }}
              className={`block rounded-md ${
                status === "ready" ? "opacity-100" : "opacity-0"
              }`}
            />

            {status === "loading" && (
              <div className="absolute inset-0 rounded-xl bg-input flex items-center justify-center text-xs text-inkSub">
                正在生成二维码…
              </div>
            )}

            {status === "error" && (
              <div className="absolute inset-0 rounded-xl bg-modal p-3 flex items-center justify-center">
                <div className="w-full rounded-lg border border-danger/35 bg-danger/10 p-3 text-xs text-danger">
                  {errorMsg || "二维码生成失败"}
                </div>
              </div>
            )}
          </div>

          <div className="w-full flex items-start gap-2 rounded-lg border border-warn/30 bg-warn/10 px-3 py-2 text-left text-[11px] text-warn">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5 text-warn" />
            <span>
              二维码包含完整明文密钥，请勿在公共屏幕或共享画面中展示，关闭窗口即立即销毁画布缓存。
            </span>
          </div>

          <button
            type="button"
            onClick={wipeAndClose}
            className="w-full rounded-lg border border-hairline bg-card hover:bg-cardHover py-2 text-xs font-medium text-ink transition-colors"
          >
            关闭
          </button>
        </div>
      </div>
    </div>
  );
}
