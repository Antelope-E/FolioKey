import { useEffect, useState } from "react";
import { Keyboard, X } from "lucide-react";

interface ShortcutRecorderProps {
  value: string;
  onChange: (nextShortcut: string) => void;
  onRecordingChange?: (recording: boolean) => void;
}

const MODIFIER_KEYS = new Set([
  "Control",
  "Shift",
  "Alt",
  "Meta",
  "AltGraph",
  "OS",
]);

function normalizePrimaryKey(e: KeyboardEvent): string | null {
  if (MODIFIER_KEYS.has(e.key)) {
    return null;
  }

  const code = e.code;
  if (/^Key([A-Z])$/.test(code)) {
    return code.slice(3);
  }
  if (/^Digit([0-9])$/.test(code)) {
    return code.slice(5);
  }
  if (/^F([1-9]|1[0-9]|2[0-4])$/.test(code)) {
    return code;
  }
  if (code === "Space") {
    return "Space";
  }

  const codeMap: Record<string, string> = {
    Minus: "-",
    Equal: "=",
    BracketLeft: "[",
    BracketRight: "]",
    Backslash: "\\",
    Semicolon: ";",
    Quote: "'",
    Comma: ",",
    Period: ".",
    Slash: "/",
    Backquote: "`",
    ArrowUp: "Up",
    ArrowDown: "Down",
    ArrowLeft: "Left",
    ArrowRight: "Right",
    Home: "Home",
    End: "End",
    PageUp: "PageUp",
    PageDown: "PageDown",
    Insert: "Insert",
    Delete: "Delete",
    Backspace: "Backspace",
    Enter: "Enter",
    Tab: "Tab",
  };
  if (code in codeMap) {
    return codeMap[code];
  }

  if (e.key.length === 1 && !/\s/.test(e.key)) {
    return e.key.toUpperCase();
  }
  return null;
}

export function ShortcutRecorder({
  value,
  onChange,
  onRecordingChange,
}: ShortcutRecorderProps) {
  const [recording, setRecording] = useState(false);
  const [hint, setHint] = useState<string | null>(null);

  useEffect(() => {
    onRecordingChange?.(recording);
  }, [recording, onRecordingChange]);

  useEffect(() => {
    return () => {
      onRecordingChange?.(false);
    };
  }, [onRecordingChange]);

  useEffect(() => {
    if (!recording) {
      return;
    }

    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) {
        return;
      }
      e.preventDefault();
      e.stopPropagation();

      if (e.key === "Escape") {
        setHint(null);
        setRecording(false);
        return;
      }

      if (MODIFIER_KEYS.has(e.key)) {
        return;
      }

      const primary = normalizePrimaryKey(e);
      if (!primary) {
        setHint("不支持该按键，请尝试字母 / 数字 / F1–F12");
        return;
      }

      const parts: string[] = [];
      if (e.ctrlKey) {
        parts.push("Ctrl");
      }
      if (e.altKey) {
        parts.push("Alt");
      }
      if (e.shiftKey) {
        parts.push("Shift");
      }
      if (e.metaKey) {
        parts.push("Super");
      }

      if (parts.length === 0) {
        setHint("请至少按住 Ctrl / Alt / Shift 等修饰键组合");
        return;
      }

      parts.push(primary);
      const combo = parts.join("+");
      setHint(null);
      setRecording(false);
      onChange(combo);
    };

    window.addEventListener("keydown", handleKeyDown, true);
    return () => {
      window.removeEventListener("keydown", handleKeyDown, true);
    };
  }, [recording, onChange]);

  return (
    <div className="space-y-1.5">
      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={() => {
            setHint(null);
            setRecording((prev) => !prev);
          }}
          onBlur={() => {
            setHint(null);
            setRecording(false);
          }}
          className={`flex-1 flex items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs transition-colors ${
            recording
              ? "border-accent bg-accent/10 text-accent ring-2 ring-accent/25"
              : "border-line/15 bg-input hover:border-line/25 text-ink"
          }`}
        >
          <span className="flex items-center gap-2 min-w-0">
            <Keyboard
              className={`h-3.5 w-3.5 shrink-0 ${
                recording ? "text-accent animate-pulse" : "text-inkSub"
              }`}
            />
            <span
              className={`truncate ${
                recording ? "font-medium" : "font-mono"
              }`}
            >
              {recording
                ? "请按下组合键（Esc 取消）..."
                : value
                ? value
                : "未设置（点击录制快捷键）"}
            </span>
          </span>
          {!recording && (
            <span className="text-[10px] text-inkMuted shrink-0">点击录制</span>
          )}
        </button>

        {value && (
          <button
            type="button"
            onClick={() => {
              setHint(null);
              setRecording(false);
              onChange("");
            }}
            title="清空并禁用全局快捷键"
            className="flex items-center gap-1 rounded-lg border border-line/15 bg-card hover:bg-cardHover hover:text-danger px-2.5 py-2 text-[11px] text-inkSub transition-colors shrink-0"
          >
            <X className="h-3.5 w-3.5" />
            <span>清空关闭</span>
          </button>
        )}
      </div>

      {hint && <div className="text-[11px] text-warn">{hint}</div>}
    </div>
  );
}
