import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./styles/index.css";

declare global {
  interface Window {
    __foliokeyGlobalErrorsInstalled?: boolean;
  }
}

const THEME_STORAGE_KEY = "foliokey.themeMode";

function applyInitialCachedTheme(): void {
  try {
    const cached = window.localStorage.getItem(THEME_STORAGE_KEY);
    const prefersDark =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches;
    const isDark =
      cached === "dark" || (cached !== "light" && prefersDark);
    document.documentElement.dataset.theme = isDark ? "dark" : "light";
    document.documentElement.style.colorScheme = isDark ? "dark" : "light";
  } catch {
    // Ignore storage or matchMedia failures during bootstrap.
  }
}

function isEditableContextTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  if (target.isContentEditable) {
    return true;
  }
  if (target instanceof HTMLTextAreaElement) {
    return !target.disabled && !target.readOnly;
  }
  if (target instanceof HTMLInputElement) {
    if (target.disabled || target.readOnly) {
      return false;
    }
    const kind = (target.type || "text").toLowerCase();
    return ![
      "range",
      "button",
      "submit",
      "reset",
      "checkbox",
      "radio",
      "file",
      "color",
    ].includes(kind);
  }
  return false;
}

applyInitialCachedTheme();

if (!window.__foliokeyGlobalErrorsInstalled) {
  window.__foliokeyGlobalErrorsInstalled = true;
  window.addEventListener("error", (event) => {
    const name =
      event.error instanceof Error && event.error.name
        ? event.error.name
        : "RuntimeError";
    console.error("[FolioKey GlobalError]", name);
  });
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason;
    const name =
      reason instanceof Error && reason.name
        ? reason.name
        : "UnhandledRejection";
    console.error("[FolioKey UnhandledRejection]", name);
    event.preventDefault();
  });
  // Allow native OS context menu only on editable controls (restores mouse paste); suppress elsewhere.
  window.addEventListener("contextmenu", (event) => {
    if (!isEditableContextTarget(event.target)) {
      event.preventDefault();
    }
  });
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary mode="root">
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
