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
}

ReactDOM.createRoot(document.getElementById("root") as HTMLElement).render(
  <React.StrictMode>
    <ErrorBoundary mode="root">
      <App />
    </ErrorBoundary>
  </React.StrictMode>
);
