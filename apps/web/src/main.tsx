import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "@fontsource-variable/inter/opsz.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "@astryxdesign/core/reset.css";
import "@astryxdesign/core/astryx.css";
import "@astryxdesign/theme-neutral/theme.css";
import { I18nextProvider } from "react-i18next";
import { i18n } from "./i18n";
import App from "./App";
import { observeReadOnlyRefusals } from "./example-roles/readOnlyRefusals";
import { getUnsavedChanges } from "./shared/unsavedChanges";
import { revealScrollbarsWhileScrolling } from "./ui/scrollbars";
import "./ui/ui.css";
import "./ui/motion.css";
import "./ui/states/states.css";

const root = document.getElementById("root");

if (!root) throw new Error("Missing application root");

// A same-site iframe may receive both the personal and the partitioned cookie.
// Mark only this frame's same-origin API requests, including after session expiry.
// The marker selects a cookie, never a permission or a workspace.
if (window.parent !== window && new URLSearchParams(window.location.search).get("embed") === "1") {
  const request = window.fetch.bind(window);
  window.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input, window.location.href);
    if (url.origin !== window.location.origin || !url.pathname.startsWith("/api/")) return request(input, init);
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set("X-OC-Embedded", "1");
    return request(input, { ...init, headers });
  };
}

// After the server is updated, an open tab asks for code files that no longer exist. The page
// loads the new version by itself instead of showing a failure, unless a form holds unsaved input
// (the failure's own button asks first) or it already reloaded a moment ago (the server is down,
// not updated).
const RELOADED_AT = "open-compliance.reloaded-for-new-version";
window.addEventListener("vite:preloadError", () => {
  const last = Number(sessionStorage.getItem(RELOADED_AT) ?? 0);
  if (Date.now() - last < 60_000 || getUnsavedChanges().dirty) return;
  // Only an update takes this running version's own entry file away. A load the browser
  // cancelled because the user is leaving the page (WebKit) finds it still there, or never
  // gets an answer, and must not bring back the page they left.
  void fetch(import.meta.url, { method: "HEAD", cache: "no-store" }).then((entry) => {
    if (entry.status !== 404 || getUnsavedChanges().dirty) return;
    sessionStorage.setItem(RELOADED_AT, String(Date.now()));
    window.location.reload();
  }, () => undefined);
});

observeReadOnlyRefusals();
revealScrollbarsWhileScrolling();

createRoot(root).render(
  <StrictMode>
    <I18nextProvider i18n={i18n}>
      <App />
    </I18nextProvider>
  </StrictMode>,
);
