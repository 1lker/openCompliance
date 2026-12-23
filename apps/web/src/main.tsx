import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import "./ui/styles";
import { I18nextProvider } from "react-i18next";
import { i18n, loadFirstLanguage, visitorLanguage } from "./i18n";
import { observeReadOnlyRefusals } from "./example-roles/readOnlyRefusals";
import { isPublicTrustCenterPath } from "./routes/paths";
import { isLoadingAhead } from "./shared/loadingAhead";
import { getUnsavedChanges } from "./shared/unsavedChanges";
import { showStartFailure } from "./startFailure";
import { trustCenterSiteSlug } from "./trust-center/public/embedded";
import { revealScrollbarsWhileScrolling } from "./ui/scrollbars";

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
  // A screen fetched before anyone opened it: opening it asks again, and a failure then is handled below.
  if (isLoadingAhead()) return;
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

// A visitor of a public Trust Center gets its page and their language, never the workspace app.
const visitor = trustCenterSiteSlug() !== null || isPublicTrustCenterPath(window.location.pathname);

/** The visitor's page and its words are asked for together: nothing in it reads a message before it renders. */
async function loadVisitorPage() {
  const [page] = await Promise.all([import("./PublicApp"), loadFirstLanguage("public")]);
  return page.default;
}

/**
 * Fetches code without running it, and is done when every file has arrived or failed. The build lists the files in
 * `index.html` (`workspaceFiles` in `vite.config.ts`); one that cannot be fetched here is asked for again by the import.
 */
async function fetchFiles(list: "workspace-files" | "screen-files") {
  const files = document.querySelector<HTMLMetaElement>(`meta[name="${list}"]`)?.content.split(" ") ?? [];
  await Promise.all(files.map((file) => new Promise((settled) => {
    const link = document.createElement("link");
    link.rel = "modulepreload";
    link.href = `/${file}`;
    link.onload = settled;
    link.onerror = settled;
    document.head.append(link);
  })));
}

/** The workspace's words come first: some of its modules read messages as they load (`connectors/providerDisplay.ts`). */
async function loadWorkspace() {
  const words = loadFirstLanguage("all");
  // What the screens share waits for the first paint's own files, so a slow connection does not split between them.
  void Promise.all([fetchFiles("workspace-files"), words]).then(() => fetchFiles("screen-files"), () => undefined);
  await words;
  return (await import("./App")).default;
}

function showFailure(container: HTMLElement) {
  showStartFailure(container, visitor ? visitorLanguage() : i18n.language);
}

async function start(container: HTMLElement) {
  const App = await (visitor ? loadVisitorPage() : loadWorkspace());
  createRoot(container, {
    // A failure no part of the page caught (the only screen's code did not load) makes React empty the page.
    onUncaughtError: (error) => {
      console.error(error);
      queueMicrotask(() => showFailure(container));
    },
  }).render(
    <StrictMode>
      <I18nextProvider i18n={i18n}>
        <App />
      </I18nextProvider>
    </StrictMode>,
  );
}

start(root).catch((error: unknown) => {
  console.error(error);
  showFailure(root);
});
