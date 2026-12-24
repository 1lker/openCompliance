import { getUnsavedChanges } from "./unsavedChanges";

const RELOADED_AT = "open-compliance.reloaded-for-new-version";
/** How long after such a reload a further failure means the server is down, not updated. */
const RELOAD_AGAIN_AFTER_MS = 60_000;

let entryFile: string | undefined;
const screenFailures = new WeakSet<object>();

/** Leaves a screen's failed load to the screen: one loaded ahead that nobody opens must not touch the page in use. */
export function leaveFailureToScreen(cause: unknown) {
  if (typeof cause === "object" && cause !== null) screenFailures.add(cause);
}

/**
 * After the server is updated, an open tab asks for code files that no longer exist. The page
 * loads the new version by itself instead of showing a failure, unless a form holds unsaved input
 * (the failure's own button asks first) or it already reloaded a moment ago (the server is down,
 * not updated).
 */
export function reloadForNewVersion() {
  const last = Number(sessionStorage.getItem(RELOADED_AT) ?? 0);
  if (!entryFile || Date.now() - last < RELOAD_AGAIN_AFTER_MS || getUnsavedChanges().dirty) return;
  // Only an update takes this running version's own entry file away. A load the browser
  // cancelled because the user is leaving the page (WebKit) finds it still there, or never
  // gets an answer, and must not bring back the page they left.
  void fetch(entryFile, { method: "HEAD", cache: "no-store" }).then((entry) => {
    if (entry.status !== 404 || getUnsavedChanges().dirty) return;
    sessionStorage.setItem(RELOADED_AT, String(Date.now()));
    window.location.reload();
  }, () => undefined);
}

/** Watches for code files that cannot be loaded. `entry` is the address of the running version's own entry file. */
export function watchForNewVersion(entry: string) {
  entryFile = entry;
  window.addEventListener("vite:preloadError", ({ payload }) => {
    // The event comes before the failed load reaches its caller, which may leave it to its screen.
    window.setTimeout(() => {
      if (!screenFailures.has(payload)) reloadForNewVersion();
    });
  });
}
