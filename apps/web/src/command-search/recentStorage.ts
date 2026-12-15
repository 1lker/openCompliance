export const RECENT_PREFIX = "command-recent:";

/** Forget all past roles and workspaces on this device when the session ends. */
export function clearRecentRecords() {
  try {
    for (let index = localStorage.length - 1; index >= 0; index--) {
      const key = localStorage.key(index);
      if (key?.startsWith(RECENT_PREFIX)) localStorage.removeItem(key);
    }
  } catch {
    // Storage may be blocked. Signing out must still work.
  }
}
