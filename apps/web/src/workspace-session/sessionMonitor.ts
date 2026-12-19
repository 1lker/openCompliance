import { loadSession, type WorkspaceAccess } from "../api";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

export function monitorSession(
  nextSeq: () => number,
  canInterrupt: (activeSeq: number) => boolean,
  onResult: (access: WorkspaceAccess, seq: number) => void,
  onFailure: (error: unknown, seq: number) => void,
  checkImmediately = false,
) {
  const controller = new AbortController();
  let activeSeq = 0;
  // A check asked for while one is still out and may not be interrupted (the reader came back to the tab, or the
  // interval fired) is owed, not dropped: exactly one more read follows once the read in flight settles.
  let isCheckOwed = false;

  async function revalidate() {
    if (controller.signal.aborted) return;
    if (activeSeq !== 0 && !canInterrupt(activeSeq)) {
      isCheckOwed = true;
      return;
    }
    isCheckOwed = false;
    const requestSeq = nextSeq();
    activeSeq = requestSeq;
    try {
      const access = await loadSession(withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS));
      if (!controller.signal.aborted) onResult(access, requestSeq);
    } catch (error) {
      if (!controller.signal.aborted) onFailure(error, requestSeq);
    } finally {
      if (activeSeq === requestSeq) {
        activeSeq = 0;
        if (isCheckOwed && !controller.signal.aborted) void revalidate();
      }
    }
  }

  const onFocus = () => void revalidate();
  const onVisible = () => {
    if (!document.hidden) onFocus();
  };
  const interval = window.setInterval(onFocus, REVALIDATE_INTERVAL_MS);
  window.addEventListener("focus", onFocus);
  document.addEventListener("visibilitychange", onVisible);
  if (checkImmediately) onFocus();
  return () => {
    controller.abort();
    window.clearInterval(interval);
    window.removeEventListener("focus", onFocus);
    document.removeEventListener("visibilitychange", onVisible);
  };
}
