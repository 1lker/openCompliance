import { loadSession, type WorkspaceAccess } from "../api";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export function monitorSession(
  nextSeq: () => number,
  canInterrupt: (activeSeq: number) => boolean,
  onResult: (access: WorkspaceAccess, seq: number) => void,
  onFailure: (error: unknown, seq: number) => void,
  checkImmediately = false,
) {
  const controller = new AbortController();
  let activeSeq = 0;

  async function revalidate() {
    if (controller.signal.aborted || (activeSeq !== 0 && !canInterrupt(activeSeq))) return;
    const requestSeq = nextSeq();
    activeSeq = requestSeq;
    try {
      const access = await loadSession(withRequestTimeout(controller.signal, SESSION_TIMEOUT_MS));
      if (!controller.signal.aborted) onResult(access, requestSeq);
    } catch (error) {
      if (!controller.signal.aborted) onFailure(error, requestSeq);
    } finally {
      if (activeSeq === requestSeq) activeSeq = 0;
    }
  }

  const onFocus = () => void revalidate();
  const onVisible = () => {
    if (!document.hidden) onFocus();
  };
  const interval = window.setInterval(onFocus, 15_000);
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
