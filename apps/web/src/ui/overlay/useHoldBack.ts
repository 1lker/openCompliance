import { useRouter } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { isSessionLocked } from "./formAuthGuard";

/** The close request of each open form drawer and form dialog, the topmost last. */
const openFormCloseRequests: (() => void)[] = [];

/**
 * Asks the topmost open form drawer or dialog to close, as its `Cancel` does: with typed input it asks before
 * discarding it. For a drawer whose address a screen keeps (the policy editor), when Back leaves that address. False
 * when no form is open. While the page is hidden for an ended session it only holds the page: a question would open
 * above the lock, unseen, and take its buttons away.
 */
export function requestOpenFormClose(): boolean {
  if (isSessionLocked()) return true;
  const request = openFormCloseRequests[openFormCloseRequests.length - 1];
  request?.();
  return request !== undefined;
}

let isLeavingSite = false;
/** After this long the page did not leave after all (the member stopped it, or it failed), and its text is guarded again. */
const LEAVING_TIMEOUT_MS = 10_000;

/** Leaves for a provider's page as the result of a save: what the open form holds was sent, so nothing asks about it. */
export function leaveSite(go: () => void): void {
  isLeavingSite = true;
  const stay = () => { isLeavingSite = false; };
  // The browser can bring this page back as it was, with the form still open.
  window.addEventListener("pageshow", stay, { once: true });
  window.setTimeout(stay, LEAVING_TIMEOUT_MS);
  go();
}

/**
 * Keeps a form drawer or dialog with typed input on the page when the browser goes Back or Forward, or reloads or
 * closes the tab. A browser traversal can unmount the screen without calling the form's close handler, so the current
 * entry stays and the topmost form handles Back like Escape. Saves and link clicks push or replace and have their own
 * close paths.
 */
export function useHoldBack({ isOpen, isDirty, requestClose }: { isOpen: boolean; isDirty: boolean; requestClose: () => void }) {
  const requestCloseRef = useRef(requestClose);
  requestCloseRef.current = requestClose;

  useEffect(() => {
    if (!isOpen) return;
    const request = () => requestCloseRef.current();
    openFormCloseRequests.push(request);
    return () => {
      const index = openFormCloseRequests.indexOf(request);
      if (index >= 0) openFormCloseRequests.splice(index, 1);
    };
  }, [isOpen]);

  const router = useRouter({ warn: false });
  useEffect(() => {
    if (!router || !isOpen || !isDirty) return;
    return router.history.block({
      enableBeforeUnload: () => !isLeavingSite,
      blockerFn: ({ action }) => {
        if (action === "PUSH" || action === "REPLACE") return false;
        return requestOpenFormClose();
      },
    });
  }, [router, isOpen, isDirty]);
}
