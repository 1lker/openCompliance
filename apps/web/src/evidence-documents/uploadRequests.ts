import { useEffect, useSyncExternalStore } from "react";

let listener: (() => void) | undefined;
let pending = false;

/** Asks the documents view to open its upload drawer, now or as soon as it mounts. */
export function requestDocumentUpload() {
  if (listener) listener();
  else pending = true;
}

export function useDocumentUploadRequests(open: () => void) {
  useEffect(() => {
    listener = open;
    if (pending) {
      pending = false;
      open();
    }
    return () => {
      if (listener === open) listener = undefined;
    };
  }, [open]);
}

/** Whether private document storage is set up, as the open documents view last read it; null until it has. */
let storageSetUp: boolean | null = null;
const storageListeners = new Set<() => void>();

function publishStorage(next: boolean | null) {
  if (storageSetUp === next) return;
  storageSetUp = next;
  storageListeners.forEach((notify) => notify());
}

/**
 * The documents view reports what it learned about storage so the page header, which sits outside it,
 * can leave out `Upload document` while nothing can be uploaded. The report ends with the view.
 */
export function useReportDocumentStorage(setUp: boolean | null) {
  useEffect(() => {
    publishStorage(setUp);
    return () => publishStorage(null);
  }, [setUp]);
}

export function useDocumentStorageSetUp(): boolean | null {
  return useSyncExternalStore(
    (notify) => {
      storageListeners.add(notify);
      return () => storageListeners.delete(notify);
    },
    () => storageSetUp,
  );
}
