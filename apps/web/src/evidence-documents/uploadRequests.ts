import { useEffect, useLayoutEffect, useSyncExternalStore } from "react";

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
let allowsForms = false;
/** True while the documents view is showing the Document unavailable state instead of the register. */
let documentUnavailable = false;
const uploadActionListeners = new Set<() => void>();

function notifyUploadAction() {
  uploadActionListeners.forEach((notify) => notify());
}

function publishStorage(next: boolean | null, plainText = false) {
  if (storageSetUp === next && allowsForms === plainText) return;
  allowsForms = plainText;
  storageSetUp = next;
  notifyUploadAction();
}

function publishDocumentUnavailable(next: boolean) {
  if (documentUnavailable === next) return;
  documentUnavailable = next;
  notifyUploadAction();
}

/**
 * The documents view reports what it learned about storage so the page header, which sits outside it,
 * can leave out `Upload document` while nothing can be uploaded. The report ends with the view.
 */
export function useReportDocumentStorage(setUp: boolean | null, plainText: boolean) {
  useLayoutEffect(() => {
    publishStorage(setUp, plainText);
    return () => publishStorage(null);
  }, [setUp, plainText]);
}

/**
 * The documents view reports when a direct link named no available document, so the page header does
 * not show `Upload document` above `Document unavailable`. The report ends with the view.
 */
export function useReportDocumentUnavailable(unavailable: boolean) {
  useLayoutEffect(() => {
    publishDocumentUnavailable(unavailable);
    return () => publishDocumentUnavailable(false);
  }, [unavailable]);
}

function subscribeUploadAction(notify: () => void) {
  uploadActionListeners.add(notify);
  return () => uploadActionListeners.delete(notify);
}

/** True while the header may offer `Upload document`: storage is not known absent and no document is missing. */
export function useDocumentUploadAvailable(): boolean {
  return useSyncExternalStore(
    subscribeUploadAction,
    () => storageSetUp !== false && !documentUnavailable,
  );
}


export function useEvidenceFormsAvailable() {
  return useSyncExternalStore(subscribeUploadAction, () => allowsForms);
}
