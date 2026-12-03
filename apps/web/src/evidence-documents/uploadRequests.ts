import { useEffect } from "react";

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
