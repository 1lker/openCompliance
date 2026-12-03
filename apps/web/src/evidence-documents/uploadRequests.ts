import { useEffect } from "react";

let listener: (() => void) | undefined;

/** Asks the mounted documents view to open its upload drawer. */
export function requestDocumentUpload() {
  listener?.();
}

export function useDocumentUploadRequests(open: () => void) {
  useEffect(() => {
    listener = open;
    return () => {
      if (listener === open) listener = undefined;
    };
  }, [open]);
}
