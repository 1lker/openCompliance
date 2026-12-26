import { useEffect, type RefObject } from "react";

/**
 * The buttons stay in view anywhere in a long form drawer or dialog, so a save that fails while the reader is far down
 * brings its banner into view, as a refused save does. The banner's `role="alert"` announces it; the focus stays.
 */
export function useShowFailedSave({ isOpen, error, isSubmitting, rootRef }: {
  isOpen: boolean;
  error: string | undefined;
  isSubmitting: boolean;
  /** The element that holds the form's fields and banners. */
  rootRef: RefObject<HTMLElement | null>;
}) {
  useEffect(() => {
    if (!isOpen || !error || isSubmitting) return;
    const frame = window.requestAnimationFrame(() => {
      rootRef.current
        ?.querySelector<HTMLElement>('[role="alert"]:not([data-astryx-modal-live-region])')
        ?.scrollIntoView({ block: "center" });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [isOpen, error, isSubmitting, rootRef]);
}
