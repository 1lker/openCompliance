import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { parseCssDurationMs, prefersReducedMotion } from "./OverlayPresence";

export const DIALOG_CLOSING_ATTR = "data-oc-dialog-closing";
const DIALOG_EXIT_ANIMATION = "oc-dialog-exit";

/**
 * Gives Astryx's native `<Dialog>` and `<AlertDialog>` a consistent exit animation on desktop using
 * Astryx's `--duration-exit` and `--ease-exit` tokens (`motion.css`). Astryx calls `dialog.close()`
 * synchronously when `isOpen` flips `false`, so this hook holds `renderedOpen = true` and sets
 * `data-oc-dialog-closing="true"` on the `<dialog>` until `oc-dialog-exit` finishes, then lets Astryx
 * close the dialog cleanly. Under `prefers-reduced-motion: reduce`, closes immediately with no animation.
 */
export function useDialogExitTransition(
  isOpen: boolean,
  dialogRef: RefObject<HTMLDialogElement | null>,
  onExited?: () => void,
): { renderedOpen: boolean; isClosing: boolean } {
  const [renderedOpen, setRenderedOpen] = useState(isOpen);
  const [isClosing, setIsClosing] = useState(false);
  const onExitedRef = useRef(onExited);
  onExitedRef.current = onExited;
  const wasOpenRef = useRef(isOpen);

  if (isOpen && (!renderedOpen || isClosing)) {
    setRenderedOpen(true);
    setIsClosing(false);
  } else if (!isOpen && renderedOpen && !isClosing) {
    if (prefersReducedMotion()) {
      setRenderedOpen(false);
    } else {
      setIsClosing(true);
    }
  }

  useEffect(() => {
    const wasOpen = wasOpenRef.current;
    wasOpenRef.current = isOpen;
    if (wasOpen && !isOpen && !renderedOpen && !isClosing) {
      onExitedRef.current?.();
    }
  }, [isOpen, renderedOpen, isClosing]);

  useLayoutEffect(() => {
    if (!isClosing) {
      dialogRef.current?.removeAttribute(DIALOG_CLOSING_ATTR);
    }
  }, [isClosing, dialogRef]);

  useLayoutEffect(() => {
    if (!isClosing) return;
    const dialog = dialogRef.current;
    if (!dialog || !dialog.isConnected || !dialog.open || prefersReducedMotion()) {
      dialog?.removeAttribute(DIALOG_CLOSING_ATTR);
      setIsClosing(false);
      setRenderedOpen(false);
      onExitedRef.current?.();
      return;
    }

    dialog.setAttribute(DIALOG_CLOSING_ATTR, "true");
    const style = window.getComputedStyle(dialog);
    const names = style.animationName.split(",").map((name) => name.trim());
    const durationMs = parseCssDurationMs(style.animationDuration);
    if (!names.includes(DIALOG_EXIT_ANIMATION) || durationMs <= 1) {
      dialog.removeAttribute(DIALOG_CLOSING_ATTR);
      setIsClosing(false);
      setRenderedOpen(false);
      onExitedRef.current?.();
      return;
    }

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      dialog.removeAttribute(DIALOG_CLOSING_ATTR);
      setIsClosing(false);
      setRenderedOpen(false);
      onExitedRef.current?.();
    };

    const handleAnimationEnd = (event: AnimationEvent) => {
      if (event.target === dialog && event.animationName === DIALOG_EXIT_ANIMATION) {
        finish();
      }
    };
    const handleClose = () => finish();

    dialog.addEventListener("animationend", handleAnimationEnd);
    dialog.addEventListener("animationcancel", handleAnimationEnd);
    dialog.addEventListener("close", handleClose);
    const backstop = window.setTimeout(finish, Math.ceil(durationMs * 2));

    return () => {
      done = true;
      window.clearTimeout(backstop);
      dialog.removeEventListener("animationend", handleAnimationEnd);
      dialog.removeEventListener("animationcancel", handleAnimationEnd);
      dialog.removeEventListener("close", handleClose);
      dialog.removeAttribute(DIALOG_CLOSING_ATTR);
    };
  }, [isClosing, dialogRef]);

  return { renderedOpen, isClosing };
}
