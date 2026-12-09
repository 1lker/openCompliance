import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { parseCssDurationMs, prefersReducedMotion } from "./OverlayPresence";

export const DIALOG_CLOSING_ATTR = "data-oc-dialog-closing";
const DIALOG_EXIT_ANIMATION = "oc-dialog-exit";

/**
 * Gives Astryx's native `<Dialog>` and `<AlertDialog>` a consistent exit animation on desktop using
 * Astryx's `--duration-exit` and `--ease-exit` tokens (`motion.css`). Astryx calls `dialog.close()`
 * synchronously when `isOpen` flips `false`, so this hook holds `renderedOpen = true` until
 * `oc-dialog-exit` finishes. While closing, it immediately promotes the `<dialog>` from modal
 * (`showModal()`) to a non-modal top-layer popover (`popover="manual"` + `showPopover()`) with
 * `inert = true` so the exit fade plays in the top layer with `::backdrop` without keeping the page
 * or parent drawer behind it inert (so caller `.focus()` calls, clicks, and Escape work on frame 0).
 * Under `prefers-reduced-motion: reduce`, closes immediately with no animation.
 */
export function useDialogExitTransition(
  isOpen: boolean,
  dialogRef: RefObject<HTMLDialogElement | null>,
  onExited?: () => void,
): { renderedOpen: boolean; isClosing: boolean } {
  const [renderedOpen, setRenderedOpen] = useState(isOpen);
  const [isClosing, setIsClosing] = useState(false);
  const isOpenRef = useRef(isOpen);
  isOpenRef.current = isOpen;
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
      const dialog = dialogRef.current;
      if (dialog) {
        dialog.removeAttribute(DIALOG_CLOSING_ATTR);
        dialog.inert = false;
      }
    }
  }, [isClosing, dialogRef]);

  useLayoutEffect(() => {
    if (!isClosing) return;
    const dialog = dialogRef.current;
    if (!dialog || !dialog.isConnected || !dialog.open || prefersReducedMotion()) {
      if (dialog) {
        dialog.removeAttribute(DIALOG_CLOSING_ATTR);
        dialog.inert = false;
      }
      setIsClosing(false);
      setRenderedOpen(false);
      onExitedRef.current?.();
      return;
    }

    const prevPopover = dialog.getAttribute("popover");
    const prevInlineDisplay = dialog.style.display;
    const computedDisplay = window.getComputedStyle(dialog).display;
    let usedPopover = false;

    if (typeof dialog.showPopover === "function") {
      try {
        dialog.close();
        dialog.setAttribute("popover", "manual");
        if (computedDisplay && computedDisplay !== "none") {
          dialog.style.display = computedDisplay;
        }
        dialog.showPopover();
        usedPopover = true;
      } catch {
        // Restore modal open state if popover promotion is unavailable on this element.
        if (prevPopover === null) dialog.removeAttribute("popover");
        else dialog.setAttribute("popover", prevPopover);
        dialog.style.display = prevInlineDisplay;
        if (!dialog.open) {
          try {
            dialog.showModal();
          } catch {
            // Dialog can no longer be shown modally; fall through to immediate close below.
          }
        }
      }
    }

    const restoreElement = (reopenModalIfActive: boolean) => {
      dialog.removeAttribute(DIALOG_CLOSING_ATTR);
      dialog.inert = false;
      if (usedPopover) {
        try {
          if (dialog.matches(":popover-open")) dialog.hidePopover();
        } catch {
          // Ignore if already hidden or detached.
        }
        if (prevPopover === null) dialog.removeAttribute("popover");
        else dialog.setAttribute("popover", prevPopover);
        dialog.style.display = prevInlineDisplay;
        if (reopenModalIfActive && isOpenRef.current && dialog.isConnected && !dialog.open) {
          try {
            dialog.showModal();
          } catch {
            // Astryx will reconcile on the next commit if showModal cannot run yet.
          }
        }
      }
    };

    dialog.inert = true;
    dialog.setAttribute(DIALOG_CLOSING_ATTR, "true");
    const style = window.getComputedStyle(dialog);
    const names = style.animationName.split(",").map((name) => name.trim());
    const durationMs = parseCssDurationMs(style.animationDuration);
    if (!names.includes(DIALOG_EXIT_ANIMATION) || durationMs <= 1) {
      restoreElement(true);
      setIsClosing(false);
      setRenderedOpen(false);
      onExitedRef.current?.();
      return;
    }

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      restoreElement(false);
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
    const handleToggle = (event: Event) => {
      if ("newState" in event && (event as Event & { newState?: string }).newState === "closed") {
        finish();
      }
    };

    dialog.addEventListener("animationend", handleAnimationEnd);
    dialog.addEventListener("animationcancel", handleAnimationEnd);
    if (usedPopover) {
      dialog.addEventListener("toggle", handleToggle);
    } else {
      dialog.addEventListener("close", handleClose);
    }
    const backstop = window.setTimeout(finish, Math.ceil(durationMs * 2));

    return () => {
      done = true;
      window.clearTimeout(backstop);
      dialog.removeEventListener("animationend", handleAnimationEnd);
      dialog.removeEventListener("animationcancel", handleAnimationEnd);
      dialog.removeEventListener("toggle", handleToggle);
      dialog.removeEventListener("close", handleClose);
      restoreElement(true);
    };
  }, [isClosing, dialogRef]);

  return { renderedOpen, isClosing };
}
