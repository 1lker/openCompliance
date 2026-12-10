import { useEffect, useLayoutEffect, useRef, useState, type RefObject } from "react";
import { isDialogElementOpen, parseCssDurationMs, prefersReducedMotion } from "./OverlayPresence";

export const DIALOG_CLOSING_ATTR = "data-oc-dialog-closing";
const DIALOG_EXIT_ANIMATION = "oc-dialog-exit";

/**
 * Gives Astryx's native `<Dialog>` and `<AlertDialog>` a consistent exit animation on desktop using
 * Astryx's `--duration-exit` and `--ease-exit` tokens (`motion.css`). Callers pass the real `isOpen`
 * directly to `<Dialog>` / `<AlertDialog>` so Astryx tears down its `layerStack` Escape dismissal,
 * focus containment, modal outlet, and scroll lock on frame 0, while this hook holds
 * `renderedOpen = true` until `oc-dialog-exit` finishes. While closing, it immediately promotes the
 * `<dialog>` from modal (`showModal()`) to a non-modal top-layer popover (`popover="manual"` +
 * `showPopover()`) with preserved open `display` and `inert = true` so the exit fade plays in the
 * top layer with `::backdrop` without keeping the page or parent drawer behind it inert (so caller
 * `.focus()` calls, clicks, and Escape work on frame 0). Under `prefers-reduced-motion: reduce`,
 * closes immediately with no animation.
 */
export function useDialogExitTransition(
  isOpen: boolean,
  dialogRef: RefObject<HTMLDialogElement | null>,
  onExited?: () => void,
): { renderedOpen: boolean; isClosing: boolean } {
  const [renderedOpen, setRenderedOpen] = useState(isOpen);
  const [isClosing, setIsClosing] = useState(false);
  const openDisplayRef = useRef("flex");
  const onExitedRef = useRef(onExited);
  onExitedRef.current = onExited;
  const pendingExitRef = useRef(false);

  if (isOpen && (!renderedOpen || isClosing)) {
    pendingExitRef.current = false;
    setRenderedOpen(true);
    setIsClosing(false);
  } else if (!isOpen && renderedOpen && !isClosing) {
    pendingExitRef.current = true;
    if (prefersReducedMotion()) {
      setRenderedOpen(false);
    } else {
      setIsClosing(true);
    }
  }

  useEffect(() => {
    if (isOpen) {
      pendingExitRef.current = false;
      return;
    }
    if (!renderedOpen && !isClosing && pendingExitRef.current) {
      pendingExitRef.current = false;
      onExitedRef.current?.();
    }
  }, [isOpen, renderedOpen, isClosing]);

  useEffect(() => {
    if (!isOpen) return;
    const dialog = dialogRef.current;
    if (!dialog || !dialog.isConnected) return;
    if (!dialog.open) {
      try {
        dialog.showModal();
      } catch {
        // Ignore if Astryx or the browser cannot open this dialog modally right now.
      }
    }
    const display = window.getComputedStyle(dialog).display;
    if (display && display !== "none") {
      openDisplayRef.current = display;
    }
  }, [isOpen, dialogRef]);

  useLayoutEffect(() => {
    if (isClosing) return;
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (!isOpen && dialog.open) {
      try {
        dialog.close();
      } catch {
        // Ignore if already closed or detached.
      }
    }
    dialog.removeAttribute(DIALOG_CLOSING_ATTR);
    dialog.inert = false;
  }, [isOpen, isClosing, dialogRef]);

  useLayoutEffect(() => {
    if (!isClosing) return;
    const dialog = dialogRef.current;
    if (!dialog || !dialog.isConnected || !dialog.open || prefersReducedMotion()) {
      if (dialog) {
        if (dialog.open) {
          try {
            dialog.close();
          } catch {
            // Ignore if already closed or detached.
          }
        }
        dialog.removeAttribute(DIALOG_CLOSING_ATTR);
        dialog.inert = false;
      }
      setIsClosing(false);
      setRenderedOpen(false);
      return;
    }

    const prevPopover = dialog.getAttribute("popover");
    const prevInlineDisplay = dialog.style.display;
    const computedDisplay = window.getComputedStyle(dialog).display;
    const exitDisplay = computedDisplay && computedDisplay !== "none"
      ? computedDisplay
      : openDisplayRef.current;
    let usedPopover = false;

    if (typeof dialog.showPopover === "function") {
      try {
        dialog.close();
        dialog.setAttribute("popover", "manual");
        if (exitDisplay && exitDisplay !== "none") {
          dialog.style.display = exitDisplay;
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

    let restored = false;
    const restoreElement = () => {
      if (restored) return;
      restored = true;
      if (usedPopover) {
        try {
          if (dialog.matches(":popover-open")) dialog.hidePopover();
        } catch {
          // Ignore if already hidden or detached.
        }
        if (prevPopover === null) dialog.removeAttribute("popover");
        else dialog.setAttribute("popover", prevPopover);
        dialog.style.display = prevInlineDisplay;
        dialog.removeAttribute(DIALOG_CLOSING_ATTR);
        dialog.inert = false;
      } else {
        try {
          if (dialog.open) dialog.close();
        } catch {
          // Ignore if already closed or detached.
        }
        dialog.style.display = prevInlineDisplay;
        dialog.removeAttribute(DIALOG_CLOSING_ATTR);
        dialog.inert = false;
      }
    };

    dialog.inert = true;
    dialog.setAttribute(DIALOG_CLOSING_ATTR, "true");
    const style = window.getComputedStyle(dialog);
    const names = style.animationName.split(",").map((name) => name.trim());
    const durationMs = parseCssDurationMs(style.animationDuration);
    if (!names.includes(DIALOG_EXIT_ANIMATION) || durationMs <= 1) {
      restoreElement();
      setIsClosing(false);
      setRenderedOpen(false);
      return;
    }

    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      restoreElement();
      setIsClosing(false);
      setRenderedOpen(false);
    };

    const handleAnimationEnd = (event: AnimationEvent) => {
      if (event.target === dialog && event.animationName === DIALOG_EXIT_ANIMATION) {
        finish();
      }
    };
    const handleClose = () => {
      if (!isDialogElementOpen(dialog)) {
        finish();
      }
    };
    const handleToggle = (event: Event) => {
      if (
        "newState" in event
        && (event as Event & { newState?: string }).newState === "closed"
        && !isDialogElementOpen(dialog)
      ) {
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
    const backstop = window.setTimeout(
      finish,
      Math.max(Math.ceil(durationMs * 3), durationMs + 350),
    );

    return () => {
      done = true;
      window.clearTimeout(backstop);
      dialog.removeEventListener("animationend", handleAnimationEnd);
      dialog.removeEventListener("animationcancel", handleAnimationEnd);
      dialog.removeEventListener("toggle", handleToggle);
      dialog.removeEventListener("close", handleClose);
      restoreElement();
    };
  }, [isClosing, dialogRef]);

  return { renderedOpen, isClosing };
}
