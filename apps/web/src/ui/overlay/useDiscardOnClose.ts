import { useEffect, useRef, useState, type MouseEvent } from "react";

type UseDiscardOnCloseOptions = {
  isOpen: boolean;
  isSubmitting: boolean;
  /** True while the overlay is already running its exit transition. */
  isClosing?: boolean;
  /** Evaluates whether the overlay currently has unsaved edits to guard. */
  checkDirty: () => boolean;
  onClose: () => void;
};

/**
 * Dirty-close and link-navigation guard used by `FormDialog` (and `ReasonDialog`), matching
 * `FormDrawer`'s discard behaviour (DESIGN.md 1.6). Asks via `DiscardChangesDialog` before
 * closing or following a link when edits exist, and completes in-app link navigation after
 * discard without snapping back to the previous route.
 */
export function useDiscardOnClose({
  isOpen,
  isSubmitting,
  isClosing = false,
  checkDirty,
  onClose,
}: UseDiscardOnCloseOptions) {
  const [confirming, setConfirming] = useState(false);
  const [closeAfterLeave, setCloseAfterLeave] = useState(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  /** A link followed while input had changed: it is followed once the operator discards the input. */
  const leaving = useRef<{ link: HTMLAnchorElement; discarded: boolean } | null>(null);

  useEffect(() => {
    if (!isOpen) {
      setConfirming(false);
      leaving.current = null;
    }
  }, [isOpen]);

  useEffect(() => {
    if (!closeAfterLeave) return;
    setCloseAfterLeave(false);
    if (isOpen) onCloseRef.current();
  }, [closeAfterLeave, isOpen]);

  function requestClose() {
    if (isSubmitting || isClosing || !isOpen || confirming) return;
    if (checkDirty()) setConfirming(true);
    else onClose();
  }

  /** A link inside the overlay leaves it, so while input has changed it asks to discard first, as closing does. */
  function guardLink(event: MouseEvent) {
    if (
      !isOpen
      || isClosing
      || confirming
      || leaving.current?.discarded
      || event.button !== 0
      || event.metaKey
      || event.ctrlKey
      || event.shiftKey
      || event.altKey
    ) {
      return;
    }
    const link = event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    const href = link?.getAttribute("href");
    if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self") || href?.startsWith("#")) return;
    if (!checkDirty()) return;
    event.preventDefault();
    event.stopPropagation();
    if (isSubmitting) return;
    leaving.current = { link, discarded: false };
    setConfirming(true);
  }

  function keepEditing() {
    setConfirming(false);
    leaving.current = null;
  }

  function discard() {
    setConfirming(false);
    const pending = leaving.current;
    if (pending) {
      const beforePathname = window.location.pathname;
      let browserDefaultAllowed = false;
      const observeClick = (event: globalThis.MouseEvent) => {
        if (event.target instanceof Node && pending.link.contains(event.target)) {
          browserDefaultAllowed = !event.defaultPrevented;
        }
      };
      window.addEventListener("click", observeClick);
      try {
        pending.discarded = true;
        pending.link.click();
      } finally {
        window.removeEventListener("click", observeClick);
        leaving.current = null;
      }
      if (browserDefaultAllowed || window.location.pathname !== beforePathname) return;
      setCloseAfterLeave(true);
      return;
    }
    onClose();
  }

  return { confirming, requestClose, guardLink, keepEditing, discard };
}
