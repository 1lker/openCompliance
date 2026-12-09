/** Moves keyboard focus to the first invalid control inside a submitted form. */
export function focusFirstInvalid(form: HTMLFormElement | null): void {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

/** Captures the currently expanded menu button before a menu item opens an overlay. */
export function captureExpandedMenuTrigger(): HTMLElement | null {
  if (typeof document === "undefined") return null;
  return document.querySelector<HTMLElement>('[aria-expanded="true"][aria-haspopup="menu"]');
}

/** Restores keyboard focus to a saved trigger if closing an overlay leaves focus orphaned. */
export function restoreTriggerFocus(trigger: HTMLElement | null): void {
  if (!trigger) return;
  let remainingFrames = 24;
  const restore = () => {
    if (document.querySelector('dialog[aria-modal="true"][open]')) {
      if (remainingFrames > 0) {
        remainingFrames -= 1;
        requestAnimationFrame(restore);
      }
      return;
    }
    const active = document.activeElement;
    const orphaned = !active || active === document.body || active === document.documentElement;
    if (orphaned && trigger.isConnected) {
      trigger.focus({ preventScroll: true });
    }
  };
  requestAnimationFrame(restore);
}
