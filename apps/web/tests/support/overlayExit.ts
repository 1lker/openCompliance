import type { Locator, Page } from "@playwright/test";

type ExitWindow = Window & { overlayExitSeen?: boolean };

/**
 * Starts watching an open drawer or dialog: it counts as closing smoothly when it plays the shared exit
 * (`data-oc-drawer-closing` or `data-oc-dialog-closing` turns on) before it leaves the page. An overlay
 * that is unmounted on close disappears at once and never turns either on.
 */
export async function watchOverlayExit(overlay: Locator) {
  await overlay.evaluate((element) => {
    const host = window as ExitWindow;
    host.overlayExitSeen = false;
    new MutationObserver(() => {
      if (element.getAttribute("data-oc-drawer-closing") === "true"
        || element.getAttribute("data-oc-dialog-closing") === "true") {
        host.overlayExitSeen = true;
      }
    }).observe(element, { attributes: true, attributeFilter: ["data-oc-drawer-closing", "data-oc-dialog-closing"] });
  });
}

/** Whether the overlay passed to `watchOverlayExit` played its exit. */
export function overlayExitSeen(page: Page) {
  return page.evaluate(() => (window as ExitWindow).overlayExitSeen === true);
}
