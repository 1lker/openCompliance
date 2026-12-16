import { connectorText } from "./connectorText";
import { findPageFallbackTarget } from "../ui/overlay/useRestoreOverlayFocus";
import type { ConnectorSection } from "./ConnectorTable";
import { providerDisplay } from "./providerDisplay";
import type { ConnectorProvider } from "./transport";

/** The accessible name of the "⋯" menu on a connector's row. */
export function rowActionsLabel(provider: ConnectorProvider): string {
  return connectorText("connectors.actionsFor", { name: providerDisplay[provider].label });
}

function isShown(element: HTMLElement): boolean {
  return element.getClientRects().length > 0;
}

/**
 * Where focus goes after a change moved a connector's row to another group. The row is drawn again in its new group, so
 * the control that held focus is gone: focus goes to the row's own "⋯" when its group is open, and to the trigger of the
 * group that holds the row when that group is folded; a row no list shows (a Status filter left it out) leaves focus on the
 * page's first control.
 */
export function movedRowFocusTarget(
  provider: ConnectorProvider,
  sections: readonly ConnectorSection[] | undefined,
): HTMLElement | null {
  const actions = rowActionsLabel(provider);
  const menu = Array.from(document.querySelectorAll<HTMLElement>("button[aria-label]"))
    .find((button) => button.getAttribute("aria-label") === actions && isShown(button));
  if (menu) return menu;
  const section = sections?.find((candidate) => candidate.rows.some((row) => row.provider === provider));
  if (section) {
    const label = `${section.label} ${section.rows.length}`;
    const trigger = Array.from(document.querySelectorAll<HTMLElement>("button[aria-expanded]"))
      .find((button) => (button.textContent ?? "").replace(/\s+/g, " ").trim() === label);
    if (trigger) return trigger;
  }
  return findPageFallbackTarget();
}
