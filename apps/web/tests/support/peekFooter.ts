import { expect, type Locator } from "@playwright/test";

/** The accessible name of the menu a peek footer folds its other buttons into below 640 px. */
export const PEEK_FOOTER_MORE = "More actions";

/**
 * A peek footer action by name. Below 640 px a peek keeps its primary footer action and folds the
 * other buttons into a "More actions" menu, so the action is then a menu item and the menu is opened.
 */
export async function peekFooterAction(
  peek: Locator,
  name: string,
  role: "link" | "button" = "link",
): Promise<{ action: Locator; menuOpened: boolean }> {
  const direct = peek.getByRole(role, { name, exact: true });
  const more = peek.getByRole("button", { name: PEEK_FOOTER_MORE, exact: true });
  await expect(direct.or(more).first()).toBeVisible();
  if (await direct.isVisible()) return { action: direct, menuOpened: false };
  await more.click();
  return { action: peek.page().getByRole("menuitem", { name, exact: true }), menuOpened: true };
}
