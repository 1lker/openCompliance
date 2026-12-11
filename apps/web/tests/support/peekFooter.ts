import { expect, type Locator } from "@playwright/test";

/** The accessible name of the menu a peek footer with three or more actions folds into below 640 px. */
export const PEEK_FOOTER_MORE = "More footer actions";

/**
 * A peek footer link by name. Below 640 px a peek footer with three or more actions keeps its primary
 * action and folds the other buttons into a More menu; then the menu is opened and its item returned.
 */
export async function peekFooterLink(peek: Locator, name: string): Promise<Locator> {
  const direct = peek.getByRole("link", { name, exact: true });
  const more = peek.getByRole("button", { name: PEEK_FOOTER_MORE, exact: true });
  await expect(direct.or(more).first()).toBeVisible();
  if (await direct.isVisible()) return direct;
  await more.click();
  return peek.page().getByRole("menuitem", { name, exact: true });
}
