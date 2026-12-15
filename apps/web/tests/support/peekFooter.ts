import { expect, type Locator } from "@playwright/test";

/**
 * A peek footer link by name. Below 640 px a peek footer with three or more actions keeps its primary
 * action and folds the other buttons into a More menu; then the menu is opened and its item returned.
 */
export async function peekFooterLink(peek: Locator, name: string): Promise<Locator> {
  const direct = peek.getByRole("link", { name, exact: true });
  // The folded menu names the record the peek shows: `Other actions for <title>`.
  const title = await peek.getAttribute("aria-label");
  const more = peek.getByRole("button", { name: `Other actions for ${title}`, exact: true });
  await expect(direct.or(more).first()).toBeVisible();
  if (await direct.isVisible()) return direct;
  await more.click();
  return peek.page().getByRole("menuitem", { name, exact: true });
}
