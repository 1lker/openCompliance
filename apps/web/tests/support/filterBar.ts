import { expect, type Page } from "@playwright/test";

/**
 * Returns the filter combobox with the given accessible name, opening the register toolbar's
 * overflow "Filters" popover first if the filter collapsed into it at the current viewport width.
 */
export async function revealFilterCombobox(page: Page, name: string) {
  const combobox = page.getByRole("combobox", { name, exact: true });
  if (await combobox.isVisible().catch(() => false)) return combobox;
  const trigger = page.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  await trigger.click();
  await expect(combobox).toBeVisible();
  return combobox;
}
