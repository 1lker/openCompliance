import type { Locator, Page } from "@playwright/test";

/** The button that opens a vendor document slot, whatever it reads ("Add", "Change" or "Choose" document). */
export function documentSlotTrigger(scope: Locator, field: string): Locator {
  return scope.getByRole("button", { name: new RegExp(`^(Add|Change|Choose) document for ${field}$`) });
}

/** Opens a document slot's menu, or its single button where uploads are unavailable, and takes one action. */
export async function pickDocument(
  page: Page,
  scope: Locator,
  field: string,
  action: "Choose document" | "Upload file",
): Promise<void> {
  const trigger = documentSlotTrigger(scope, field);
  const opensMenu = (await trigger.getAttribute("aria-haspopup")) === "menu";
  await trigger.click();
  if (opensMenu) await page.getByRole("menuitem", { name: action, exact: true }).click();
}

/** Opens the questionnaire "Export" menu and takes one action. */
export async function chooseExport(
  page: Page,
  scope: Locator,
  action: "Print" | "Export CSV" | "Export JSON",
): Promise<void> {
  await scope.getByRole("button", { name: "Export", exact: true }).click();
  await page.getByRole("menuitem", { name: action, exact: true }).click();
}
