import type { Locator, Page } from "@playwright/test";

/** The peeks, drawers and dialogs open over Settings, leaving out the Settings dialog itself. */
export function overlaysOverSettings(page: Page): Locator {
  return page.getByRole("dialog").filter({ hasNot: page.getByRole("button", { name: "Close settings", exact: true }) });
}
