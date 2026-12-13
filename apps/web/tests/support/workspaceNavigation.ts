import type { Locator, Page } from "@playwright/test";

/**
 * The control that opens the workspace navigation on a narrow screen: below 640 px the bottom bar's
 * "More" (a sheet), from 640 to 1023 px the top bar's menu button (a drawer). Both open a dialog named "Navigation".
 */
export function navigationToggle(page: Page): Locator {
  return (page.viewportSize()?.width ?? 1440) < 640
    ? page.getByRole("navigation", { name: "Primary navigation", exact: true }).getByRole("button", { name: "More", exact: true })
    : page.getByRole("button", { name: "Open navigation", exact: true });
}
