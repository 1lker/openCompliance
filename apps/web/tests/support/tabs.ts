import { expect, type Page } from "@playwright/test";

/**
 * In-page section tabs follow the WAI-ARIA tabs pattern: the strip is a tablist, every tab names the panel it
 * controls, only the given tab is selected, and the one panel shown is that tab's panel, named by the tab.
 */
export async function expectSelectedTabPanel(page: Page, tablistName: string, tabName: string | RegExp) {
  const tablist = page.getByRole("tablist", { name: tablistName, exact: true });
  const tab = tablist.getByRole("tab", { name: tabName, exact: typeof tabName === "string" });
  await expect(tab).toHaveAttribute("aria-selected", "true");
  await expect(tablist.getByRole("tab", { selected: true })).toHaveCount(1);
  for (const each of await tablist.getByRole("tab").all()) {
    await expect(each).toHaveAttribute("aria-controls", /.+/);
  }
  const panel = page.getByRole("tabpanel", { name: tabName, exact: typeof tabName === "string" });
  await expect(panel).toBeVisible();
  await expect(page.getByRole("tabpanel")).toHaveCount(1);
  expect(await panel.getAttribute("id")).toBe(await tab.getAttribute("aria-controls"));
}
