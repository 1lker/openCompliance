import { expect, type Locator, type Page } from "@playwright/test";

/** The Frameworks list's catalogue of frameworks to add. */
export function availableFrameworks(page: Page): Locator {
  return page.getByRole("region", { name: "Available", exact: true });
}

/** Opens a framework's preview from its card in the catalogue. The category is where a person would look for it. */
export async function previewFramework(page: Page, _category: string, name: string) {
  await availableFrameworks(page).getByRole("link", { name, exact: true }).click();
}

/** One active framework on the Frameworks list, named by its name. */
export function activeFramework(page: Page, name: string): Locator {
  return page.getByRole("region", { name: "Active", exact: true }).getByRole("group", { name, exact: true });
}

/** How many requirements of an active framework have a control: `{ "Have a control": "4 of 10" }`, or `{ Requirements: "0" }`. */
export async function expectFrameworkCounts(card: Locator, counts: Record<string, string>) {
  if (counts["Have a control"]) await expect(card).toContainText(`${counts["Have a control"]} have a control`);
  if (counts.Requirements === "0") await expect(card).toContainText("No requirements");
}
