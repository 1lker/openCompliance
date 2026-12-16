import { expect, type Locator, type Page } from "@playwright/test";
import { escapeRegExp } from "./regExp";

/** The Frameworks list's catalogue of frameworks to add. */
export function availableFrameworks(page: Page): Locator {
  return page.getByRole("region", { name: "Available", exact: true });
}

/** The trigger of one category section of the catalogue, named by its category and count ("Security 3"). */
export function catalogueSection(page: Page, category: string): Locator {
  return availableFrameworks(page).getByRole("button", { name: new RegExp(`^${escapeRegExp(category)} \\d+$`) });
}

/** Opens one category section of the catalogue, as a person does before choosing a framework in it. */
export async function openCatalogueSection(page: Page, category: string) {
  const trigger = catalogueSection(page, category);
  if (await trigger.getAttribute("aria-expanded") !== "true") await trigger.click();
  await expect(trigger).toHaveAttribute("aria-expanded", "true");
}

/** Opens a framework's preview from the row that lists it under `category`. */
export async function previewFramework(page: Page, category: string, name: string) {
  await openCatalogueSection(page, category);
  await availableFrameworks(page).getByRole("list", { name: `${category} frameworks`, exact: true })
    .getByRole("button", { name: `View ${name}`, exact: true }).click();
}

/** One active framework's card on the Frameworks list. */
export function activeFramework(page: Page, name: string): Locator {
  return page.getByRole("region", { name: "Active", exact: true }).getByRole("group", { name, exact: true });
}

/** The named counts on an active framework's card, in order, each label with the value under it. */
export async function expectFrameworkCounts(card: Locator, counts: Record<string, string>) {
  await expect(card.getByRole("term")).toHaveText(Object.keys(counts));
  await expect(card.getByRole("definition")).toHaveText(Object.values(counts));
}
