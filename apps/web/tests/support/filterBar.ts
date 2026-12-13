import { expect, type Locator, type Page } from "@playwright/test";

export async function openOverflowFilters(scope: Page | Locator) {
  const trigger = scope.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  if (await trigger.isVisible().catch(() => false)) {
    const expanded = await trigger.getAttribute("aria-expanded");
    if (expanded !== "true") {
      await trigger.click();
    }
  }
}

export async function closeOverflowFilters(scope: Page | Locator) {
  const trigger = scope.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  if (await trigger.isVisible().catch(() => false)) {
    const expanded = await trigger.getAttribute("aria-expanded");
    if (expanded === "true") {
      await trigger.click();
    }
  }
}

/**
 * Returns the filter combobox with the given accessible name, opening the register toolbar's
 * overflow "Filters" popover first if the filter collapsed into it at the current viewport width.
 */
export async function revealFilterCombobox(page: Page, name: string | RegExp, scope: Page | Locator = page) {
  const direct = typeof name === "string"
    ? scope.getByRole("combobox", { name, exact: true })
    : scope.getByRole("combobox", { name });
  const trigger = scope.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  await expect(direct.or(trigger).first()).toBeVisible();
  if (await direct.isVisible().catch(() => false)) return direct;
  await openOverflowFilters(scope);
  const revealed = typeof name === "string"
    ? page.getByRole("combobox", { name, exact: true })
    : page.getByRole("combobox", { name });
  await expect(revealed).toBeVisible();
  return revealed;
}

/**
 * Returns the filter button (such as a MultiSelector trigger) with the given accessible name,
 * opening the overflow "Filters" popover first if it collapsed into it.
 */
export async function revealFilterButton(page: Page, name: string | RegExp, scope: Page | Locator = page) {
  const direct = typeof name === "string"
    ? scope.getByRole("button", { name, exact: true })
    : scope.getByRole("button", { name });
  const trigger = scope.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  await expect(direct.or(trigger).first()).toBeVisible();
  if (await direct.isVisible().catch(() => false)) return direct;
  await openOverflowFilters(scope);
  const revealed = typeof name === "string"
    ? page.getByRole("button", { name, exact: true })
    : page.getByRole("button", { name });
  await expect(revealed).toBeVisible();
  return revealed;
}

/**
 * Returns the labelled filter field (such as a date input) with the given accessible label,
 * opening the overflow "Filters" popover first if it collapsed into it.
 */
export async function revealFilterField(page: Page, label: string | RegExp, scope: Page | Locator = page) {
  const direct = typeof label === "string"
    ? scope.getByLabel(label, { exact: true })
    : scope.getByLabel(label);
  const trigger = scope.getByRole("search").getByRole("button", { name: /^Filters(?:\s+\(\d+\))?$/ }).first();
  await expect(direct.or(trigger).first()).toBeVisible();
  if (await direct.isVisible().catch(() => false)) return direct;
  await openOverflowFilters(scope);
  const revealed = typeof label === "string"
    ? page.getByLabel(label, { exact: true })
    : page.getByLabel(label);
  await expect(revealed).toBeVisible();
  return revealed;
}
