import { expect, type Locator, type Page } from "@playwright/test";

export function checklistRegion(page: Page): Locator {
  return page.getByRole("region", { name: "Setup checklist", exact: true });
}

export function stepRow(page: Page, title: string): Locator {
  return checklistRegion(page).getByRole("listitem", { name: title, exact: true });
}

export async function clickStepAction(
  page: Page,
  stepTitle: string,
  expectedUrl: RegExp,
  landedUrl: RegExp = expectedUrl,
) {
  const row = stepRow(page, stepTitle);
  const links = row.getByRole("link");
  await expect(links, `${stepTitle} should offer one action link`).toHaveCount(1);
  // Wait for React to commit the refreshed checklist's href before clicking, not a stale cached link.
  await expect(
    links,
    `${stepTitle} action link should point to ${expectedUrl}`,
  ).toHaveAttribute("href", expectedUrl);
  await links.click();
  await expect(page).toHaveURL(landedUrl);
}
