import { expect, type Locator, type Page } from "@playwright/test";

export function checklistRegion(page: Page): Locator {
  return page.getByRole("region", { name: "Setup checklist", exact: true });
}

export function stageRow(page: Page, title: string): Locator {
  return page.getByRole("dialog", { name: "Setup checklist" }).getByRole("listitem", { name: title, exact: true });
}

export async function clickStageAction(
  page: Page,
  stageTitle: string,
  expectedUrl: RegExp,
  landedUrl: RegExp = expectedUrl,
) {
  const row = stageRow(page, stageTitle);
  const links = row.getByRole("link");
  // The roadmap lists each open step in order, including the next action for this stage.
  // Wait for React to commit the refreshed checklist's href before clicking, not a stale cached link.
  await expect(
    links.first(),
    `${stageTitle} action link should point to ${expectedUrl}`,
  ).toHaveAttribute("href", expectedUrl);
  await links.first().click();
  await expect(page).toHaveURL(landedUrl);
}
