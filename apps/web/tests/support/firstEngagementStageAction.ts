import { expect, type Locator, type Page } from "@playwright/test";

export function checklistRegion(page: Page): Locator {
  return page.getByRole("region", { name: "Setup checklist", exact: true });
}

export function stageRow(page: Page, title: string): Locator {
  return checklistRegion(page).getByRole("listitem", { name: title, exact: true });
}

export async function clickStageAction(page: Page, stageTitle: string, expectedUrl: RegExp) {
  const row = stageRow(page, stageTitle);
  const links = row.getByRole("link");
  await expect(links, `${stageTitle} should offer one action link`).toHaveCount(1);
  // Wait for React to commit the refreshed checklist's href before clicking, not a stale cached link.
  await expect(
    links.first(),
    `${stageTitle} action link should point to ${expectedUrl}`,
  ).toHaveAttribute("href", expectedUrl);
  await links.first().click();
  await expect(page).toHaveURL(expectedUrl);
  // Wait for lazy route chunks and initial page skeletons to settle before opening header actions.
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0);
}
