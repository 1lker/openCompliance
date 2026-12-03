import { expect, type Page } from "@playwright/test";
import { mockPeriodPreview } from "../periodPreviewMock";

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" as const };

/**
 * Opens the engagement form on its check picker with a workspace that has no engagements, one
 * possible reviewer and no external findings. The caller routes the checks before calling.
 */
export async function openCheckPicker(page: Page, checkIds: readonly string[]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await mockPeriodPreview(page, Object.fromEntries(
    checkIds.map((id) => [id, { date: "2026-12-01", kind: "checked" }]),
  ));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: { access: operator, memberIds: ["daniel-okafor"], nextAfter: null },
  }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: operator, engagements: [], nextAfter: null },
  }));
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).first().click();
  await expect(page.getByRole("heading", { name: "Create audit engagement" })).toBeFocused();
  await page.getByLabel("Engagement title").fill("Northwind December sample");
  await page.getByLabel("Period start (UTC, inclusive)").fill("2026-11-01");
  await page.getByLabel("Period end (UTC, exclusive)").fill("2026-12-31");
  await expect(page.getByRole("heading", { name: /Pin evidence selections/ })).toBeVisible();
}
