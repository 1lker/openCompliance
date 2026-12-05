import { expect, type Page } from "@playwright/test";
import { mockPeriodPreview } from "../periodPreviewMock";
import { memberRow } from "./auditTeamMocks";
import { chooseAuditType } from "./engagementAssurance";

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" as const };

/**
 * Opens the engagement form on its check picker with a workspace that has no engagements, one
 * possible reviewer and no external findings. The caller routes the checks before calling. Every
 * check is dated 1 Dec 2026, inside the period entered here, unless `dates` gives it another day.
 */
export async function openCheckPicker(page: Page, checkIds: readonly string[], dates: Record<string, string> = {}) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await mockPeriodPreview(page, Object.fromEntries(
    checkIds.map((id) => [id, { date: dates[id] ?? "2026-12-01", kind: "checked" }]),
  ));
  await page.route("**/api/members*", (route) => route.fulfill({
    json: {
      access: operator, signInMethod: "accessCode", nextAfter: null,
      members: [memberRow("daniel-okafor", "Daniel Okafor", "daniel.okafor@halden.example")],
    },
  }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/audit-engagements", (route) => route.fulfill({
    json: { access: operator, engagements: [], nextAfter: null },
  }));
  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toBeVisible();
  await page.getByLabel("Engagement title").fill("Northwind December sample");
  await chooseAuditType(page);
  await page.getByLabel("Audit period start").fill("2026-11-01");
  await page.getByLabel("Audit period end").fill("2026-12-31");
  await page.getByLabel("Access starts").fill("2026-12-01");
  await page.getByLabel("Access ends").fill("2027-12-31");
  await expect(page.getByRole("heading", { name: /Pin evidence selections/ })).toBeVisible();
}
