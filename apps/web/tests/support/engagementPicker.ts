import { expect, type Locator, type Page } from "@playwright/test";
import { mockPeriodPreview } from "../periodPreviewMock";
import { memberRow } from "./auditTeamMocks";
import { chooseAuditType } from "./engagementAssurance";

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" as const };

type Governing = { date: string; kind: string };

/**
 * Routes a workspace that has no engagements, one possible reviewer and no external findings, and opens the
 * engagements view. The caller routes the checks before calling. Every check is dated 1 Dec 2026, inside the
 * period `openCheckPicker` enters, unless `dates` gives it another day; `others` dates further records by ID.
 */
export async function prepareCheckPicker(
  page: Page,
  checkIds: readonly string[],
  dates: Record<string, string> = {},
  others: Record<string, Governing> = {},
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await mockPeriodPreview(page, {
    ...Object.fromEntries(checkIds.map((id) => [id, { date: dates[id] ?? "2026-12-01", kind: "checked" }])),
    ...others,
  });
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
}

/** Opens the create drawer from the page header and returns the time just before the press. */
export async function openEngagementDrawer(page: Page) {
  const openedAt = Date.now();
  await page.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Create audit engagement" })).toBeVisible();
  return openedAt;
}

/** Fills the engagement's title, type, period from 1 Nov 2026 and access dates. */
export async function fillEngagement(page: Page) {
  await page.getByLabel("Engagement title").fill("Northwind December sample");
  await chooseAuditType(page);
  await page.getByLabel("Audit period start").fill("2026-11-01");
  await page.getByLabel("Audit period end").fill("2026-12-31");
  await page.getByLabel("Access starts").fill("2026-12-01");
  await page.getByLabel("Access ends").fill("2027-12-31");
  await expect(page.getByRole("heading", { name: /Pin evidence selections/ })).toBeVisible();
}

/** Opens the engagement form on its check picker, as `prepareCheckPicker` routes it, with its fields filled. */
export async function openCheckPicker(
  page: Page,
  checkIds: readonly string[],
  dates: Record<string, string> = {},
  others: Record<string, Governing> = {},
) {
  await prepareCheckPicker(page, checkIds, dates, others);
  await openEngagementDrawer(page);
  await fillEngagement(page);
}

/**
 * Chooses the evidence source of the engagement's picker. The sources are one choice at a time, so a narrow drawer
 * shows each name in full. `scope` is the drawer; the list opens on the page.
 */
export async function chooseEvidenceSource(page: Page, source: string, scope: Page | Locator = page) {
  await scope.getByRole("combobox", { name: /^Evidence source/ }).click();
  await page.getByRole("option", { name: source, exact: true }).click();
}

/**
 * The selection tray shows its chosen items as one line of tokens, or only its count when they do not fit one line
 * (DESIGN.md pattern 9). This opens the count so the items can be read; it does nothing when the line shows them.
 */
export async function showTrayItems(scope: Page | Locator) {
  // The tray folds as soon as something is chosen that does not fit its line, so look once an item is in it.
  await expect(trayCount(scope)).not.toHaveText(/^0 of /);
  const count = scope.getByLabel("Selected items", { exact: true }).getByRole("button", { name: /^\d+ of \d+ selected$/ });
  if ((await count.count()) > 0 && (await count.getAttribute("aria-expanded")) === "false") await count.click();
}

/**
 * The tray's count line, "3 of 50 selected": the one live region that says it. When the line is folded the count is a
 * button, which carries an empty status of its own that this leaves out.
 */
export function trayCount(scope: Page | Locator): Locator {
  return scope.getByLabel("Selected items", { exact: true }).getByRole("status").filter({ hasText: /\d+ of \d+ selected$/ });
}
