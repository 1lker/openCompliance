import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const digestA = `sha256:${"a".repeat(64)}`;

const sampleCheck: Check = {
  id: "check-1",
  title: "Production change approval",
  description: "Verify independent approval before merge.",
  repository: "northwind/payments-api",
  checkedAt: "2026-10-12T10:15:00Z",
  status: "passed",
  rule: "Every production merge requires an independent approval.",
  observations: [],
};

const activeEngagement = {
  id: "eng-1",
  workspaceId: operator.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  assuranceType: "soc2_type2" as const,
  periodFrom: "2026-01-01",
  periodUntil: "2026-12-31",
  periodState: "in_progress" as const,
  accessStartsOn: "2026-11-01",
  accessEndsOn: "2027-03-31",
  auditorFirm: "Halden & Partners LLP",
  frameworkPack: { origin: "shipped" as const, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" },
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  revokedAt: null,
  revokedByMemberId: null,
  activeReviewers: 2,
  removedReviewers: 0,
  reviewItems: 4,
  itemsToReview: 2,
  invitedByDisplayName: "Priya Shah",
};

const secondEngagement = {
  ...activeEngagement,
  id: "eng-2",
  title: "ISO 27001 surveillance audit",
  itemsToReview: 1,
  reviewItems: 3,
};

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, access);
}

async function mockControlsRoute(page: Page) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [], nextBefore: null },
  }));
  await page.route(/\/api\/starter-controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, version: 1, name: "Starter controls", note: "", packs: [], entries: [], mappingUpdates: [] },
  }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [], nextBefore: null },
  }));
}

test("failed page turn keeps page 1 with error banner and Retry without duplicating cursors", async ({ page }) => {
  await mockSession(page, operator);
  let pageTwoAttempts = 0;
  const requestedAfters: Array<string | null> = [];
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    requestedAfters.push(after);
    if (after === "eng-1") {
      pageTwoAttempts += 1;
      if (pageTwoAttempts <= 2) {
        return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
      }
      return route.fulfill({ json: { access: operator, engagements: [secondEngagement], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: "eng-1" } });
  });

  await page.goto("/audit-engagements");
  const table = page.getByRole("table", { name: "Engagements" });
  const pager = page.getByRole("navigation", { name: "Audit engagement pages" });
  const prevButton = pager.getByRole("button", { name: "Previous" });
  const nextButton = pager.getByRole("button", { name: "Next" });

  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(nextButton).toBeEnabled();

  // First Next fails: stay on page 1 with page 1 rows, no ?after= committed, and show status refresh banner with Retry.
  await nextButton.click();
  const banner = page.getByRole("status").filter({ hasText: "Could not load" });
  const retryButton = page.getByRole("button", { name: "Retry", exact: true });
  await expect(banner).toBeVisible();
  await expect(retryButton).toBeVisible();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(nextButton).toBeEnabled();

  // Clicking Next again retries page 2 without advancing to page 3 or pushing a duplicate cursor.
  await nextButton.click();
  await expect.poll(() => pageTwoAttempts).toBe(2);
  await expect(banner).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  // Clicking Retry succeeds, commits page 2 in the URL, and Previous returns to page 1 in a single click.
  await retryButton.click();
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();
  await expect(banner).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await expect(prevButton).toBeEnabled();
  await expect(nextButton).toBeDisabled();

  await prevButton.click();
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(prevButton).toBeDisabled();
  expect(requestedAfters.filter((value) => value === "eng-1")).toHaveLength(3);
});

test("empty second page and 404 stale removal on page 2 keep Pagination and Previous", async ({ page }) => {
  await mockSession(page, operator);
  let pageTwoMode: "empty" | "one-row" = "empty";
  let engTwoRemoved = false;

  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "eng-1") {
      const rows = pageTwoMode === "one-row" && !engTwoRemoved ? [secondEngagement] : [];
      return route.fulfill({ json: { access: operator, engagements: rows, nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: "eng-1" } });
  });
  await page.route("**/api/audit-engagements/eng-2", (route) => {
    engTwoRemoved = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/audit-engagements");
  const pager = page.getByRole("navigation", { name: "Audit engagement pages" });
  const prevButton = pager.getByRole("button", { name: "Previous" });
  const nextButton = pager.getByRole("button", { name: "Next" });

  // Part 1: API returns an empty second page — never show first-run empty state, keep Pagination + Previous.
  await nextButton.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await expect(page.getByText("No audit engagements yet")).toHaveCount(0);
  await expect(pager).toBeVisible();
  await expect(prevButton).toBeEnabled();

  await prevButton.click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(page.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();

  // Part 2: Sole row on page 2 returns 404 in EngagementPeek, removing it and refetching an empty page 2.
  pageTwoMode = "one-row";
  await nextButton.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  const secondRowLink = page.getByRole("table", { name: "Engagements" })
    .getByRole("link", { name: secondEngagement.title, exact: true });
  await expect(secondRowLink).toBeVisible();

  await secondRowLink.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1&peek=eng-2$/);
  const peek = page.getByRole("dialog");
  await expect(peek.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await expect(page.getByText("No audit engagements yet")).toHaveCount(0);
  await expect(pager).toBeVisible();
  await expect(prevButton).toBeEnabled();

  await prevButton.click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(page.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
});

test("reloading on page 2 keeps the after cursor in the URL via replace history and Previous returns to page 1", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlsRoute(page);
  const requestedAfters: Array<string | null> = [];
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    requestedAfters.push(after);
    if (after === "eng-1") {
      return route.fulfill({ json: { access: operator, engagements: [secondEngagement], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: "eng-1" } });
  });

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();
  await page.getByRole("link", { name: "Audits", exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  const table = page.getByRole("table", { name: "Engagements" });
  const pager = page.getByRole("navigation", { name: "Audit engagement pages" });
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();

  await pager.getByRole("button", { name: "Next" }).click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();

  // Reloading preserves page 2 via ?after=eng-1 and Previous returns to page 1.
  requestedAfters.length = 0;
  await page.reload();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();
  expect(requestedAfters).toContain("eng-1");

  await pager.getByRole("button", { name: "Previous" }).click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();

  // Paging used replace history, so Browser Back leaves /audit-engagements directly for /controls.
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
});

test("EngagementPeek handles 500 with Retry recovery and 404 with stale row removal", async ({ page }) => {
  await mockSession(page, operator);
  let engOneAttempts = 0;
  let engTwoMissing = false;

  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      engagements: engTwoMissing ? [activeEngagement] : [activeEngagement, secondEngagement],
      nextAfter: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => {
    engOneAttempts += 1;
    if (engOneAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "temporary_unavailable" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        engagement: activeEngagement,
        reviewers: [],
        selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
        reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-2", (route) => {
    engTwoMissing = true;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/audit-engagements");
  const table = page.getByRole("table", { name: "Engagements" });

  // 500 error in peek shows alert + Retry and recovers on Retry.
  await table.getByRole("link", { name: activeEngagement.title, exact: true }).click();
  const firstPeek = page.getByRole("dialog", { name: activeEngagement.title });
  await expect(firstPeek).toBeVisible();
  const peekAlert = firstPeek.getByRole("alert").filter({ hasText: "Could not load this audit engagement." });
  await expect(peekAlert).toBeVisible();
  await firstPeek.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(peekAlert).toHaveCount(0);
  await expect(firstPeek.getByRole("link", { name: "Selected evidence", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(firstPeek).toHaveCount(0);

  // 404 in peek shows "Engagement unavailable" and removes the stale row from the register table.
  await table.getByRole("link", { name: secondEngagement.title, exact: true }).click();
  const missingPeek = page.getByRole("dialog");
  await expect(missingPeek.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
  await expect(missingPeek.getByRole("link", { name: "Open full record" })).toHaveCount(0);
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toHaveCount(0);
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
});
