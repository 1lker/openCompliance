import { expect, test, type Page } from "@playwright/test";
import type { NextAuditMilestone, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork } from "../src/my-work/transport";

const operator: WorkspaceAccess = {
  workspaceId: "ws-northwind-01",
  memberId: "priya-shah",
  role: "operator",
};

const emptyGroup = { total: 0, items: [], nextCursor: null };

const emptyMyWork: MyWork = {
  access: operator,
  asOf: "2026-12-09T09:00:00Z",
  dueSoonDays: 7,
  asked: ["control_review", "evidence_request"],
  groups: {
    overdue: emptyGroup,
    dueSoon: emptyGroup,
    upcoming: emptyGroup,
    waiting: emptyGroup,
    noDate: emptyGroup,
  },
};

function overviewFor(access: WorkspaceAccess, nextAuditMilestone?: NextAuditMilestone): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    repositoryCount: 0,
    tenantCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
    ...(nextAuditMilestone ? { nextAuditMilestone } : {}),
  };
}

async function routeHome(page: Page, access: WorkspaceAccess, nextAuditMilestone?: NextAuditMilestone) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access, nextAuditMilestone) }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: { ...emptyMyWork, access } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({ json: { access, events: [], nextBefore: null } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access, scope: "mine", asOf: "2026-12-09", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access, entries: [], nextBefore: null } }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-09T09:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null },
  }));
}

function homeHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "Home", exact: true }) });
}

test("names the nearest open audit engagement milestone in Home's description", async ({ page }) => {
  await routeHome(page, operator, {
    engagementId: "eng-2026-soc2",
    engagementTitle: "2026 SOC 2 Type 2",
    kind: "period_ends",
    date: "2027-01-01",
  });
  await page.goto("/");

  const header = homeHeader(page);
  await expect(header).toBeVisible();
  await expect(header).toContainText("2026 SOC 2 Type 2");
  await expect(header).toContainText("31 Dec 2026");
  // Never print raw ISO dates, exclusive end dates, or raw workspace IDs in the Home description.
  await expect(header).not.toContainText("2027-01-01");
  await expect(header).not.toContainText("1 Jan 2027");
  await expect(header).not.toContainText(operator.workspaceId);
});

test("formats a point-in-time audit milestone and updates when access end is nearest", async ({ page }) => {
  let milestone: NextAuditMilestone = {
    engagementId: "eng-type1",
    engagementTitle: "SOC 2 Type 1 readiness",
    kind: "as_of",
    date: "2027-01-15",
  };
  await routeHome(page, operator);
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator, milestone) }));

  await page.goto("/");
  const header = homeHeader(page);
  await expect(header).toContainText("SOC 2 Type 1 readiness");
  await expect(header).toContainText("15 Jan 2027");
  await expect(header).not.toContainText("2027-01-15");

  milestone = {
    engagementId: "eng-fieldwork",
    engagementTitle: "Q1 ISO 27001 audit",
    kind: "access_ends",
    date: "2027-02-10",
  };
  await page.reload();
  await expect(header).toContainText("Q1 ISO 27001 audit");
  await expect(header).toContainText("10 Feb 2027");
  await expect(header).not.toContainText("SOC 2 Type 1 readiness");
});

test("falls back cleanly when no open audit engagement milestone is returned", async ({ page }) => {
  await routeHome(page, operator);
  await page.goto("/");

  const header = homeHeader(page);
  await expect(header).toBeVisible();
  await expect(header).toContainText(/coverage/i);
  await expect(header).not.toContainText(/next audit milestone/i);
  await expect(header).not.toContainText(operator.workspaceId);
  await expect(header).not.toContainText("undefined");
});

test("keeps the demo workspace description even when the read carries an audit milestone", async ({ page }) => {
  const demoOperator: WorkspaceAccess = { ...operator, workspaceId: "demo" };
  await routeHome(page, demoOperator, {
    engagementId: "eng-demo",
    engagementTitle: "Example SOC 2 Type 2",
    kind: "period_ends",
    date: "2026-12-31",
  });
  await page.goto("/");

  const header = homeHeader(page);
  await expect(header).toBeVisible();
  await expect(header).toContainText(/coverage/i);
  await expect(header).not.toContainText(/next audit milestone/i);
  await expect(header).not.toContainText("Example SOC 2 Type 2");
  await expect(header).not.toContainText("31 Dec 2026");
});
