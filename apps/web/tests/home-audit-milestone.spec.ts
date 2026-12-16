import { expect, test, type Locator, type Page } from "@playwright/test";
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
    dueToday: emptyGroup,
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
  await page.route("**/api/my-work?scope=everyone", (route) => route.fulfill({
    json: { ...emptyMyWork, access, scope: "everyone" },
  }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({ json: { access, events: [], nextBefore: null } }));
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

test("names the nearest open audit engagement milestone on Home", async ({ page }) => {
  await routeHome(page, operator, {
    engagementId: "eng-2026-soc2",
    engagementTitle: "2026 SOC 2 Type 2",
    kind: "period_ends",
    date: "2027-01-01",
  });
  await page.goto("/");

  const main = page.getByRole("main");
  await expect(homeHeader(page)).toBeVisible();
  await expect(main).toContainText("2026 SOC 2 Type 2");
  await expect(main).toContainText("31 Dec 2026");
  // Never print raw ISO dates, exclusive end dates, or raw workspace IDs in the Home milestone.
  await expect(main).not.toContainText("2027-01-01");
  await expect(main).not.toContainText("1 Jan 2027");
  await expect(main).not.toContainText(operator.workspaceId);
});

test("uses the server day for the inclusive end and keeps the milestone beside matching review totals", async ({ page }) => {
  // The browser is already in January. The server still has one day until 31 December.
  await page.clock.setFixedTime(new Date("2027-01-02T00:00:00Z"));
  const milestone = {
    engagementId: "eng-dec", engagementTitle: "December review", kind: "period_ends", date: "2027-01-01",
  } as const;
  await routeHome(page, operator, milestone);
  // The queue Home reads (the team's, for a program manager) carries the server's day.
  await page.route(/\/api\/my-work(?:\?scope=everyone)?$/, (route) => route.fulfill({
    json: { ...emptyMyWork, asOf: "2026-12-30T23:59:00Z" },
  }));
  const audit = {
    id: milestone.engagementId, title: milestone.engagementTitle, workspaceId: operator.workspaceId,
    state: "in_review", periodState: "in_progress", periodFrom: "2026-12-01", periodUntil: milestone.date,
    createdByMemberId: operator.memberId, createdBy: { id: operator.memberId, displayName: "Priya Shah" },
    createdAt: "2026-12-01T10:00:00Z", accessStartsOn: null, accessEndsOn: null,
    releasedAt: null, completedAt: null, activeReviewers: 1, removedReviewers: 0, invitedByDisplayName: null,
    reviewItems: 4, itemsToReview: 1, reviewedItems: 2, flaggedItems: 1,
  };
  await page.route("**/api/audit-engagements?*", (route) => route.fulfill({
    json: { access: operator, engagements: [{ ...audit, id: "other", reviewedItems: 0 }, audit], nextAfter: null },
  }));
  await page.goto("/");
  const nextAudit = page.getByRole("region", { name: "Next audit", exact: true });
  await expect(nextAudit).toContainText("2 of 3 reviewed");
  await expect(nextAudit).toContainText("1 flagged");
  await expect(nextAudit.getByText("1 day left", { exact: true })).toBeVisible();
  await expect(nextAudit.getByText("Period ends 31 Dec 2026", { exact: true })).toBeVisible();
  await expect(nextAudit).not.toContainText("1 Dec 2026 –");
});

test("states the next audit before the work on a phone and beside it from 1024 px", { tag: "@narrow" }, async ({ page }) => {
  const milestone = {
    engagementId: "eng-dec", engagementTitle: "December review", kind: "period_ends", date: "2027-01-01",
  } as const;
  await routeHome(page, operator, milestone);
  await page.goto("/");
  const nextAudit = page.getByRole("region", { name: "Next audit", exact: true });
  const queue = page.getByRole("region", { name: "Needs attention", exact: true });
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(nextAudit).toBeVisible();
  await expect(queue).toBeVisible();
  const [audit, work, facts] = await Promise.all([nextAudit, queue, coverage].map((region) => region.boundingBox()));
  const wide = (page.viewportSize()?.width ?? 0) >= 1024;
  if (wide) {
    // The facts column sits beside the work: the next audit heads it, the checks follow under it.
    expect(audit!.x).toBeGreaterThan(work!.x + work!.width - 1);
    expect(facts!.x).toBe(audit!.x);
    expect(facts!.y).toBeGreaterThan(audit!.y);
  } else {
    // One column: the next audit, then the work, then the checks and frameworks.
    expect(audit!.y).toBeLessThan(work!.y);
    expect(work!.y).toBeLessThan(facts!.y);
  }
});

test("starts the work where the next audit starts when no audit is due, with no empty row above it", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const milestone = {
    engagementId: "eng-dec", engagementTitle: "December review", kind: "period_ends", date: "2027-01-01",
  } as const;
  await routeHome(page, operator, milestone);
  await page.goto("/");
  const queue = page.getByRole("region", { name: "Needs attention", exact: true });
  await expect(page.getByRole("region", { name: "Next audit", exact: true })).toBeVisible();
  const top = async (region: Locator) => (await region.boundingBox())!.y;
  // The first block under the header, whichever it is: the next audit on a phone, the work from 1024 px.
  const first = Math.min(await top(page.getByRole("region", { name: "Next audit", exact: true })), await top(queue));

  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.reload();
  await expect(queue).toBeVisible();
  await expect(page.getByRole("region", { name: "Next audit", exact: true })).toHaveCount(0);
  expect(await top(queue)).toBeCloseTo(first, 0);
});

test("tabs down the work, then the next audit, then the checks on a wide screen", async ({ page }) => {
  const milestone = {
    engagementId: "eng-dec", engagementTitle: "December review", kind: "period_ends", date: "2027-01-01",
  } as const;
  await routeHome(page, operator, milestone);
  await page.route("**/api/overview", (route) => route.fulfill({
    json: { ...overviewFor(operator, milestone), total: 2, passed: 1, failed: 1 },
  }));
  const request = {
    kind: "evidence_request", primaryAction: "upload_evidence", id: "301", parentId: "701", revision: null, checkId: null,
    evidenceRevisionDigest: null, title: "Upload the change record", detail: null, dueOn: "2026-12-01", waitingSince: null, count: 1,
  } as const;
  const work = { ...emptyMyWork, groups: { ...emptyMyWork.groups, overdue: { total: 1, items: [request], nextCursor: null } } };
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: work }));
  await page.goto("/");
  const queue = page.getByRole("region", { name: "Needs attention", exact: true });
  await expect(queue.getByRole("link", { name: request.title, exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Next audit", exact: true })).toBeVisible();

  // Starting in the queue, Tab never goes back to it from the next audit, which sits above the checks in the end column.
  await queue.getByRole("link", { name: /^(View all|All \d+ open)$/ }).focus();
  const places: string[] = [];
  for (let step = 0; step < 14; step += 1) {
    await page.keyboard.press("Tab");
    places.push(await page.evaluate(() => {
      const section = document.activeElement?.closest("section");
      const heading = section?.getAttribute("aria-labelledby");
      return (heading ? document.getElementById(heading)?.textContent : section?.getAttribute("aria-label")) ?? "";
    }));
  }
  const visited = places.filter((place, index) => place !== places[index - 1]);
  expect(visited.slice(0, 3)).toEqual(["Needs attention", "Next audit", "Checks"]);
  expect(visited.filter((place) => place === "Needs attention")).toHaveLength(1);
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
  const main = page.getByRole("main");
  await expect(main).toContainText("SOC 2 Type 1 readiness");
  await expect(main).toContainText("15 Jan 2027");
  await expect(main).not.toContainText("2027-01-15");

  milestone = {
    engagementId: "eng-fieldwork",
    engagementTitle: "Q1 ISO 27001 audit",
    kind: "access_ends",
    date: "2027-02-10",
  };
  await page.reload();
  await expect(main).toContainText("Q1 ISO 27001 audit");
  await expect(main).toContainText("10 Feb 2027");
  await expect(main).not.toContainText("SOC 2 Type 1 readiness");
});

test("opens the engagement from its title under Next audit for a member who can open engagements, and only names it for one who cannot", async ({ page }) => {
  const milestone: NextAuditMilestone = {
    engagementId: "eng-2026-soc2",
    engagementTitle: "2026 SOC 2 Type 2",
    kind: "period_ends",
    date: "2027-01-01",
  };
  await routeHome(page, operator, milestone);
  await page.goto("/");
  const nextAudit = page.getByRole("region", { name: "Next audit", exact: true });
  await expect(nextAudit.getByText("Period ends 31 Dec 2026", { exact: true })).toBeVisible();
  await nextAudit.getByRole("link", { name: "2026 SOC 2 Type 2", exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements\?engagement=eng-2026-soc2$/);

  // A control owner cannot open engagements: the tile still names the audit and its date, with no link.
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, controlOwner, milestone);
  let summaryReads = 0;
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/audit-engagements") summaryReads += 1;
  });
  await page.goto("/");
  const ownerAudit = page.getByRole("region", { name: "Next audit", exact: true });
  await expect(ownerAudit).toContainText("2026 SOC 2 Type 2");
  await expect(ownerAudit).toContainText("31 Dec 2026");
  await expect(ownerAudit.getByRole("link")).toHaveCount(0);
  expect(summaryReads).toBe(0);
});

test("falls back cleanly with a quiet title-only header when no open audit engagement milestone is returned", async ({ page }) => {
  await routeHome(page, operator);
  await page.goto("/");

  const header = homeHeader(page);
  const main = page.getByRole("main");
  await expect(header).toHaveText("Home");
  await expect(main).not.toContainText(/next audit milestone/i);
  await expect(main).not.toContainText(operator.workspaceId);
  await expect(main).not.toContainText("undefined");
});

test("omits the audit milestone in the demo workspace even when the read carries one", async ({ page }) => {
  const demoOperator: WorkspaceAccess = { ...operator, workspaceId: "demo" };
  await routeHome(page, demoOperator, {
    engagementId: "eng-demo",
    engagementTitle: "Example SOC 2 Type 2",
    kind: "period_ends",
    date: "2026-12-31",
  });
  await page.goto("/");

  const header = homeHeader(page);
  const main = page.getByRole("main");
  await expect(header).toHaveText("Home");
  await expect(main).not.toContainText(/next audit milestone/i);
  await expect(main).not.toContainText("Example SOC 2 Type 2");
  await expect(main).not.toContainText("31 Dec 2026");
});
