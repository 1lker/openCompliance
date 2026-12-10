import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { CollectionWindow } from "../src/audit-engagements/githubWindowTransport";
import { exceptionReasons, type CheckException } from "../src/check-exceptions/transport";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { makeHandoffPreview, routeHandoffPreview } from "./support/handoffPreview";
import { person } from "./support/people";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");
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

const completedAndRevoked = {
  ...activeEngagement,
  id: "eng-both",
  title: "Archived Q2 review",
  state: "completed" as const,
  completedAt: "2026-07-05T12:00:00Z",
  completedBy: priya,
  revokedAt: "2026-07-06T12:00:00Z",
  revokedByMemberId: operator.memberId,
  revokedBy: priya,
};

const windowData: CollectionWindow = {
  collectionRunId: "18",
  installationId: "991234",
  repositoryId: "770011",
  windowFrom: "2026-10-12T00:00:00Z",
  windowUntil: "2026-10-13T00:00:00Z",
  recordedAt: "2026-10-14T12:00:00Z",
  populationCount: 2,
  sourceCoverage: "complete",
};

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, access);
}

test("operator opens engagements via peek then full record page, pages with Pagination, and revokes from MoreMenu", async ({ page }) => {
  await mockSession(page, operator);
  const pageCursors: Array<string | null> = [];
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    pageCursors.push(after);
    if (after === "eng-1") {
      return route.fulfill({ json: { access: operator, engagements: [secondEngagement], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: "eng-1" } });
  });
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: activeEngagement,
      reviewers: [
        {
          memberId: reviewer.memberId,
          displayName: "Daniel Okafor",
          lead: true,
          signedIn: true,
          invitedAt: "2026-11-01T09:00:00Z",
          invitedByMemberId: operator.memberId,
          invitedByDisplayName: "Priya Shah",
          removedAt: null,
          removedByDisplayName: null,
        },
      ],
      selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-both", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: completedAndRevoked,
      reviewers: [],
      selections: [],
      reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/*/checks/*/revisions/*", (route) => route.fulfill({
    json: { access: operator, evidenceRevisionDigest: digestA, captureDigest: null, evidence: sampleCheck, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/*/feedback*", (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));

  await page.goto("/audit-engagements");
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Create engagement" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load more engagements" })).toHaveCount(0);

  // Rows are real links with peek hrefs, never buttons.
  const table = page.getByRole("table", { name: "Engagements" });
  const rowLink = table.getByRole("link", { name: activeEngagement.title, exact: true });
  await expect(rowLink).toHaveAttribute("href", "/audits/engagements?peek=eng-1");
  await expect(table.getByRole("button")).toHaveCount(0);

  // Pagination moves forward with cursor and back to page 1.
  const pager = page.getByRole("navigation", { name: "Audit engagement pages" });
  await pager.getByRole("button", { name: "Next" }).click();
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();
  expect(pageCursors).toContain("eng-1");
  await pager.getByRole("button", { name: "Previous" }).click();
  await expect(rowLink).toBeVisible();

  // Clicking the row title opens the side peek over the register with ?peek=eng-1.
  await rowLink.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?peek=eng-1$/);
  const peek = page.getByRole("dialog", { name: activeEngagement.title });
  await expect(peek).toBeVisible();
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toHaveAttribute("href", "/audits/engagements?engagement=eng-1");
  await expect(peek.getByRole("button", { name: "Export handoff", exact: true })).toBeVisible();

  // Escape closes the peek and restores the register URL.
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  // Re-open peek and follow Open full record to the full record page.
  await rowLink.click();
  await page.getByRole("dialog", { name: activeEngagement.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements\?engagement=eng-1$/);
  await expect(page.getByRole("heading", { name: activeEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Back to engagements" })).toHaveCount(0);
  const crumbs = page.getByRole("navigation", { name: "Audit engagement navigation" });
  await expect(crumbs.getByRole("link", { name: "Audit engagements", exact: true })).toHaveAttribute("href", "/audits/engagements");

  // Revoke stays inside MoreMenu, never as a visible header button; Invite reviewer sits in Audit team.
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);
  await page.getByRole("button", { name: "More engagement actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Revoke engagement", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("region", { name: "Overview", exact: true }).getByRole("link", { name: "Audit team", exact: true }).click();
  const team = page.getByRole("region", { name: "Audit team", exact: true });
  await expect(team.getByRole("button", { name: "Invite reviewer", exact: true })).toBeVisible();

  // Completed + revoked engagement never shows Completed beside revoked state.
  await page.goto("/audit-engagements?engagement=eng-both");
  await expect(page.getByRole("heading", { name: completedAndRevoked.title, level: 1 })).toBeVisible();
  await expect(page.getByText("Revoked", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Completed", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Engagement completed")).toHaveCount(0);
});

test("reviewer start list rows are real links with period and review counts and page via Pagination", async ({ page }) => {
  await mockSession(page, reviewer);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "eng-2") {
      return route.fulfill({
        json: {
          access: reviewer,
          engagements: [{ ...activeEngagement, id: "eng-3", title: "Q4 PCI review", itemsToReview: 5, reviewItems: 5 }],
          nextAfter: null,
        },
      });
    }
    return route.fulfill({
      json: {
        access: reviewer,
        engagements: [activeEngagement, secondEngagement],
        nextAfter: "eng-2",
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-2", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: secondEngagement,
      reviewers: [],
      selections: [],
      reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-2/feedback*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto("/audit-engagements");
  const start = page.getByRole("region", { name: "Your engagements" });
  await expect(start).toBeVisible();
  await expect(page.getByRole("button", { name: "Load more engagements" })).toHaveCount(0);

  // Rows are real links, never buttons.
  const list = start.getByRole("list");
  await expect(list.getByRole("button")).toHaveCount(0);
  const secondLink = list.getByRole("link", { name: secondEngagement.title, exact: true });
  await expect(secondLink).toHaveAttribute("href", "/audits/engagements?engagement=eng-2");
  await expect(list).toContainText("2 items to review");
  await expect(list).toContainText("1 item to review");

  // Pagination loads page 2 and returns to page 1.
  const pager = start.getByRole("navigation", { name: "Your engagement pages" });
  await pager.getByRole("button", { name: "Next" }).click();
  await expect(list.getByRole("link", { name: "Q4 PCI review", exact: true })).toHaveAttribute("href", "/audits/engagements?engagement=eng-3");
  await pager.getByRole("button", { name: "Previous" }).click();

  await secondLink.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?engagement=eng-2$/);
  await expect(page.getByRole("heading", { name: secondEngagement.title, level: 1 })).toBeVisible();
});

test("feedback ledger moves row actions into MoreMenu and reviewer feedback forms open in drawers", async ({ page }) => {
  await mockSession(page, reviewer);
  const posts: Array<Record<string, unknown>> = [];
  const followUp = {
    id: "10",
    kind: "follow_up",
    selection: { kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA },
    followUpId: null,
    disposition: null,
    message: "Please confirm branch protection on release branches.",
    authorMemberId: reviewer.memberId,
    authorDisplayName: "Daniel Okafor",
    author: daniel,
    authorRole: "reviewer",
    recordedAt: "2026-11-10T10:00:00Z",
  };
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, engagements: [activeEngagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: activeEngagement,
      reviewers: [],
      selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
      githubWindowSample: { window: windowData, samples: [{ checkId: sampleCheck.id, evidenceRevisionDigest: digestA }] },
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) => route.fulfill({
    json: { access: reviewer, evidenceRevisionDigest: digestA, captureDigest: null, evidence: sampleCheck, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback/10*", (route) => route.fulfill({
    json: { access: reviewer, followUp, resolved: false, entries: [], nextBefore: null },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Record<string, unknown>;
      posts.push(body);
      return route.fulfill({
        status: 201,
        json: {
          id: String(20 + posts.length),
          kind: body.action,
          selection: body.selection,
          followUpId: null,
          disposition: body.disposition ?? null,
          message: body.rationale ?? body.prompt ?? null,
          authorMemberId: reviewer.memberId,
          authorDisplayName: "Daniel Okafor",
          author: daniel,
          authorRole: "reviewer",
          recordedAt: "2026-11-11T10:00:00Z",
        },
      });
    }
    return route.fulfill({ json: { access: reviewer, entries: [followUp], nextBefore: null } });
  });

  await page.goto("/audit-engagements?engagement=eng-1&section=governance");

  // GitHub collection window keeps technical IDs collapsed until expanded.
  const ghWindow = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await expect(ghWindow).toContainText("Window start");
  await expect(ghWindow).toContainText("Population");
  await expect(ghWindow.getByText(windowData.collectionRunId, { exact: true })).toBeHidden();
  await ghWindow.getByRole("button", { name: "Collection identifiers" }).click();
  await expect(ghWindow.getByText(windowData.collectionRunId, { exact: true })).toBeVisible();

  // Feedback ledger places Inspect and Open thread inside row MoreMenu, with no "Item:" prefix.
  const engagementNav = page.getByRole("navigation", { name: "Audit engagement sections", exact: true });
  await engagementNav.getByRole("link", { name: /^Reviewer feedback/ }).click();
  const ledger = page.getByRole("region", { name: "Feedback ledger", exact: true });
  await expect(ledger).toContainText("Daniel Okafor");
  await expect(ledger).toContainText(sampleCheck.title);
  await expect(ledger).not.toContainText("Item:");
  await expect(ledger.getByRole("button", { name: /^Open thread / })).toHaveCount(0);
  await expect(ledger.getByRole("button", { name: /^Inspect / })).toHaveCount(0);
  await ledger.getByRole("button", { name: `Actions for Follow-up question on ${sampleCheck.title}` }).click();
  await page.getByRole("menuitem", { name: "Open thread 10", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Follow-up thread" })).toBeVisible();

  // Reviewer feedback forms are drawers opened from buttons, not inline forms on the page.
  await engagementNav.getByRole("link", { name: /^Selected evidence/ }).click();
  await expect(page.getByLabel("Disposition rationale")).toBeHidden();
  await expect(page.getByLabel("Follow-up prompt")).toBeHidden();

  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await dispDrawer.getByLabel("Disposition rationale").fill("Independent approval verified.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(dispDrawer).toHaveCount(0);

  await page.getByRole("button", { name: "Open follow-up", exact: true }).click();
  const followDrawer = page.getByRole("dialog", { name: "Open follow-up question" });
  await followDrawer.getByLabel("Follow-up prompt").fill("Provide commit hash for hotfix.");
  await followDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
  await expect(followDrawer).toHaveCount(0);

  expect(posts.map((post) => post.action)).toEqual(["disposition", "follow_up"]);
});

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

  // First Next fails: stay on page 1 with page 1 rows, no ?after= committed, and show error alert with Retry.
  await nextButton.click();
  const alert = page.getByRole("alert").filter({ hasText: "Could not load" });
  const retryButton = page.getByRole("button", { name: "Retry", exact: true });
  await expect(alert).toBeVisible();
  await expect(retryButton).toBeVisible();
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await expect(table.getByRole("link", { name: activeEngagement.title, exact: true })).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(nextButton).toBeEnabled();

  // Clicking Next again retries page 2 without advancing to page 3 or pushing a duplicate cursor.
  await nextButton.click();
  await expect.poll(() => pageTwoAttempts).toBe(2);
  await expect(alert).toBeVisible();
  await expect(prevButton).toBeDisabled();
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  // Clicking Retry succeeds, commits page 2 in the URL, and Previous returns to page 1 in a single click.
  await retryButton.click();
  await expect(table.getByRole("link", { name: secondEngagement.title, exact: true })).toBeVisible();
  await expect(alert).toHaveCount(0);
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

test("Browser Back closes an open peek and never reopens a peek closed via Escape or Close", async ({ page }) => {
  await mockSession(page, operator);
  await mockControlsRoute(page);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "eng-1") {
      return route.fulfill({ json: { access: operator, engagements: [secondEngagement], nextAfter: null } });
    }
    return route.fulfill({ json: { access: operator, engagements: [activeEngagement], nextAfter: "eng-1" } });
  });
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: activeEngagement,
      reviewers: [],
      selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-2", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: secondEngagement,
      reviewers: [],
      selections: [],
      reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
    },
  }));

  await page.goto("/controls");
  await expect(page.getByRole("heading", { name: "Controls", level: 1 })).toBeVisible();
  await page.getByRole("link", { name: "Audits", exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  const table = page.getByRole("table", { name: "Engagements" });
  const rowLink = table.getByRole("link", { name: activeEngagement.title, exact: true });
  const peek = page.getByRole("dialog", { name: activeEngagement.title });

  // Browser Back while peek is open closes the peek and stays on /audit-engagements.
  await rowLink.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?peek=eng-1$/);
  await expect(peek).toBeVisible();
  await page.goBack();
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements$/);

  // Closing via Escape leaves no duplicate history entry: Browser Back returns to /controls, never reopening peek.
  await rowLink.click();
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(peek).toHaveCount(0);

  // Closing via the header Close button also leaves no duplicate history entry (including when paged via ?after=).
  await page.getByRole("link", { name: "Audits", exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement pages" }).getByRole("button", { name: "Next" }).click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await table.getByRole("link", { name: secondEngagement.title, exact: true }).click();
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1&peek=eng-2$/);
  const secondPeek = page.getByRole("dialog", { name: secondEngagement.title });
  await expect(secondPeek).toBeVisible();
  await secondPeek.getByRole("button", { name: "Close" }).click();
  await expect(secondPeek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements\?after=eng-1$/);
  await page.goBack();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(secondPeek).toHaveCount(0);

  // Direct deep-link ?peek= dismisses cleanly via replace without leaving /audit-engagements.
  await page.goto("/audit-engagements?peek=eng-1");
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audits\/engagements$/);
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

test("EngagementPeek preserves the Package exported toast when closing the export drawer", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, engagements: [activeEngagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: activeEngagement,
      reviewers: [],
      selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/exports", (route) => route.fulfill({
    json: { access: operator, signingConfigured: true, signingFingerprint: null, exports: [], nextAfter: null },
  }));
  await routeHandoffPreview(page, "eng-1", makeHandoffPreview(operator, { sections: { checks: 1 } }));
  await page.route("**/api/audit-engagements/eng-1/export", (route) => route.fulfill({
    status: 200,
    contentType: "application/zip",
    body: Buffer.from("PK\u0005\u0006"),
  }));

  await page.goto("/audit-engagements?peek=eng-1");
  const peek = page.getByRole("dialog", { name: activeEngagement.title });
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: "Export handoff", exact: true }).click();
  const exportDrawer = page.getByRole("dialog", { name: "Export handoff package" });
  await expect(exportDrawer).toBeVisible();

  const exportButton = exportDrawer.getByRole("button", { name: "Export package", exact: true });
  await expect(exportButton).toBeEnabled();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    exportButton.click(),
  ]);
  expect(download.suggestedFilename()).toBe("open-compliance-audit-handoff.zip");

  const toast = page.getByLabel("Notifications").getByText("Package exported", { exact: true });
  await expect(toast).toBeVisible();

  // Closing the export drawer returns to EngagementPeek without clearing the confirmation toast.
  await exportDrawer.getByRole("button", { name: "Close" }).click();
  await expect(exportDrawer).toHaveCount(0);
  await expect(peek).toBeVisible();
  await expect(toast).toBeVisible();

  // Opening the export drawer again clears prior toasts so they do not cover the drawer footer.
  await peek.getByRole("button", { name: "Export handoff", exact: true }).click();
  await expect(exportDrawer).toBeVisible();
  await expect(toast).toHaveCount(0);
});

test("EngagementPeek Open full record opens in-app on plain click and leaves modified clicks to the browser", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, engagements: [activeEngagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: operator,
      engagement: activeEngagement,
      reviewers: [],
      selections: [{ kind: "check", checkId: sampleCheck.id, evidenceRevisionDigest: digestA, title: sampleCheck.title }],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) => route.fulfill({
    json: { access: operator, evidenceRevisionDigest: digestA, captureDigest: null, evidence: sampleCheck, exception: null, coveredBy: null },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));

  await page.goto("/audit-engagements?peek=eng-1");
  const peek = page.getByRole("dialog", { name: activeEngagement.title });
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toBeVisible();
  await expect(openFull).toHaveAttribute("href", "/audits/engagements?engagement=eng-1");

  // Modified and non-primary clicks are left to the browser (default not prevented, peek stays open).
  await page.evaluate(() => {
    const state = window as Window & { __peekOpenPrevented?: boolean | null; __spaMarker?: string };
    state.__peekOpenPrevented = null;
    state.__spaMarker = "kept";
    window.addEventListener("click", (event) => {
      state.__peekOpenPrevented = event.defaultPrevented;
      event.preventDefault();
    }, { once: true });
  });
  await openFull.click({ modifiers: ["ControlOrMeta"] });
  expect(await page.evaluate(() => (window as Window & { __peekOpenPrevented?: boolean | null }).__peekOpenPrevented)).toBe(false);
  await expect(peek).toBeVisible();
  await expect(page).toHaveURL(/\/audits\/engagements\?peek=eng-1$/);

  for (const init of [
    { metaKey: true },
    { ctrlKey: true },
    { shiftKey: true },
    { altKey: true },
    { button: 1 },
  ] as const) {
    const prevented = await openFull.evaluate((anchor, options) => {
      let preventedByApp = false;
      window.addEventListener("click", (event) => {
        preventedByApp = event.defaultPrevented;
        event.preventDefault();
      }, { once: true });
      anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, ...options }));
      return preventedByApp;
    }, init);
    expect(prevented, JSON.stringify(init)).toBe(false);
    await expect(peek).toBeVisible();
    await expect(page).toHaveURL(/\/audits\/engagements\?peek=eng-1$/);
  }

  // Plain click opens the full record inside the app without a full document reload.
  await openFull.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?engagement=eng-1$/);
  await expect(page.getByRole("heading", { name: activeEngagement.title, level: 1 })).toBeVisible();
  await expect(peek).toHaveCount(0);
  expect(await page.evaluate(() => (window as Window & { __spaMarker?: string }).__spaMarker)).toBe("kept");
});

test("shows a pinned check exception's reason code alongside its rationale and handles legacy null codes", async ({ page }) => {
  await mockSession(page, reviewer);
  const approver = person("omar-haddad", "Omar Haddad");
  const digestB = `sha256:${"b".repeat(64)}`;
  const failedCheck: Check = { ...sampleCheck, status: "failed" };
  const legacyCheck: Check = { ...sampleCheck, id: "check-2", title: "Legacy review check", status: "failed" };
  const structuredException: CheckException = {
    id: "42",
    ownerMemberId: operator.memberId,
    owner: priya,
    proposedByMemberId: operator.memberId,
    proposedBy: priya,
    proposedAt: "2026-10-12T11:00:00Z",
    reasonCode: "SHARED_CLOUD_PLATFORM_LIMITATION",
    reason: "Shared SaaS admin tier enforces a fixed MFA architecture boundary.",
    expiresAt: "2037-12-01T00:00:00Z",
    state: "approved",
    decision: {
      decision: "approved",
      reason: "Provider SOC 2 report covers the boundary.",
      decidedByMemberId: approver.id,
      decidedBy: approver,
      decidedAt: "2026-10-12T12:00:00Z",
      decidedAs: "operator",
      singleOperator: false,
    },
  };
  const legacyException: CheckException = {
    ...structuredException,
    id: "41",
    reasonCode: null,
    reason: "Pre-migration exception rationale without a code.",
  };

  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, engagements: [activeEngagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: activeEngagement,
      reviewers: [],
      selections: [
        { kind: "check", checkId: failedCheck.id, evidenceRevisionDigest: digestA, title: failedCheck.title },
        { kind: "check", checkId: legacyCheck.id, evidenceRevisionDigest: digestB, title: legacyCheck.title },
      ],
      reviewSummary: { accepted: 0, waitingForReview: 2, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/checks/check-1/revisions/*", (route) => route.fulfill({
    json: {
      access: reviewer,
      evidenceRevisionDigest: digestA,
      captureDigest: null,
      evidence: failedCheck,
      exception: structuredException,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/checks/check-2/revisions/*", (route) => route.fulfill({
    json: {
      access: reviewer,
      evidenceRevisionDigest: digestB,
      captureDigest: null,
      evidence: legacyCheck,
      exception: legacyException,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto("/audit-engagements?engagement=eng-1&section=evidence");
  const pinnedList = page.getByRole("list", { name: "Pinned checks and reports" });
  await pinnedList.getByRole("link", { name: failedCheck.title }).click();

  const exceptionRegion = page.getByRole("region", { name: "Exception", exact: true });
  await expect(exceptionRegion).toBeVisible();
  await expect(exceptionRegion).toContainText(exceptionReasons.SHARED_CLOUD_PLATFORM_LIMITATION.label);
  await expect(exceptionRegion).toContainText(structuredException.reason);
  await expect(exceptionRegion).toContainText(structuredException.decision!.reason);

  await pinnedList.getByRole("link", { name: legacyCheck.title }).click();
  await expect(exceptionRegion).toContainText(legacyException.reason);
  await expect(exceptionRegion).not.toContainText(exceptionReasons.SHARED_CLOUD_PLATFORM_LIMITATION.label);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});
