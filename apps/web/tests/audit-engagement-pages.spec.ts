import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { CollectionWindow } from "../src/audit-engagements/githubWindowTransport";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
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
    },
  }));
  await page.route("**/api/audit-engagements/eng-both", (route) => route.fulfill({
    json: { access: operator, engagement: completedAndRevoked, reviewers: [], selections: [] },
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
  await expect(rowLink).toHaveAttribute("href", "/audit-engagements?peek=eng-1");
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
  await expect(page).toHaveURL(/\/audit-engagements\?peek=eng-1$/);
  const peek = page.getByRole("dialog", { name: activeEngagement.title });
  await expect(peek).toBeVisible();
  const openFull = peek.getByRole("link", { name: "Open full record", exact: true });
  await expect(openFull).toHaveAttribute("href", "/audit-engagements?engagement=eng-1");
  await expect(peek.getByRole("button", { name: "Export handoff", exact: true })).toBeVisible();

  // Escape closes the peek and restores the register URL.
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL(/\/audit-engagements$/);

  // Re-open peek and follow Open full record to the full record page.
  await rowLink.click();
  await page.getByRole("dialog", { name: activeEngagement.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/audit-engagements\?engagement=eng-1$/);
  await expect(page.getByRole("heading", { name: activeEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Back to engagements" })).toHaveCount(0);
  const crumbs = page.getByRole("navigation", { name: "Audit engagement navigation" });
  await expect(crumbs.getByRole("link", { name: "Audit engagements", exact: true })).toHaveAttribute("href", "/audit-engagements");

  // Revoke stays inside MoreMenu, never as a visible header button; Invite reviewer sits in Audit team.
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);
  await page.getByRole("button", { name: "More engagement actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Revoke engagement", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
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
    json: { access: reviewer, engagement: secondEngagement, reviewers: [], selections: [] },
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
  await expect(secondLink).toHaveAttribute("href", "/audit-engagements?engagement=eng-2");
  await expect(list).toContainText("2 items to review");
  await expect(list).toContainText("1 item to review");

  // Pagination loads page 2 and returns to page 1.
  const pager = start.getByRole("navigation", { name: "Your engagement pages" });
  await pager.getByRole("button", { name: "Next" }).click();
  await expect(list.getByRole("link", { name: "Q4 PCI review", exact: true })).toHaveAttribute("href", "/audit-engagements?engagement=eng-3");
  await pager.getByRole("button", { name: "Previous" }).click();

  await secondLink.click();
  await expect(page).toHaveURL(/\/audit-engagements\?engagement=eng-2$/);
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
          author: daniel,
          authorRole: "reviewer",
          recordedAt: "2026-11-11T10:00:00Z",
        },
      });
    }
    return route.fulfill({ json: { access: reviewer, entries: [followUp], nextBefore: null } });
  });

  await page.goto("/audit-engagements?engagement=eng-1");

  // GitHub collection window keeps technical IDs collapsed until expanded.
  const ghWindow = page.getByRole("region", { name: "Pinned GitHub collection window" });
  await expect(ghWindow).toContainText("Window start");
  await expect(ghWindow).toContainText("Population");
  await expect(ghWindow.getByText(windowData.collectionRunId, { exact: true })).toBeHidden();
  await ghWindow.getByRole("button", { name: "Collection identifiers" }).click();
  await expect(ghWindow.getByText(windowData.collectionRunId, { exact: true })).toBeVisible();

  // Feedback ledger places Inspect and Open thread inside row MoreMenu, with no "Item:" prefix.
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
  await expect(page.getByLabel("Disposition rationale")).toHaveCount(0);
  await expect(page.getByLabel("Follow-up prompt")).toHaveCount(0);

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
