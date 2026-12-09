import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkAction, WorkGroup, WorkItem, WorkKind, WorkScope } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lindqvist", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" };

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };
/** The kinds of work the API asks each role for; an internal member here holds every preset. */
const askedOf: Record<WorkspaceAccess["role"], WorkKind[]> = {
  operator: ["control_review", "evidence_request", "remediation_task", "exception_decision", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
  reviewer: ["engagement"],
  tester: ["finding"],
  participant: ["evidence_request", "policy_acknowledgement"],
};

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 1,
    passed: 1,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: "2026-12-03T09:00:00Z",
    recentChecks: [
      { id: "chk-1", title: "Change approval", repository: "northwind/payments", checkedAt: "2026-12-03T09:00:00Z", status: "passed" },
    ],
  };
}

const actions: Record<WorkKind, WorkAction> = {
  control_review: "review_control",
  evidence_request: "upload_evidence",
  remediation_task: "open_check",
  exception_decision: "decide_exception",
  expired_exception: "open_check",
  policy_acknowledgement: "acknowledge_policy",
  finding: "record_report",
  engagement: "review_audit",
  vendor_review: "record_vendor_review",
  vendor_certificate: "record_vendor_review",
  failed_check: "open_check",
  insufficient_evidence: "open_check",
  policy_approval: "review_policy",
  control_owner: "assign_owner",
  risk_owner: "assign_owner",
  connector_attention: "open_connection",
  risk_acceptance_decision: "decide_risk_acceptance",
  risk_acceptance_review: "review_risk_acceptance",
  management_review: "open_management_review",
  internal_audit: "open_internal_audit",
  corrective_action: "open_corrective_action",
  review_follow_up: "respond",
  setup_evidence: "collect_evidence",
  setup_policy: "publish_policy",
  setup_step: "complete_setup",
};

function item(overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "id" | "title">): WorkItem {
  return {
    primaryAction: actions[overrides.kind],
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn: null,
    waitingSince: null,
    count: 1,
    ...overrides,
  };
}

function group(items: WorkItem[], total = items.length, nextCursor = "2026-12-10|control_review|703"): WorkGroup {
  return { total, items, nextCursor: total > items.length ? nextCursor : null };
}

function queue(access: WorkspaceAccess, groups: Partial<MyWork["groups"]> = {}, dueSoonDays: number | null = 7): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00.123456Z",
    dueSoonDays,
    asked: askedOf[access.role],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup, ...groups },
  };
}

const longTitle = "Quarterly independent production change approval review for the settlement platform and every regional ledger";

const operatorQueue = queue(operator, {
  overdue: group([
    item({
      kind: "evidence_request",
      id: "301",
      parentId: "701",
      title: "Production change approval",
      detail: "Upload the latest approved change record for the settlement service.",
      dueOn: "2026-11-28",
    }),
    item({
      kind: "expired_exception",
      id: "9",
      checkId: "chk-failed-102",
      evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
      title: "Branch protection exception",
      dueOn: "2026-11-30",
    }),
  ]),
  dueSoon: group([
    item({ kind: "control_review", id: "702", revision: 3, title: "Access review for payment operators", dueOn: "2026-12-06" }),
  ]),
  upcoming: group([
    item({ kind: "control_review", id: "703", revision: 1, title: longTitle, dueOn: "2026-12-17" }),
  ]),
  noDate: group([
    item({
      kind: "remediation_task",
      id: "41",
      checkId: "chk-failed-101",
      title: "Enable branch protection on the payments repository",
    }),
  ]),
});

const approverQueue = queue(operator, {
  waiting: group([
    item({
      kind: "exception_decision",
      id: "14",
      checkId: "chk-failed-201",
      evidenceRevisionDigest: `sha256:${"b".repeat(64)}`,
      title: "Signed releases exception",
      detail: "Release signing is unavailable for the legacy settlement batch.",
      waitingSince: "2026-11-12",
    }),
    item({
      kind: "exception_decision",
      id: "15",
      checkId: "chk-failed-202",
      evidenceRevisionDigest: `sha256:${"c".repeat(64)}`,
      title: "Backup encryption exception",
      waitingSince: "2026-12-01",
    }),
  ]),
  noDate: group([item({ kind: "remediation_task", id: "42", checkId: "chk-failed-203", title: "Rotate the deploy key" })]),
});

function reviewControls(from: number, count: number): WorkItem[] {
  return Array.from({ length: count }, (_, index) => item({
    kind: "control_review",
    id: String(from + index),
    revision: 1,
    title: `Control review ${from + index}`,
    dueOn: "2026-11-20",
  }));
}

async function routeSession(page: Page, access: WorkspaceAccess, myWork: () => Promise<{ status: number; json: unknown }>) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access, assignments: [], nextBefore: null } }));
  await page.route("**/api/my-work", async (route) => route.fulfill(await myWork()));
}

async function openNavigation(page: Page): Promise<Locator> {
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (!compact) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

/** Below 640 px a row's one control is its action; from 640 px its title is a link as well. */
function isWide(page: Page) {
  return (page.viewportSize()?.width ?? 1440) >= 640;
}

/** The link that opens a row: its title from 640 px, its one action below. */
function rowLink(page: Page, row: Locator, title: string | RegExp, action: string) {
  return isWide(page) ? row.getByRole("link", { name: title }) : row.getByRole("link", { name: action, exact: true });
}

async function expectOneActionPerRow(page: Page, rows: Locator) {
  if (isWide(page)) return;
  const bodyRows = await rows.all();
  expect(bodyRows.length).toBeGreaterThan(0);
  for (const row of bodyRows) {
    await expect(row.locator("a, button")).toHaveCount(1);
  }
}

async function expectNoHorizontalOverflow(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
}

test("shows the member's own work in groups, most urgent first, with a link to where it is done", { tag: "@narrow" }, async ({ page }) => {
  await routeSession(page, operator, async () => ({ status: 200, json: operatorQueue }));
  await page.goto("/?view=my-work");

  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  await expect(page.getByText("Everything assigned to you, most urgent first.")).toBeVisible();
  const headings = page.getByRole("heading", { level: 2 });
  await expect(headings).toHaveText(["Overdue", "Due soon", "Upcoming", "No due date"]);
  await expect(page.getByText("Due within 7 days")).toBeVisible();
  await expect(page.getByText(/^5 items · As of /)).toContainText("As of 3 Dec 2026, 09:15 UTC");

  const overdue = page.getByRole("region", { name: "Overdue" });
  const requestRow = overdue.getByRole("row").filter({ hasText: "Production change approval" });
  const requestHref = "/controls?control=701&request=301";
  const wide = isWide(page);
  if (wide) {
    await expect(requestRow.getByRole("link", { name: "Production change approval" })).toHaveAttribute("href", requestHref);
  } else {
    await expect(requestRow.getByRole("link")).toHaveCount(0);
  }
  await expect(requestRow.getByRole("button", { name: "Upload evidence" })).toBeVisible();
  await expect(requestRow.getByText("Overdue · due 28 Nov 2026 · 5 days late")).toBeVisible();
  await expect(requestRow.getByText("Evidence request", { exact: true })).toBeVisible();
  await expect(requestRow.locator('time[datetime="2026-11-28"]')).toHaveText("28 Nov 2026");
  const exceptionRow = overdue.getByRole("row").filter({ hasText: "Branch protection exception" });
  await expect(exceptionRow.getByText("Expired exception", { exact: true })).toBeVisible();
  await expect(exceptionRow.getByText("Overdue · due 30 Nov 2026 · 3 days late")).toBeVisible();
  await expect(exceptionRow.getByRole("link", { name: "Open check" })).toHaveAttribute(
    "href",
    `/evidence?check=chk-failed-102&revision=sha256%3A${"a".repeat(64)}&exception=9`,
  );
  if (wide) {
    await expect(overdue.getByRole("columnheader")).toHaveText(["Item", "Why", "Action"]);
  } else {
    await expect(overdue.getByRole("columnheader")).toHaveText(["Item"]);
  }
  await expect(page.getByText(/\bYou\b/)).toHaveCount(0);

  const reviewRow = page.getByRole("region", { name: "Due soon" }).getByRole("row").filter({ hasText: "Access review" });
  await expect(reviewRow.getByRole("link", { name: "Review control" }))
    .toHaveAttribute("href", "/controls?control=702&revision=3");
  await expect(reviewRow.getByText("Due 6 Dec 2026")).toBeVisible();
  await expect(reviewRow.locator('time[datetime="2026-12-06"]')).toHaveText("6 Dec 2026");

  const upcoming = page.getByRole("region", { name: "Upcoming" });
  await expect(rowLink(page, upcoming.getByRole("row").filter({ hasText: "Quarterly independent" }), /Quarterly independent/, "Review control"))
    .toHaveAttribute("href", "/controls?control=703&revision=1");
  await expect(upcoming.getByText("Due 17 Dec 2026")).toBeVisible();

  const undated = page.getByRole("region", { name: "No due date" });
  // A check's remediation task opens in place: the drawer takes the fix, takes its verification and links to the check.
  const taskRow = undated.getByRole("row").filter({ hasText: "Enable branch protection" });
  await expect(taskRow.getByRole("button", { name: "Open task", exact: true })).toBeVisible();
  await expect(taskRow.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(undated.getByRole("row").getByText("No due date")).toHaveCount(0);
  await expect(undated.getByRole("columnheader")).toHaveText(wide ? ["Item", "Action"] : ["Item"]);

  await expect(page.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
  await expect(page.getByText(/sha256:/)).toHaveCount(0);
  await expect(page.getByText(/chk-failed/)).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveAttribute("href", "/");

  await expectOneActionPerRow(page, page.getByRole("main").getByRole("row").filter({ has: page.getByRole("cell") }));
  if (!wide) {
    for (const action of await page.getByRole("link", { name: /^(Upload evidence|Review control|Open check|Decide)$/ }).all()) {
      const box = await action.boundingBox();
      expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
    }
  }
  await expectNoHorizontalOverflow(page);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("lists decisions that wait on an approver by how long they have waited, never as overdue", async ({ page }) => {
  await routeSession(page, operator, async () => ({ status: 200, json: approverQueue }));
  await page.goto("/?view=my-work");

  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Waiting for you", "No due date"]);
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const rows = waiting.getByRole("row");
  await expect(rows.nth(1)).toContainText("Signed releases exception");
  await expect(rows.nth(1).getByText("Waiting since 12 Nov 2026")).toBeVisible();
  await expect(rows.nth(1).locator('time[datetime="2026-11-12"]')).toHaveText("12 Nov 2026");
  await expect(rows.nth(2)).toContainText("Backup encryption exception");
  await expect(rows.nth(2).getByText("Waiting since 1 Dec 2026")).toBeVisible();
  // A decision is recorded on the live check, not on the read-only revision the exception was proposed on.
  await expect(rows.nth(1).getByRole("link", { name: "Decide" })).toHaveAttribute("href", "/evidence?check=chk-failed-201");
  await expect(page.getByText(/Overdue|Decide by/)).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
});

test("pages one group with Pagination instead of Show more and returns to the first page", async ({ page }) => {
  const first = reviewControls(100, 30);
  const next = reviewControls(130, 5);
  const firstCursor = "2026-11-20|control_review|129";
  const pageRequests: string[] = [];
  const open = queue(operator, { overdue: { total: 35, items: first, nextCursor: firstCursor } });
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.route("**/api/my-work/*", (route) => {
    const url = new URL(route.request().url());
    pageRequests.push(`${url.pathname}?${url.searchParams}`);
    return route.fulfill({
      json: { access: operator, asOf: "2026-12-03T09:20:00Z", group: { total: 35, items: next, nextCursor: null } },
    });
  });
  await page.goto("/?view=my-work");

  const overdue = page.getByRole("region", { name: "Overdue" });
  const pages = overdue.getByRole("navigation", { name: "Overdue pages" });
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await expect(overdue.getByRole("button", { name: "Show more" })).toHaveCount(0);
  await expect(overdue.getByRole("row")).toHaveCount(31);
  await expect(overdue.getByText("Control review 134")).toHaveCount(0);

  await pages.getByRole("button", { name: "Go to next page" }).click();
  await expect(overdue.getByRole("row")).toHaveCount(6);
  expect(pageRequests).toEqual([`/api/my-work/overdue?${new URLSearchParams({ cursor: firstCursor })}`]);
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(pages.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  await expect(rowLink(page, overdue.getByRole("row").filter({ hasText: "Control review 130" }), "Control review 130", "Review control"))
    .toBeFocused();
  await expect(overdue.getByText("Control review 100", { exact: true })).toHaveCount(0);

  await pages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(overdue.getByRole("row")).toHaveCount(31);
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await expect(overdue.getByText("Control review 100", { exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
});

test("keeps the current page when the next page fails to load and recovers through retry", async ({ page }) => {
  let status = 503;
  const open = queue(operator, { overdue: { total: 31, items: reviewControls(100, 30), nextCursor: "2026-11-20|control_review|129" } });
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.route("**/api/my-work/*", (route) => route.fulfill(status === 200
    ? { json: { access: operator, asOf: "2026-12-03T09:20:00Z", group: { total: 31, items: reviewControls(130, 1), nextCursor: null } } }
    : { status, json: { error: "access_unavailable" } }));
  await page.goto("/?view=my-work");

  const overdue = page.getByRole("region", { name: "Overdue" });
  const pages = overdue.getByRole("navigation", { name: "Overdue pages" });
  await pages.getByRole("button", { name: "Go to next page" }).click();
  await expect(overdue.getByText("More items could not be loaded")).toBeVisible();
  await expect(overdue.getByRole("row")).toHaveCount(31);

  status = 200;
  await overdue.getByRole("button", { name: "Retry" }).click();
  await expect(overdue.getByRole("row")).toHaveCount(2);
  await expect(overdue.getByText("Showing 31 of 31")).toBeVisible();
  await expect(overdue.getByText("More items could not be loaded")).toHaveCount(0);
});

test("asks for the signed-in member's queue only, without any member or workspace parameter", async ({ page }) => {
  const requested: string[] = [];
  await routeSession(page, operator, async () => ({ status: 200, json: operatorQueue }));
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname === "/api/my-work") requested.push(`${request.method()} ${url.search}`);
  });
  await page.goto("/?view=my-work");
  await expect(page.getByRole("heading", { level: 2, name: "Overdue" })).toBeVisible();
  expect(requested.length).toBeGreaterThan(0);
  expect(new Set(requested)).toEqual(new Set(["GET "]));
});

test("omits Due soon when the deployment sets no window and shows how many items a group holds", async ({ page }) => {
  const open = queue(operator, {
    upcoming: group([item({ kind: "control_review", id: "703", revision: 1, title: "Vendor review", dueOn: "2026-12-10" })], 41),
  }, null);
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.goto("/?view=my-work");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Upcoming"]);
  await expect(page.getByText("Showing 1 of 41")).toBeVisible();
  await expect(page.getByRole("button", { name: "Show more" })).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Upcoming pages" }).getByRole("button", { name: "Go to next page" })).toBeVisible();
  await expect(page.getByText(/Due within/)).toHaveCount(0);
});

for (const [access, text] of [
  [operator, "Control reviews, evidence requests, remediation tasks, exception decisions, expired exceptions, reviews of vendors you own, failed checks, checks with insufficient evidence, policy approvals, records without an owner and connections that need attention appear here."],
  [reviewer, "Audit engagements appear here. An operator of this workspace invites you to an audit."],
  [tester, "Findings assigned to you appear here. An operator of this workspace assigns them to you."],
  [participant, "Evidence requests and policies to acknowledge appear here. Your compliance team assigns them."],
] as const) {
  test(`shows one neutral empty state for ${access.role}`, async ({ page }) => {
    await routeSession(page, access, async () => ({ status: 200, json: queue(access) }));
    await page.goto("/?view=my-work");
    await expect(page.getByRole("heading", { level: 2, name: "Nothing is assigned to you" })).toBeVisible();
    const main = page.getByRole("main");
    await expect(main.getByText(text)).toBeVisible();
    await expect(main.getByText("Nothing is assigned to you")).toHaveCount(1);
    await expect(main.getByRole("alert")).toHaveCount(0);
    await expect(main.getByRole("region")).toHaveCount(0);
    await expectNoHorizontalOverflow(page);
  });
}

test("keeps the last result when a refresh fails and recovers through retry", async ({ page }) => {
  let response: { status: number; json: unknown } = { status: 503, json: { error: "unavailable" } };
  await routeSession(page, operator, async () => response);
  await page.goto("/?view=my-work");
  await expect(page.getByRole("alert")).toContainText("Could not load your work");

  response = { status: 200, json: operatorQueue };
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Overdue" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);

  response = { status: 503, json: { error: "unavailable" } };
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  const stale = page.getByText("Your work could not be refreshed");
  await expect(stale).toBeVisible();
  await expect(page.getByText("Production change approval", { exact: true })).toBeVisible();

  response = { status: 200, json: operatorQueue };
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(stale).toHaveCount(0);
});

test("treats a response for another member as unavailable and shows none of its items", async ({ page }) => {
  const other = queue({ ...operator, memberId: "someone-else" }, operatorQueue.groups);
  await routeSession(page, operator, async () => ({ status: 200, json: other }));
  await page.goto("/?view=my-work");
  await expect(page.getByRole("alert")).toContainText("My work is not available in this workspace");
  await expect(page.getByText("Production change approval", { exact: true })).toHaveCount(0);
});

test("is reachable from the navigation of every role", { tag: "@narrow" }, async ({ page }) => {
  for (const access of [operator, reviewer, tester]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeSession(page, access, async () => ({ status: 200, json: queue(access) }));
    await page.goto("/");
    const nav = await openNavigation(page);
    const link = nav.getByRole("link", { name: "My work", exact: true });
    await expect(link).toHaveAttribute("href", "/my-work");
    await link.click();
    await expect(page).toHaveURL("/my-work");
    await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    await expect(page.getByRole("heading", { level: 2, name: "Nothing is assigned to you" })).toBeVisible();
  }
});

test("lets a participant move between My work and Assigned policies", async ({ page }) => {
  await routeSession(page, participant, async () => ({
    status: 200,
    json: queue(participant, {
      noDate: group([item({ kind: "policy_acknowledgement", id: "37", title: "Acceptable use policy" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  const row = rowLink(page, page.getByRole("row").filter({ hasText: "Acceptable use policy" }), /Acceptable use policy/, "Acknowledge");
  await expect(row).toHaveAttribute("href", "/assigned-policies?assignment=37");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);
  await expect(page.getByRole("main").getByText("northwind", { exact: true })).toHaveCount(0);

  await (await openNavigation(page)).getByRole("link", { name: "Assigned policies", exact: true }).click();
  await expect(page).toHaveURL("/assigned-policies");
  await expect(page.getByRole("heading", { level: 1, name: "Assigned policies" })).toBeVisible();
  await expect(page.getByRole("main").getByText("northwind", { exact: true })).toHaveCount(0);

  await (await openNavigation(page)).getByRole("link", { name: "My work", exact: true }).click();
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByText("Acceptable use policy", { exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
});

test("links operators and auditors to the program overview", async ({ page }) => {
  await routeSession(page, reviewer, async () => ({
    status: 200,
    json: queue(reviewer, {
      noDate: group([item({ kind: "engagement", id: "12", title: "FY2026 SOC 2 Type II audit" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  await expect(rowLink(page, page.getByRole("row").filter({ hasText: "FY2026 SOC 2 Type II audit" }), /FY2026 SOC 2 Type II audit/, "Review"))
    .toHaveAttribute("href", "/audit-engagements?engagement=12");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveAttribute("href", "/");
});

test("asks a signed-out visitor to sign in and requests no queue", async ({ page }) => {
  let requested = false;
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/my-work*", (route) => {
    requested = true;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/?view=my-work");
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view your work" })).toBeVisible();
  expect(requested).toBe(false);
});

test("an Okta connection that needs attention is named Okta and opens the Okta screen", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      waiting: group([item({ kind: "connector_attention", id: "okta", title: "Okta", waitingSince: "2026-12-02" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  const row = page.getByRole("region", { name: "Waiting for you" }).getByRole("row").filter({ hasText: "Okta" });
  await expect(rowLink(page, row, "Okta", "Open connection")).toHaveAttribute("href", "/okta");
});

test("a JumpCloud connection that needs attention opens the JumpCloud screen", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      waiting: group([item({ kind: "connector_attention", id: "jumpcloud", title: "JumpCloud", waitingSince: "2026-12-02" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  const row = page.getByRole("region", { name: "Waiting for you" }).getByRole("row").filter({ hasText: "JumpCloud" });
  await expect(rowLink(page, row, "JumpCloud", "Open connection")).toHaveAttribute("href", "/jumpcloud");
});

test("Microsoft Intune and Jamf Pro connections needing attention open their own screens", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      waiting: group([
        item({ kind: "connector_attention", id: "intune", title: "Microsoft Intune", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "jamf_pro", title: "Jamf Pro", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "kandji", title: "Kandji (Iru)", waitingSince: "2026-12-02" }),
      ]),
    }),
  }));
  await page.goto("/?view=my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const intuneRow = waiting.getByRole("row").filter({ hasText: "Microsoft Intune" });
  await expect(rowLink(page, intuneRow, "Microsoft Intune", "Open connection")).toHaveAttribute("href", "/intune");
  const jamfRow = waiting.getByRole("row").filter({ hasText: "Jamf Pro" });
  await expect(rowLink(page, jamfRow, "Jamf Pro", "Open connection")).toHaveAttribute("href", "/jamf-pro");
  const kandjiRow = waiting.getByRole("row").filter({ hasText: "Kandji (Iru)" });
  await expect(rowLink(page, kandjiRow, "Kandji (Iru)", "Open connection")).toHaveAttribute("href", "/kandji");
});

test("CrowdStrike Falcon, Microsoft Defender for Endpoint, Datadog, KnowBe4, 1Password, PagerDuty, BambooHR, Deel, Jira Cloud and Linear connections needing attention open their own screens", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      waiting: group([
        item({ kind: "connector_attention", id: "crowdstrike_falcon", title: "CrowdStrike Falcon", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "microsoft_defender_endpoint", title: "Microsoft Defender for Endpoint", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "datadog", title: "Datadog", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "knowbe4", title: "KnowBe4", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "onepassword", title: "1Password", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "pagerduty", title: "PagerDuty", waitingSince: "2026-12-02" }),
        item({ kind: "connector_attention", id: "bamboohr", title: "BambooHR", waitingSince: "2026-12-08" }),
        item({ kind: "connector_attention", id: "deel", title: "Deel", waitingSince: "2026-12-08" }),
        item({ kind: "connector_attention", id: "jira", title: "Jira Cloud", waitingSince: "2026-12-08" }),
        item({ kind: "connector_attention", id: "linear", title: "Linear", waitingSince: "2026-12-08" }),
      ]),
    }),
  }));
  await page.goto("/?view=my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const falconRow = waiting.getByRole("row").filter({ hasText: "CrowdStrike Falcon" });
  await expect(rowLink(page, falconRow, "CrowdStrike Falcon", "Open connection")).toHaveAttribute("href", "/crowdstrike-falcon");
  const defenderRow = waiting.getByRole("row").filter({ hasText: "Microsoft Defender for Endpoint" });
  await expect(rowLink(page, defenderRow, "Microsoft Defender for Endpoint", "Open connection")).toHaveAttribute("href", "/microsoft-defender-endpoint");
  const datadogRow = waiting.getByRole("row").filter({ hasText: "Datadog" });
  await expect(rowLink(page, datadogRow, "Datadog", "Open connection")).toHaveAttribute("href", "/datadog");
  const knowbe4Row = waiting.getByRole("row").filter({ hasText: "KnowBe4" });
  await expect(rowLink(page, knowbe4Row, "KnowBe4", "Open connection")).toHaveAttribute("href", "/knowbe4");
  const onepasswordRow = waiting.getByRole("row").filter({ hasText: "1Password" });
  await expect(rowLink(page, onepasswordRow, "1Password", "Open connection")).toHaveAttribute("href", "/onepassword");
  const pagerdutyRow = waiting.getByRole("row").filter({ hasText: "PagerDuty" });
  await expect(rowLink(page, pagerdutyRow, "PagerDuty", "Open connection")).toHaveAttribute("href", "/pagerduty");
  const bamboohrRow = waiting.getByRole("row").filter({ hasText: "BambooHR" });
  await expect(rowLink(page, bamboohrRow, "BambooHR", "Open connection")).toHaveAttribute("href", "/bamboohr");
  const deelRow = waiting.getByRole("row").filter({ hasText: "Deel" });
  await expect(rowLink(page, deelRow, "Deel", "Open connection")).toHaveAttribute("href", "/deel");
  const jiraRow = waiting.getByRole("row").filter({ hasText: "Jira Cloud" });
  await expect(rowLink(page, jiraRow, "Jira Cloud", "Open connection")).toHaveAttribute("href", "/jira");
  const linearRow = waiting.getByRole("row").filter({ hasText: "Linear" });
  await expect(rowLink(page, linearRow, "Linear", "Open connection")).toHaveAttribute("href", "/linear");
});

test("lists a risk acceptance waiting on an approver and one due for review, each opening the risk register", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: {
      ...queue(operator, {
        overdue: group([item({
          kind: "risk_acceptance_review", id: "29", parentId: "5", revision: 2, title: "Legacy settlement batch cannot be signed",
          dueOn: "2026-11-30",
        })]),
        waiting: group([item({
          kind: "risk_acceptance_decision", id: "31", parentId: "6", revision: 4, title: "Shared cloud console logging gap",
          waitingSince: "2026-12-01",
        })]),
      }),
      asked: [...askedOf.operator, "risk_acceptance_decision", "risk_acceptance_review"],
    },
  }));
  await page.goto("/?view=my-work");

  const decision = page.getByRole("region", { name: "Waiting for you" }).getByRole("row").filter({ hasText: "Shared cloud console" });
  await expect(decision.getByText("Risk acceptance", { exact: true })).toBeVisible();
  await expect(decision.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(decision.getByRole("link", { name: "Decide", exact: true })).toHaveAttribute("href", "/risk-register");
  const review = page.getByRole("region", { name: "Overdue" }).getByRole("row").filter({ hasText: "Legacy settlement batch" });
  await expect(review.getByText("Risk acceptance review", { exact: true })).toBeVisible();
  await expect(review.getByText(/^Overdue · due 30 Nov 2026/)).toBeVisible();
  await expect(review.getByRole("link", { name: "Review risk", exact: true })).toHaveAttribute("href", "/risk-register");
});

test("an open auditor follow-up opens its check at that follow-up and leaves My work once answered", { tag: "@matrix" }, async ({ page }) => {
  const check = {
    id: "chk-1",
    title: "Change approval",
    description: "Every production merge has an independent approval.",
    repository: "northwind/payments",
    checkedAt: "2026-12-03T09:00:00Z",
    status: "passed",
    rule: "An independent reviewer approves every merge to main.",
    observations: [],
  } as const;
  const digest = `sha256:${"b".repeat(64)}`;
  const followUpItem = item({
    kind: "review_follow_up",
    id: "17",
    checkId: check.id,
    title: check.title,
    detail: "Confirm approval ticket for PR #42.",
    waitingSince: "2026-12-01",
  });
  let answered = false;
  let myWorkReads = 0;
  const responseAttempts: Array<Record<string, unknown>> = [];
  let reviewState: Record<string, unknown> = {
    ...operator,
    checkId: check.id,
    evidenceRevisionDigest: digest,
    evidence: check,
    disposition: "pending_review",
    currentDisposition: null,
    dispositionHistory: [],
    followUps: [
      {
        id: "17",
        status: "open",
        observationId: null,
        prompt: "Confirm approval ticket for PR #42.",
        requestedByMemberId: reviewer.memberId,
        requestedBy: { id: reviewer.memberId, displayName: "Marcus Lindqvist" },
        requestedAt: "2026-12-01T09:00:00.000000Z",
        evidenceRevisionDigest: digest,
        responses: [],
        resolvedByMemberId: null,
        resolvedBy: null,
        resolvedAt: null,
        resolutionNote: null,
      },
    ],
  };

  await routeSession(page, operator, async () => {
    myWorkReads += 1;
    return {
      status: 200,
      json: {
        ...queue(operator, answered ? {} : { waiting: group([followUpItem]) }),
        asked: [...askedOf.operator, "review_follow_up"],
      },
    };
  });
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [check] } }));
  await page.route(`**/api/checks/${check.id}/review`, (route) => route.fulfill({ json: reviewState }));
  await page.route(`**/api/checks/${check.id}/exceptions*`, (route) => route.fulfill({ json: {
    access: operator, checkId: check.id, evidenceRevisionDigest: digest, eligible: false, exception: null, earlier: [],
  } }));
  await page.route(`**/api/checks/${check.id}/review/follow-ups/17/responses`, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    responseAttempts.push(body);
    answered = true;
    reviewState = {
      ...reviewState,
      followUps: [
        {
          id: "17",
          status: "responded",
          observationId: null,
          prompt: "Confirm approval ticket for PR #42.",
          requestedByMemberId: reviewer.memberId,
          requestedBy: { id: reviewer.memberId, displayName: "Marcus Lindqvist" },
          requestedAt: "2026-12-01T09:00:00.000000Z",
          evidenceRevisionDigest: digest,
          responses: [
            {
              id: "1",
              authorMemberId: operator.memberId,
              author: { id: operator.memberId, displayName: "Priya Shah" },
              note: body.note as string,
              sourceReference: (body.sourceReference as string | null) ?? null,
              recordedAt: "2026-12-03T10:00:00.000000Z",
            },
          ],
          resolvedByMemberId: null,
          resolvedBy: null,
          resolvedAt: null,
          resolutionNote: null,
        },
      ],
    };
    await route.fulfill({ json: reviewState });
  });

  await page.goto("/my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const row = waiting.getByRole("row").filter({ hasText: check.title });
  await expect(row.getByText("Auditor follow-up", { exact: true })).toBeVisible();
  await expect(row.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  const respondLink = row.getByRole("link", { name: "Respond", exact: true });
  await expect(respondLink).toHaveAttribute("href", `/evidence?check=${check.id}&followUp=17`);

  const readsBeforeRespond = myWorkReads;
  await respondLink.click();
  await expect(page).toHaveURL(`/evidence?check=${check.id}&followUp=17`);
  const composer = page.getByLabel("Operator response");
  await expect(composer).toBeVisible();
  await expect(composer).toBeFocused();
  await composer.fill("Approved in CHG-4201.");
  await page.getByRole("button", { name: "Post response", exact: true }).click();
  await expect(page.getByText("Approved in CHG-4201.", { exact: true })).toBeVisible();
  expect(responseAttempts).toHaveLength(1);
  expect(responseAttempts[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    note: "Approved in CHG-4201.",
  });

  await (await openNavigation(page)).getByRole("link", { name: "My work", exact: true }).click();
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { level: 2, name: "Nothing is assigned to you" })).toBeVisible();
  expect(myWorkReads).toBeGreaterThan(readsBeforeRespond);
});

test("routes workspace setup steps, required policies, and required evidence from their machine tokens", async ({ page }) => {
  const firstPassItems: WorkItem[] = [
    item({ kind: "setup_step", id: "frameworks_active", title: "Activate a framework" }),
    item({ kind: "setup_step", id: "scope_recorded", title: "Record program scope" }),
    item({ kind: "setup_step", id: "applicability_recorded", title: "Record applicability" }),
    item({ kind: "setup_step", id: "requirements_mapped", parentId: "starter", title: "Add starter controls" }),
    item({ kind: "setup_step", id: "reviews_scheduled", title: "Schedule control reviews" }),
    item({ kind: "setup_step", id: "policies_in_force", parentId: "link", title: "Link a policy" }),
    item({ kind: "setup_step", id: "evidence_collected", title: "Add evidence items" }),
    item({ kind: "setup_step", id: "policies_acknowledged", title: "Assign policies for acknowledgement" }),
    item({ kind: "setup_step", id: "connectors_working", parentId: "none", title: "Connect a source" }),
    item({ kind: "setup_step", id: "vendors_tiered", parentId: "none", title: "Add vendors" }),
    item({ kind: "setup_step", id: "risks_assessed", title: "Assess risks" }),
    item({ kind: "setup_step", id: "auditor_invited", parentId: "none", title: "Create an audit engagement" }),
    item({ kind: "setup_policy", id: "31", title: "Information security policy" }),
    item({ kind: "setup_evidence", id: "41", parentId: "701", title: "Quarterly access review" }),
  ];
  await routeSession(page, operator, async () => ({
    status: 200,
    json: {
      ...queue(operator, { noDate: group(firstPassItems) }),
      asked: [...askedOf.operator, "setup_step", "setup_policy", "setup_evidence"],
    },
  }));
  await page.goto("/my-work");
  const noDate = page.getByRole("region", { name: "No due date" });
  const firstExpected: Array<[title: string, label: string, href: string]> = [
    ["Activate a framework", "Activate a framework", "/frameworks"],
    ["Record program scope", "Record program scope", "/program-scope"],
    ["Record applicability", "Record applicability", "/applicability-statements"],
    ["Add starter controls", "Add starter controls", "/controls?starter=frameworks"],
    ["Schedule control reviews", "Schedule reviews", "/controls"],
    ["Link a policy", "Link a policy", "/policies"],
    ["Add evidence items", "Add evidence items", "/controls"],
    ["Assign policies for acknowledgement", "Assign policies", "/policies"],
    ["Connect a source", "Connect a source", "/connectors"],
    ["Add vendors", "Add vendors", "/vendors"],
    ["Assess risks", "Assess risks", "/risk-register"],
    ["Create an audit engagement", "Create an engagement", "/audit-engagements"],
    ["Information security policy", "Publish policy", "/policies"],
    ["Quarterly access review", "Collect evidence", "/controls/701?tab=evidence"],
  ];
  for (const [title, label, href] of firstExpected) {
    const row = noDate.getByRole("row").filter({ hasText: title });
    const actionLink = row.getByRole("cell").last().getByRole("link", { name: label, exact: true });
    await expect(actionLink, title).toHaveAttribute("href", href);
  }

  // Second pass: single-pack token and follow-on variants for steps whose records already exist.
  const secondPassItems: WorkItem[] = [
    item({
      kind: "setup_step",
      id: "requirements_mapped",
      parentId: "shipped/aicpa-soc2-security/2017",
      title: "Map SOC 2 controls",
    }),
    item({ kind: "setup_step", id: "policies_in_force", parentId: null, title: "Publish remaining policies" }),
    item({ kind: "setup_step", id: "connectors_working", parentId: "check", title: "Check existing connectors" }),
    item({ kind: "setup_step", id: "vendors_tiered", parentId: "tier", title: "Tier existing vendors" }),
    item({ kind: "setup_step", id: "auditor_invited", parentId: "invite", title: "Invite an auditor to engagement" }),
  ];
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeSession(page, operator, async () => ({
    status: 200,
    json: {
      ...queue(operator, { noDate: group(secondPassItems) }),
      asked: [...askedOf.operator, "setup_step"],
    },
  }));
  await page.goto("/my-work");
  const secondExpected: Array<[title: string, label: string, href: string]> = [
    ["Map SOC 2 controls", "Map controls", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017"],
    ["Publish remaining policies", "Publish policies", "/policies"],
    ["Check existing connectors", "Check connectors", "/connectors"],
    ["Tier existing vendors", "Tier vendors", "/vendors"],
    ["Invite an auditor to engagement", "Invite an auditor", "/audit-engagements"],
  ];
  for (const [title, label, href] of secondExpected) {
    const row = noDate.getByRole("row").filter({ hasText: title });
    const actionLink = row.getByRole("cell").last().getByRole("link", { name: label, exact: true });
    await expect(actionLink, title).toHaveAttribute("href", href);
  }
});

test("shows role-appropriate setup items for a control owner, an administrator, and a compliance manager", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const administratorOnly: WorkspaceAccess = {
    ...operator,
    memberId: "alex-admin",
    presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  const complianceManager: WorkspaceAccess = {
    ...operator,
    memberId: "priya-manager",
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
      { capability: "test_settings", reach: "workspace" },
    ],
  };

  const cases: Array<{
    access: WorkspaceAccess;
    asked: WorkKind[];
    items: WorkItem[];
    expected: Array<[title: string, kindLabel: string, actionLabel: string, href: string]>;
  }> = [
    {
      access: controlOwner,
      asked: ["control_review", "evidence_request", "remediation_task", "setup_evidence"],
      items: [item({ kind: "setup_evidence", id: "52", parentId: "701", title: "Quarterly access review log" })],
      expected: [["Quarterly access review log", "Required evidence", "Collect evidence", "/controls/701?tab=evidence"]],
    },
    {
      access: administratorOnly,
      asked: ["connector_attention", "setup_step"],
      items: [item({ kind: "setup_step", id: "connectors_working", parentId: "none", title: "Connect a source" })],
      expected: [["Connect a source", "Setup step", "Connect a source", "/connectors"]],
    },
    {
      access: complianceManager,
      asked: [...askedOf.operator, "setup_step", "setup_policy"],
      items: [
        item({ kind: "setup_step", id: "frameworks_active", title: "Activate a framework" }),
        item({ kind: "setup_policy", id: "14", title: "Access control policy" }),
      ],
      expected: [
        ["Activate a framework", "Setup step", "Activate a framework", "/frameworks"],
        ["Access control policy", "Required policy", "Publish policy", "/policies"],
      ],
    },
  ];

  for (const scenario of cases) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeSession(page, scenario.access, async () => ({
      status: 200,
      json: {
        ...queue(scenario.access, { noDate: group(scenario.items) }),
        asked: scenario.asked,
      },
    }));
    await page.goto("/my-work");
    const noDate = page.getByRole("region", { name: "No due date" });
    for (const [title, kindLabel, label, href] of scenario.expected) {
      const row = noDate.getByRole("row").filter({ hasText: title });
      await expect(row.getByText(kindLabel, { exact: true }), `${scenario.access.memberId}: ${title}`).toBeVisible();
      const actionLink = row.getByRole("cell").last().getByRole("link", { name: label, exact: true });
      await expect(actionLink, `${scenario.access.memberId}: ${title}`).toHaveAttribute("href", href);
    }
  }
});

function utcDay(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

const priya = person(operator.memberId, "Priya Shah");
const dana = person("dana-lee", "Dana Lee");
const omar = person("omar-haddad", "Omar Haddad");
const former = person("marco-alvarez", "Marco Alvarez", false);

function filterItemsByKinds(items: readonly WorkItem[], kinds: readonly string[] | null): WorkItem[] {
  if (!kinds || kinds.length === 0) return [...items];
  return items.filter((entry) => kinds.includes(entry.kind));
}

function buildFilteredQueue(
  access: WorkspaceAccess,
  scope: WorkScope,
  byGroup: Partial<Record<keyof MyWork["groups"], WorkItem[]>>,
  kinds: readonly string[] | null,
): MyWork {
  const overdue = filterItemsByKinds(byGroup.overdue ?? [], kinds);
  const dueSoon = filterItemsByKinds(byGroup.dueSoon ?? [], kinds);
  const upcoming = filterItemsByKinds(byGroup.upcoming ?? [], kinds);
  const waiting = filterItemsByKinds(byGroup.waiting ?? [], kinds);
  const noDate = filterItemsByKinds(byGroup.noDate ?? [], kinds);
  return {
    ...queue(access, {
      overdue: group(overdue),
      dueSoon: group(dueSoon),
      upcoming: group(upcoming),
      waiting: group(waiting),
      noDate: group(noDate),
    }),
    scope,
  };
}

test("lets an operator switch between mine, everyone, and no owner, filter by kind and urgency, and hides the switch from non-managers", async ({ page }) => {
  const queries: string[] = [];
  const everyoneByGroup: Partial<Record<keyof MyWork["groups"], WorkItem[]>> = {
    overdue: [
      item({
        kind: "evidence_request",
        id: "301",
        parentId: "701",
        title: "Production change approval",
        dueOn: "2026-11-28",
        owner: dana,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
      item({
        kind: "evidence_request",
        id: "302",
        parentId: "702",
        primaryAction: "assign_owner",
        title: "Firewall review export",
        dueOn: "2026-11-25",
        owner: former,
        ownerActive: false,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
      item({
        kind: "control_review",
        id: "705",
        revision: 2,
        title: "Privileged access review",
        dueOn: "2026-11-29",
        owner: priya,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
    ],
    waiting: [
      item({
        kind: "failed_check",
        id: "chk-failed-1",
        checkId: "chk-failed-1",
        title: "Branch protection on payments",
        waitingSince: "2026-12-02",
      }),
    ],
    upcoming: [
      item({
        kind: "evidence_request",
        id: "303",
        parentId: "703",
        title: "Annual security questionnaire",
        dueOn: "2026-12-28",
        owner: dana,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
    ],
    noDate: [
      item({
        kind: "control_owner",
        id: "710",
        revision: 1,
        title: "Encryption key rotation",
        owner: null,
        ownerActive: false,
        canAssignOwner: true,
      }),
    ],
  };
  const noOwnerByGroup: Partial<Record<keyof MyWork["groups"], WorkItem[]>> = {
    overdue: [everyoneByGroup.overdue![1]!],
    noDate: [everyoneByGroup.noDate![0]!],
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    queries.push(`${url.pathname}${url.search}`);
    const scope = (url.searchParams.get("scope") ?? "mine") as WorkScope;
    const kinds = url.searchParams.get("kind")?.split(",").filter(Boolean) ?? null;
    if (scope === "everyone") {
      return route.fulfill({ json: buildFilteredQueue(operator, "everyone", everyoneByGroup, kinds) });
    }
    if (scope === "no_owner") {
      return route.fulfill({ json: buildFilteredQueue(operator, "no_owner", noOwnerByGroup, kinds) });
    }
    return route.fulfill({ json: buildFilteredQueue(operator, "mine", { overdue: [everyoneByGroup.overdue![2]!] }, kinds) });
  });

  await page.goto("/my-work");
  const scopeGroup = page.getByRole("radiogroup", { name: "Queue scope" });
  await expect(scopeGroup.getByRole("radio")).toHaveText(["Mine", "Everyone", "No owner"]);
  await expect(scopeGroup.getByRole("radio", { name: "Mine", exact: true })).toBeChecked();
  expect(queries).toEqual(["/api/my-work"]);

  // Switch to Everyone: Owner column appears with Person display names (never raw member IDs).
  await scopeGroup.getByRole("radio", { name: "Everyone", exact: true }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=everyone");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue", "Waiting", "Upcoming", "No due date"]);
  const overdue = page.getByRole("region", { name: "Overdue" });
  for (const header of ["Item", "Owner", "Why", "Action"]) {
    await expect(overdue.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  const danaRow = overdue.getByRole("row").filter({ hasText: "Production change approval" });
  await expect(danaRow).toContainText("Dana Lee");
  await expect(danaRow).not.toContainText("dana-lee");
  // Another member's evidence request links to the request record rather than opening the assignee submit drawer.
  await expect(danaRow.getByRole("link", { name: "Upload evidence", exact: true }))
    .toHaveAttribute("href", "/controls?control=701&request=301");
  const formerRow = overdue.getByRole("row").filter({ hasText: "Firewall review export" });
  await expect(formerRow).toContainText("Marco Alvarez");
  await expect(formerRow).toContainText("Left the workspace");
  await expect(formerRow).toContainText("Overdue · due 25 Nov 2026");
  const waitingRow = page.getByRole("region", { name: "Waiting" }).getByRole("row").filter({ hasText: "Branch protection" });
  await expect(waitingRow).toContainText("Workspace");
  const noDateRow = page.getByRole("region", { name: "No due date" }).getByRole("row").filter({ hasText: "Encryption key rotation" });
  await expect(noDateRow).toContainText("No owner");

  // Filter by Kind = Evidence request and Urgency = Overdue across Everyone.
  await page.getByRole("combobox", { name: "Kind" }).click();
  await page.getByRole("option", { name: "Evidence request", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=everyone&kind=evidence_request");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue", "Upcoming"]);
  await page.getByRole("combobox", { name: "Urgency" }).click();
  await page.getByRole("option", { name: "Overdue", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue"]);
  await expect(overdue.getByRole("row")).toHaveCount(3);
  await expect(page.getByText(/^2 items · As of /)).toBeVisible();

  // Switch to No owner and clear filters: lists exactly open unowned items with count.
  await scopeGroup.getByRole("radio", { name: "No owner", exact: true }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=no_owner&kind=evidence_request");
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=no_owner");
  await expect(page.getByText(/^2 items · As of /)).toBeVisible();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue", "No due date"]);

  // Participants, testers, reviewers, and control-owner-only internal members never see the scope switch.
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  for (const restricted of [participant, tester, reviewer, controlOwner]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    const seen: string[] = [];
    await routeSession(page, restricted, async () => ({ status: 200, json: queue(restricted) }));
    await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
      seen.push(new URL(route.request().url()).search);
      return route.fulfill({ json: queue(restricted) });
    });
    await page.goto("/my-work");
    await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    await expect(page.getByRole("radiogroup", { name: "Queue scope" }), restricted.role).toHaveCount(0);
    expect(seen.every((search) => search === "")).toBe(true);
  }
});

test("renders team owner column and sticky bulk toolbar cleanly across 1440, 768, and 360 px", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const everyoneQueue = buildFilteredQueue(operator, "everyone", {
    overdue: [
      item({
        kind: "evidence_request",
        id: "301",
        parentId: "701",
        title: "Production change approval",
        dueOn: "2026-11-28",
        owner: dana,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
      item({
        kind: "control_owner",
        id: "709",
        revision: 1,
        title: "Backup recovery drill",
        dueOn: "2026-11-29",
        owner: null,
        ownerActive: false,
        canAssignOwner: true,
      }),
    ],
    waiting: [
      item({
        kind: "failed_check",
        id: "chk-failed-1",
        checkId: "chk-failed-1",
        title: "Branch protection on main",
        waitingSince: "2026-12-02",
      }),
    ],
    dueSoon: [
      item({
        kind: "control_review",
        id: "702",
        revision: 2,
        title: "Access review for operators",
        dueOn: "2026-12-06",
        owner: former,
        ownerActive: false,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
    ],
  }, null);

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope") ?? "mine";
    return route.fulfill({ json: scope === "everyone" ? everyoneQueue : operatorQueue });
  });

  await page.goto("/my-work");
  await page.getByRole("radiogroup", { name: "Queue scope" }).getByRole("radio", { name: "Everyone", exact: true }).click();
  const overdue = page.getByRole("region", { name: "Overdue" });
  await expect(overdue.getByText("Dana Lee")).toBeVisible();
  await expect(overdue.getByText("No owner")).toBeVisible();
  await expect(page.getByRole("region", { name: "Due soon" }).getByText("Left the workspace")).toBeVisible();
  // A group with zero selectable items renders no checkboxes.
  await expect(page.getByRole("region", { name: "Waiting" }).getByRole("checkbox")).toHaveCount(0);

  await overdue.getByRole("checkbox", { name: "Production change approval" }).check();
  await page.getByRole("region", { name: "Due soon" }).getByRole("checkbox", { name: "Access review for operators" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected work items" });
  await expect(toolbar).toBeVisible();
  await expect(toolbar).toContainText("2 selected");

  if (!isWide(page)) {
    await expect(toolbar.getByRole("button", { name: "Assign owner", exact: true })).toBeVisible();
    await toolbar.getByRole("button", { name: "More actions for the selected items", exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "Move due date", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
  } else {
    await expect(toolbar.getByRole("button", { name: "Assign owner", exact: true })).toBeEnabled();
    await expect(toolbar.getByRole("button", { name: "Move due date", exact: true })).toBeEnabled();
  }

  await expectNoHorizontalOverflow(page);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("assigns five selected items across urgency groups to a new owner in one step and keeps selection on refusal", async ({ page }) => {
  let reassigned = false;
  let assignStatus = 201;
  const writes: Array<Record<string, unknown>> = [];

  const fiveItems = () => {
    const owner = reassigned ? omar : dana;
    return {
      overdue: [
        item({
          kind: "evidence_request", id: "301", parentId: "701", title: "Change approval log",
          dueOn: "2026-11-28", owner, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
        }),
        item({
          kind: "evidence_request", id: "302", parentId: "702", title: "Quarterly access export",
          dueOn: "2026-11-29", owner, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
        }),
      ],
      dueSoon: [
        item({
          kind: "control_review", id: "801", revision: 1, title: "Key rotation review",
          dueOn: "2026-12-06", owner, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
        }),
        item({
          kind: "control_review", id: "802", revision: 1, title: "Incident playbook review",
          dueOn: "2026-12-07", owner, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
        }),
        item({
          kind: "control_review", id: "803", revision: 1, title: "Vendor onboarding review",
          dueOn: "2026-12-08", owner, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
        }),
      ],
    };
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    return route.fulfill({ json: buildFilteredQueue(operator, scope, fiveItems(), null) });
  });
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[omar.id, omar.displayName], [dana.id, dana.displayName]]) }));
  await page.route("**/api/my-work/bulk/assign-owner", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    if (assignStatus !== 201) {
      return route.fulfill({ status: assignStatus, json: { error: "invalid_remediation_owner" } });
    }
    reassigned = true;
    return route.fulfill({
      status: 201,
      json: { access: operator, updated: body.items, skipped: [] },
    });
  });

  await page.goto("/my-work");
  await page.getByRole("radiogroup", { name: "Queue scope" }).getByRole("radio", { name: "Everyone", exact: true }).click();
  const overdue = page.getByRole("region", { name: "Overdue" });
  const dueSoon = page.getByRole("region", { name: "Due soon" });

  // Select 2 items in Overdue + 3 items in Due soon = 5 items total.
  await overdue.getByRole("checkbox", { name: "Change approval log" }).check();
  await overdue.getByRole("checkbox", { name: "Quarterly access export" }).check();
  await dueSoon.getByRole("checkbox", { name: "Key rotation review" }).check();
  await dueSoon.getByRole("checkbox", { name: "Incident playbook review" }).check();
  await dueSoon.getByRole("checkbox", { name: "Vendor onboarding review" }).check();

  const toolbar = page.getByRole("toolbar", { name: "Selected work items" });
  await expect(toolbar).toContainText("5 selected");
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();

  const dialog = page.getByRole("dialog", { name: "Assign owner" });
  await expect(dialog.getByText("5 items selected")).toBeVisible();
  // Submitting empty form is refused client-side (owner + reason required for evidence requests).
  await dialog.getByRole("button", { name: "Assign 5 items", exact: true }).click();
  expect(writes).toHaveLength(0);

  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await dialog.getByLabel("Reason").fill("Omar owns Q1 change and review work.");

  // A 422 server error stays in the dialog and keeps selection if cancelled.
  assignStatus = 422;
  await dialog.getByRole("button", { name: "Assign 5 items", exact: true }).click();
  await expect(dialog.getByRole("alert").filter({ hasText: "cannot own all of the selected items" })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(toolbar).toContainText("5 selected");

  // Retry succeeds and moves all 5 items to Omar Haddad.
  assignStatus = 201;
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
  const retryDialog = page.getByRole("dialog", { name: "Assign owner" });
  await retryDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await retryDialog.getByLabel("Reason").fill("Omar owns Q1 change and review work.");
  await retryDialog.getByRole("button", { name: "Assign 5 items", exact: true }).click();

  await expect(retryDialog).toHaveCount(0);
  await expect(notifications(page)).toContainText("5 items assigned.");
  await expect(toolbar).toHaveCount(0);
  expect(writes.at(-1)).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    ownerMemberId: omar.id,
    reason: "Omar owns Q1 change and review work.",
    items: [
      { kind: "evidence_request", id: "301", parentId: "701" },
      { kind: "evidence_request", id: "302", parentId: "702" },
      { kind: "control_review", id: "801" },
      { kind: "control_review", id: "802" },
      { kind: "control_review", id: "803" },
    ],
  });
  await expect(overdue.getByRole("row").filter({ hasText: "Change approval log" })).toContainText("Omar Haddad");
  await expect(dueSoon.getByRole("row").filter({ hasText: "Vendor onboarding review" })).toContainText("Omar Haddad");
});

test("moves due dates only for movable selected items, rejects past dates, and names skipped items", async ({ page }) => {
  const writes: Array<Record<string, unknown>> = [];
  const mixedItems: Partial<Record<keyof MyWork["groups"], WorkItem[]>> = {
    overdue: [
      item({
        kind: "evidence_request", id: "301", parentId: "701", title: "Access export",
        dueOn: "2026-11-28", owner: dana, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
      }),
      item({
        kind: "control_review", id: "801", revision: 1, title: "Scheduled control review",
        dueOn: "2026-11-29", owner: dana, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
      }),
      item({
        kind: "remediation_task", id: "901", checkId: "chk-1", title: "Fix branch protection",
        dueOn: "2026-11-30", owner: dana, ownerActive: true, canAssignOwner: true, canMoveDueDate: false,
      }),
    ],
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    return route.fulfill({ json: buildFilteredQueue(operator, scope, mixedItems, null) });
  });
  await page.route("**/api/my-work/bulk/due-date", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    const items = body.items as Array<Record<string, unknown>>;
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        updated: [items[0]!],
        skipped: [{ ...items[1]!, reason: "not_movable" }],
      },
    });
  });

  await page.goto("/my-work");
  await page.getByRole("radiogroup", { name: "Queue scope" }).getByRole("radio", { name: "Everyone", exact: true }).click();
  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("checkbox", { name: "Access export" }).check();
  await overdue.getByRole("checkbox", { name: "Scheduled control review" }).check();
  await overdue.getByRole("checkbox", { name: "Fix branch protection" }).check();

  await page.getByRole("toolbar", { name: "Selected work items" }).getByRole("button", { name: "Move due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Move due date" });
  await expect(dialog.getByText("2 of 3 selected items allow moving due dates")).toBeVisible();

  await dialog.getByLabel("New due date (UTC)").fill(utcDay(-1));
  await dialog.getByLabel("Reason").fill("Audit window shifted.");
  await dialog.getByRole("button", { name: "Move 2 due dates", exact: true }).click();
  await expect(dialog.getByLabel("New due date (UTC)")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  const dueOn = utcDay(30);
  await dialog.getByLabel("New due date (UTC)").fill(dueOn);
  await dialog.getByRole("button", { name: "Move 2 due dates", exact: true }).click();
  await expect(dialog).toHaveCount(0);

  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    dueOn,
    reason: "Audit window shifted.",
    items: [
      { kind: "evidence_request", id: "301", parentId: "701" },
      { kind: "control_review", id: "801" },
    ],
  });
  await expect(notifications(page)).toContainText("1 item given a new due date.");
  await expect(page.getByText("1 item updated, 1 item skipped")).toBeVisible();
  await expect(page.getByText("Scheduled control review: Its due date is set by a review schedule.")).toBeVisible();
});

test("separates check result badges from their checked date with a middot and draws Upcoming dates with a clock", async ({ page }) => {
  const withChecks = queue(operator, {
    waiting: group([
      item({
        kind: "failed_check",
        id: "chk-failed-1",
        checkId: "chk-failed-1",
        title: "Branch protection on main",
        waitingSince: "2026-12-03",
      }),
      item({
        kind: "insufficient_evidence",
        id: "chk-insuff-2",
        checkId: "chk-insuff-2",
        title: "Admin MFA enforcement",
        waitingSince: "2026-12-04",
      }),
    ]),
    dueSoon: group([
      item({ kind: "control_review", id: "702", revision: 1, title: "Access review", dueOn: "2026-12-06" }),
    ]),
    upcoming: group([
      item({ kind: "control_review", id: "703", revision: 1, title: "Annual policy review", dueOn: "2027-03-01" }),
    ]),
  });

  await routeSession(page, operator, async () => ({ status: 200, json: withChecks }));
  await page.goto("/my-work");

  const waiting = page.getByRole("region", { name: "Waiting for you" });
  for (const [title, badge, checked] of [
    ["Branch protection on main", "Failed", "checked 3 Dec 2026"],
    ["Admin MFA enforcement", "Insufficient evidence", "checked 4 Dec 2026"],
  ] as const) {
    const row = waiting.getByRole("row").filter({ hasText: title });
    await expect(row.getByText(badge, { exact: true })).toBeVisible();
    await expect(row.getByText(checked)).toBeVisible();
    await expect(row.locator(".oc-facts-line .oc-fact-mark")).toHaveCount(2);
  }

  const dueSoonRow = page.getByRole("region", { name: "Due soon" }).getByRole("row").filter({ hasText: "Access review" });
  const dueSoonStatus = dueSoonRow.locator('[data-status-form="plain"]');
  const upcomingRow = page.getByRole("region", { name: "Upcoming" }).getByRole("row").filter({ hasText: "Annual policy review" });
  const upcomingStatus = upcomingRow.locator('[data-status-form="plain"]');
  await expect(upcomingStatus).toContainText("Due 1 Mar 2027");
  await expect(upcomingStatus.locator("svg")).toHaveCount(1);
  const dueSoonColor = await dueSoonStatus.getByText("Due 6 Dec 2026").evaluate((el) => getComputedStyle(el).color);
  const upcomingColor = await upcomingStatus.getByText("Due 1 Mar 2027").evaluate((el) => getComputedStyle(el).color);
  expect(upcomingColor).toBe(dueSoonColor);
});
