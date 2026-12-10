import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkAction, WorkGroup, WorkItem, WorkKind } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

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
  risk_owner_acceptance: "accept_residual_risk",
  management_review: "open_management_review",
  internal_audit: "open_internal_audit",
  corrective_action: "open_corrective_action",
  review_follow_up: "respond",
  setup_evidence: "collect_evidence",
  setup_policy: "publish_policy",
  setup_step: "complete_setup",
  processing_activity: "open_processing_activity",
  data_subject_request: "open_data_subject_request",
  vulnerability: "open_vulnerability",
  change_record: "open_change_record",
  security_incident: "open_incident",
  incident_follow_up: "open_incident_follow_up",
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

test("shows the next page of one group on request and keeps the rows already shown", async ({ page }) => {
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
  await expect(overdue.getByText("Showing 30 of 35")).toBeVisible();
  await expect(overdue.getByRole("row")).toHaveCount(31);
  await expect(overdue.getByText("Control review 134")).toHaveCount(0);

  await overdue.getByRole("button", { name: "Show more" }).click();
  await expect(overdue.getByRole("row")).toHaveCount(36);
  expect(pageRequests).toEqual([`/api/my-work/overdue?${new URLSearchParams({ cursor: firstCursor })}`]);
  await expect(overdue.getByText("35 items")).toBeVisible();
  await expect(overdue.getByRole("button", { name: "Show more" })).toHaveCount(0);
  await expect(rowLink(page, overdue.getByRole("row").filter({ hasText: "Control review 130" }), "Control review 130", "Review control"))
    .toBeFocused();
  await expect(overdue.getByText("Control review 100", { exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
});

test("says when more items could not be loaded and loads them on retry", async ({ page }) => {
  let status = 503;
  const open = queue(operator, { overdue: { total: 31, items: reviewControls(100, 30), nextCursor: "2026-11-20|control_review|129" } });
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.route("**/api/my-work/*", (route) => route.fulfill(status === 200
    ? { json: { access: operator, asOf: "2026-12-03T09:20:00Z", group: { total: 31, items: reviewControls(130, 1), nextCursor: null } } }
    : { status, json: { error: "access_unavailable" } }));
  await page.goto("/?view=my-work");

  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("button", { name: "Show more" }).click();
  await expect(overdue.getByText("More items could not be loaded")).toBeVisible();
  await expect(overdue.getByRole("row")).toHaveCount(31);

  status = 200;
  await overdue.getByRole("button", { name: "Retry" }).click();
  await expect(overdue.getByRole("row")).toHaveCount(32);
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
  await expect(page.getByRole("button", { name: "Show more" })).toBeVisible();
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

test("does not offer Program overview to a reviewer on My work", async ({ page }) => {
  await routeSession(page, reviewer, async () => ({
    status: 200,
    json: queue(reviewer, {
      noDate: group([item({ kind: "engagement", id: "12", title: "FY2026 SOC 2 Type II audit" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  await expect(rowLink(page, page.getByRole("row").filter({ hasText: "FY2026 SOC 2 Type II audit" }), /FY2026 SOC 2 Type II audit/, "Review"))
    .toHaveAttribute("href", "/audit-engagements?engagement=12");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);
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

test("CrowdStrike Falcon, Microsoft Defender for Endpoint, Datadog, KnowBe4, 1Password, PagerDuty, BambooHR, Deel, Jira Cloud, Linear and Snyk connections needing attention open their own screens", async ({ page }) => {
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
        item({ kind: "connector_attention", id: "snyk", title: "Snyk", waitingSince: "2026-12-09" }),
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
  const snykRow = waiting.getByRole("row").filter({ hasText: "Snyk" });
  await expect(rowLink(page, snykRow, "Snyk", "Open connection")).toHaveAttribute("href", "/snyk");
});

test("lists risk acceptance decisions, owner residual acceptances, and acceptance reviews with direct risk links", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: {
      ...queue(operator, {
        overdue: group([item({
          kind: "risk_acceptance_review", id: "29", parentId: "5", revision: 2, title: "Legacy settlement batch cannot be signed",
          dueOn: "2026-11-30",
        })]),
        waiting: group([
          item({
            kind: "risk_acceptance_decision", id: "31", parentId: "6", revision: 4, title: "Shared cloud console logging gap",
            waitingSince: "2026-12-01",
          }),
          item({
            kind: "risk_owner_acceptance", id: "33", revision: 2, title: "Unencrypted backup archive",
            waitingSince: "2026-12-01",
          }),
        ]),
      }),
      asked: [...askedOf.operator, "risk_acceptance_decision", "risk_acceptance_review", "risk_owner_acceptance"],
    },
  }));
  await page.goto("/?view=my-work");

  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const decision = waiting.getByRole("row").filter({ hasText: "Shared cloud console" });
  await expect(decision.getByText("Risk acceptance", { exact: true })).toBeVisible();
  await expect(decision.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(decision.getByRole("link", { name: "Decide", exact: true })).toHaveAttribute(
    "href",
    "/risk-register?risk=31&tab=acceptance",
  );

  const ownerAcceptance = waiting.getByRole("row").filter({ hasText: "Unencrypted backup archive" });
  await expect(ownerAcceptance.getByText("Residual risk acceptance", { exact: true })).toBeVisible();
  await expect(ownerAcceptance.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(ownerAcceptance.getByRole("link", { name: "Accept residual risk", exact: true })).toHaveAttribute(
    "href",
    "/risk-register?risk=33&tab=acceptance",
  );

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

test("lists due, overdue, and undated items from all five registers and incident follow-ups on My work and Home", async ({ page }) => {
  const registerKinds: readonly WorkKind[] = [
    "processing_activity",
    "data_subject_request",
    "vulnerability",
    "change_record",
    "security_incident",
    "incident_follow_up",
  ];
  const registerActions: readonly WorkAction[] = registerKinds.map((kind) => actions[kind]);
  const registerQueue: MyWork = {
    ...queue(operator, {
      overdue: group([
        item({
          kind: "processing_activity",
          id: "11",
          revision: 2,
          title: "Customer billing ledger processing",
          dueOn: "2026-11-29",
        }),
        item({
          kind: "data_subject_request",
          id: "22",
          title: "DSR-2026-041",
          dueOn: "2026-12-01",
        }),
        item({
          kind: "change_record",
          id: "44",
          title: "Emergency firewall egress rule update",
          // Same UTC day as `asOf` when an emergency change approval window already lapsed.
          dueOn: "2026-12-03",
        }),
        item({
          kind: "security_incident",
          id: "55",
          title: "INC-0012 · Customer export bucket misconfiguration",
          dueOn: "2026-12-02",
        }),
      ]),
      dueSoon: group([
        item({
          kind: "vulnerability",
          id: "33",
          title: "Upgrade OpenSSL on billing gateway",
          detail: "CVE-2026-4410",
          dueOn: "2026-12-06",
        }),
        item({
          kind: "incident_follow_up",
          id: "91",
          parentId: "55",
          title: "INC-0012 · Rotate storage signing credentials",
          detail: "Customer export bucket misconfiguration",
          dueOn: "2026-12-07",
        }),
      ]),
      noDate: group([
        item({
          kind: "incident_follow_up",
          id: "92",
          parentId: "56",
          title: "INC-0013 · Document incident escalation runbook",
          detail: "Webhook replay outage",
        }),
      ]),
    }),
    asked: [...registerKinds],
  };

  const expectedRows: ReadonlyArray<{
    region: "Overdue" | "Due soon" | "No due date";
    title: string;
    href: string;
    dueOn?: string;
    detail?: string;
  }> = [
    {
      region: "Overdue",
      title: "Customer billing ledger processing",
      href: "/processing-activities/11",
      dueOn: "2026-11-29",
    },
    {
      region: "Overdue",
      title: "DSR-2026-041",
      href: "/data-subject-requests?request=22",
      dueOn: "2026-12-01",
    },
    {
      region: "Overdue",
      title: "Emergency firewall egress rule update",
      href: "/changes/44",
      dueOn: "2026-12-03",
    },
    {
      region: "Overdue",
      title: "INC-0012 · Customer export bucket misconfiguration",
      href: "/incidents/55?tab=breach",
      dueOn: "2026-12-02",
    },
    {
      region: "Due soon",
      title: "Upgrade OpenSSL on billing gateway",
      href: "/vulnerabilities/33",
      dueOn: "2026-12-06",
      detail: "CVE-2026-4410",
    },
    {
      region: "Due soon",
      title: "INC-0012 · Rotate storage signing credentials",
      href: "/incidents/55?tab=details",
      dueOn: "2026-12-07",
      detail: "Customer export bucket misconfiguration",
    },
    {
      region: "No due date",
      title: "INC-0013 · Document incident escalation runbook",
      href: "/incidents/56?tab=details",
      detail: "Webhook replay outage",
    },
  ];

  await routeSession(page, operator, async () => ({ status: 200, json: registerQueue }));
  await page.goto("/my-work");

  const main = page.getByRole("main");
  await expect(main.getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(expectedRows.length);
  for (const entry of expectedRows) {
    const row = page.getByRole("region", { name: entry.region, exact: true })
      .getByRole("row")
      .filter({ hasText: entry.title });
    await expect(row).toHaveCount(1);
    await expect(row.locator(`a[href="${entry.href}"]`)).toHaveCount(2);
    if (entry.dueOn) {
      await expect(row.locator(`time[datetime="${entry.dueOn}"]`)).toBeVisible();
    }
    if (entry.detail) {
      await expect(row).toContainText(entry.detail);
    }
  }
  for (const slug of [...registerKinds, ...registerActions]) {
    await expect(main.getByText(slug, { exact: true })).toHaveCount(0);
  }
  await expect(main.getByText(/\b0 days late\b/)).toHaveCount(0);
  await expect(main.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);

  // Home surfaces the same register rows inside Needs attention with their record links.
  await page.goto("/");
  const needsAttention = page.getByRole("region", { name: "Needs attention", exact: true });
  await expect(needsAttention.getByRole("row").filter({ has: page.getByRole("cell") }))
    .toHaveCount(expectedRows.length);
  for (const entry of expectedRows) {
    await expect(needsAttention.locator(`a[href="${entry.href}"]`).first()).toBeVisible();
  }
  await expect(needsAttention.getByText(/\b0 days late\b/)).toHaveCount(0);
});
