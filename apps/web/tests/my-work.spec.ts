import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle, followRailLink } from "./support/workspaceNavigation";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { MyWork, WorkAction, WorkGroup, WorkItem, WorkKind, WorkScope } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { chosenPerson, memberPage } from "./support/personPicker";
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
  policy_acknowledgements_overdue: "send_reminders",
  policy_acknowledgement_renewal: "start_renewal",
  training: "complete_training",
  mention: "respond",
  ad_hoc_task: "complete_task",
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
    groups: {
      overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup, ...groups,
    },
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
  await navigationToggle(page).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

/** Below 640 px a row's one control is its action; from 640 px its title is a link as well. */
function isWide(page: Page) {
  return (page.viewportSize()?.width ?? 1440) >= 640;
}

/** The link that opens a row: its title at every width (R5). */
function rowLink(_page: Page, row: Locator, title: string | RegExp, _action: string) {
  return row.getByRole("link", { name: title });
}

async function expectRowHasSingleTitleLink(page: Page, rows: Locator) {
  if (isWide(page)) return;
  const bodyRows = await rows.all();
  expect(bodyRows.length).toBeGreaterThan(0);
  for (const row of bodyRows) {
    await expect(row.locator("a")).toHaveCount(1);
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
  const headings = page.getByRole("heading", { level: 2 });
  await expect(headings).toHaveText(["Overdue", "Due soon", "Upcoming", "No due date"]);
  await expect(page.getByRole("region", { name: "Due soon" }).getByText("Within 7 days", { exact: true })).toBeVisible();
  const overdueChip = page.getByRole("button", { name: "Overdue 2", exact: true });
  await expect(overdueChip).toBeVisible();
  await overdueChip.hover();
  await expect(page.getByRole("tooltip")).toContainText("As of 3 Dec 2026, 09:15 UTC");

  const overdue = page.getByRole("region", { name: "Overdue" });
  const requestRow = overdue.getByRole("listitem").filter({ hasText: "Production change approval" });
  const requestHref = "/controls?control=701&request=301";
  const wide = isWide(page);
  await expect(requestRow.getByRole("link", { name: "Production change approval" })).toHaveAttribute("href", requestHref);
  await expect(requestRow.getByRole("button", { name: /^Actions for / })).toHaveCount(0);
  await expect(requestRow.getByText("Overdue", { exact: true })).toBeVisible();
  await expect(requestRow.getByText("5 days late", { exact: true })).toBeVisible();
  await expect(requestRow.getByText("Evidence request", { exact: true })).toBeVisible();
  await expect(requestRow.locator('time[datetime="2026-11-28"]')).toHaveText("28 Nov 2026");
  const exceptionRow = overdue.getByRole("listitem").filter({ hasText: "Branch protection exception" });
  await expect(exceptionRow.getByText("Expired exception", { exact: true })).toBeVisible();
  await expect(exceptionRow.getByText("Overdue", { exact: true })).toBeVisible();
  await expect(exceptionRow.locator('time[datetime="2026-11-30"]')).toHaveText("30 Nov 2026");
  await expect(exceptionRow.getByText("3 days late", { exact: true })).toBeVisible();
  await expect(exceptionRow.getByRole("link", { name: "Branch protection exception" })).toHaveAttribute(
    "href",
    "/evidence?check=chk-failed-102&renew=9",
  );
  await expect(page.getByRole("columnheader")).toHaveCount(0);
  await expect(page.getByText(/\bYou\b/)).toHaveCount(0);

  const reviewRow = page.getByRole("region", { name: "Due soon" }).getByRole("listitem").filter({ hasText: "Access review" });
  await expect(reviewRow.getByRole("link", { name: "Access review" }))
    .toHaveAttribute("href", "/controls/702?revision=3");
  await expect(reviewRow.getByText("Due 6 Dec 2026")).toBeVisible();
  await expect(reviewRow.locator('time[datetime="2026-12-06"]')).toHaveText("6 Dec 2026");

  const upcoming = page.getByRole("region", { name: "Upcoming" });
  await expect(rowLink(page, upcoming.getByRole("listitem").filter({ hasText: "Quarterly independent" }), /Quarterly independent/, "Review control"))
    .toHaveAttribute("href", "/controls/703?revision=1");
  await expect(upcoming.getByText("Due 17 Dec 2026")).toBeVisible();

  const undated = page.getByRole("region", { name: "No due date" });
  // A check's remediation task opens in place: clicking the row opens the drawer directly without a repeated per-row button.
  const taskRow = undated.getByRole("listitem").filter({ hasText: "Enable branch protection" });
  await expect(taskRow.getByRole("link", { name: /Enable branch protection/ })).toBeVisible();
  await expect(taskRow.getByRole("link", { name: "Open check" })).toHaveCount(0);
  await expect(undated.getByRole("listitem").getByText("No due date")).toHaveCount(0);

  await expect(page.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
  await expect(page.getByText(/sha256:/)).toHaveCount(0);
  await expect(page.getByText(/chk-failed/)).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);

  const queueRows = page.getByRole("main").getByRole("region").getByRole("listitem");
  await expectRowHasSingleTitleLink(page, queueRows);
  if (!wide) {
    // The whole row is the touch target on a phone.
    for (const row of await queueRows.all()) {
      const box = await row.boundingBox();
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
  const rows = waiting.getByRole("listitem");
  await expect(rows.nth(0)).toContainText("Signed releases exception");
  await expect(rows.nth(0).getByText("Waiting since 12 Nov 2026")).toBeVisible();
  await expect(rows.nth(0).locator('time[datetime="2026-11-12"]')).toHaveText("12 Nov 2026");
  await expect(rows.nth(1)).toContainText("Backup encryption exception");
  await expect(rows.nth(1).getByText("Waiting since 1 Dec 2026")).toBeVisible();
  // A decision is recorded on the live check, not on the read-only revision the exception was proposed on.
  await expect(rows.nth(0).getByRole("link", { name: "Signed releases exception" })).toHaveAttribute("href", "/evidence?check=chk-failed-201");
  await expect(page.getByRole("button", { name: "Overdue 0" })).toBeVisible();
  await expect(waiting.getByText(/Overdue|Decide by/)).toHaveCount(0);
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
  await expect(overdue.getByRole("listitem")).toHaveCount(30);
  await expect(overdue.getByText("Control review 134")).toHaveCount(0);

  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(overdue.getByRole("listitem")).toHaveCount(5);
  expect(pageRequests).toEqual([`/api/my-work/overdue?${new URLSearchParams({ cursor: firstCursor })}`]);
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(pages.getByRole("button", { name: "Next page" })).toBeDisabled();
  await expect(rowLink(page, overdue.getByRole("listitem").filter({ hasText: "Control review 130" }), "Control review 130", "Review control"))
    .toBeFocused();
  await expect(overdue.getByText("Control review 100", { exact: true })).toHaveCount(0);

  await pages.getByRole("button", { name: "Previous page" }).click();
  await expect(overdue.getByRole("listitem")).toHaveCount(30);
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await expect(overdue.getByText("Control review 100", { exact: true })).toBeVisible();
  await expect(rowLink(page, overdue.getByRole("listitem").filter({ hasText: "Control review 100" }), "Control review 100", "Review control"))
    .toBeFocused();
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
  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(overdue.getByText("More items could not be loaded")).toBeVisible();
  await expect(overdue.getByRole("listitem")).toHaveCount(30);

  status = 200;
  await overdue.getByRole("button", { name: "Retry" }).click();
  await expect(overdue.getByRole("listitem")).toHaveCount(1);
  await expect(overdue.getByText("Showing 31 of 31")).toBeVisible();
  await expect(overdue.getByText("More items could not be loaded")).toHaveCount(0);
});

/** Vendor reviews open their own record, so opening one leaves My work and Back comes back to it. */
function vendorReviews(from: number, count: number): WorkItem[] {
  return Array.from({ length: count }, (_, index) => item({
    kind: "vendor_review",
    id: String(from + index),
    title: `Vendor review ${from + index}`,
    dueOn: "2026-11-20",
  }));
}

test("keeps the page of a long group through opening an item and Back, a reload and a refresh of the queue", async ({ page }) => {
  const firstCursor = "2026-11-20|vendor_review|129";
  const pageRequests: string[] = [];
  const open = queue(operator, { overdue: { total: 35, items: vendorReviews(100, 30), nextCursor: firstCursor } });
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.route("**/api/my-work/*", (route) => {
    pageRequests.push(new URL(route.request().url()).searchParams.get("cursor") ?? "");
    return route.fulfill({
      json: { access: operator, asOf: "2026-12-03T09:20:00Z", group: { total: 35, items: vendorReviews(130, 5), nextCursor: null } },
    });
  });
  await page.goto("/my-work");

  const overdue = page.getByRole("region", { name: "Overdue" });
  const pages = overdue.getByRole("navigation", { name: "Overdue pages" });
  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();

  // Opening an item of the second page and coming back lands on the second page, not the first.
  await overdue.getByRole("link", { name: "Vendor review 132", exact: true }).click();
  await expect(page).toHaveURL(/\/vendors/);
  await page.goBack();
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(overdue.getByText("Vendor review 130", { exact: true })).toBeVisible();
  await expect(overdue.getByText("Vendor review 100", { exact: true })).toHaveCount(0);

  // A reload of the address and a refresh when the tab shows again keep it too.
  await page.reload();
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(overdue.getByText("Vendor review 130", { exact: true })).toBeVisible();
  await page.evaluate(() => document.dispatchEvent(new Event("visibilitychange")));
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(overdue.getByText("Vendor review 130", { exact: true })).toBeVisible();
  expect(pageRequests.every((cursor) => cursor === firstCursor)).toBe(true);

  // The first page is the address without a page: a reload shows it again.
  await pages.getByRole("button", { name: "Previous page" }).click();
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await page.reload();
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await expect(overdue.getByText("Vendor review 100", { exact: true })).toBeVisible();
});

test("starts a group on its first page when the address names a page the queue cannot place", async ({ page }) => {
  const firstCursor = "2026-11-20|vendor_review|129";
  const open = queue(operator, { overdue: { total: 35, items: vendorReviews(100, 30), nextCursor: firstCursor } });
  await routeSession(page, operator, async () => ({ status: 200, json: open }));
  await page.route("**/api/my-work/*", (route) => route.fulfill({ status: 400, json: { error: "invalid_cursor" } }));

  for (const pages of ["not-a-page", JSON.stringify({ overdue: [[31, "forged-cursor"]] }), JSON.stringify({ overdue: [[31, firstCursor]] })]) {
    await page.goto(`/my-work?${new URLSearchParams({ pages })}`);
    const overdue = page.getByRole("region", { name: "Overdue" });
    await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
    await expect(overdue.getByText("Vendor review 100", { exact: true })).toBeVisible();
    await expect(overdue.getByText("More items could not be loaded")).toHaveCount(0);
  }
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
  await expect(page.getByRole("navigation", { name: "Upcoming pages" }).getByRole("button", { name: "Next page" })).toBeVisible();
  await expect(page.getByText(/Due within/)).toHaveCount(0);
});

for (const access of [operator, reviewer, tester, participant]) {
  test(`shows one neutral empty state for ${access.role}`, async ({ page }) => {
    await routeSession(page, access, async () => ({ status: 200, json: queue(access) }));
    await page.goto("/?view=my-work");
    const main = page.getByRole("main");
    await expect(main.getByRole("status").filter({ hasText: "Nothing is assigned to you." })).toHaveCount(1);
    await expect(main.getByText("Nothing is assigned to you")).toHaveCount(1);
    await expect(main.getByRole("heading", { level: 2 })).toHaveCount(0);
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
  await expect(page.getByRole("alert")).toContainText("View unavailable");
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
    await expect(page.getByText("Nothing is assigned to you.")).toBeVisible();
  }
});

test("lets a participant move between My work and Assigned policies", async ({ page }) => {
  await routeSession(page, participant, async () => ({
    status: 200,
    json: queue(participant, {
      noDate: group([item({ kind: "policy_acknowledgement", id: "37", parentId: "501", title: "Acceptable use policy" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  const row = rowLink(page, page.getByRole("listitem").filter({ hasText: "Acceptable use policy" }), /Acceptable use policy/, "Acknowledge");
  await expect(row).toHaveAttribute("href", "/assigned-policies?assignment=37");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);
  await expect(page.getByRole("main").getByText("northwind", { exact: true })).toHaveCount(0);

  await followRailLink(await openNavigation(page), "Assigned policies");
  await expect(page).toHaveURL("/assigned-policies");
  await expect(page.getByRole("heading", { level: 1, name: "Assigned policies" })).toBeVisible();
  await expect(page.getByRole("main").getByText("northwind", { exact: true })).toHaveCount(0);

  await followRailLink(await openNavigation(page), "My work");
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByText("Acceptable use policy", { exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
});

function assignedPolicy(id: string, acknowledgedAt: string | null) {
  return {
    id, policyId: "9", revision: 1, title: `Policy ${id}`, publishedAt: "2026-11-01T09:00:00Z",
    recipientMemberId: participant.memberId, assignedAt: "2026-11-01T09:05:00Z", active: true, acknowledgedAt,
    dueOn: null, revisionDigest: "", roundNumber: null, state: acknowledgedAt ? "acknowledged" : "pending",
  };
}

function assignedTraining(id: string, state: "complete" | "due" | "overdue" | "excluded") {
  return {
    id, title: `Training ${id}`, description: null, materialKind: "link", materialUrl: "https://training.example/course",
    materialFile: null, renewalMonths: null, state, dueOn: "2026-12-20", completedOn: state === "complete" ? "2026-12-01" : null,
  };
}

test("starts a participant on their progress through every assigned policy and training", async ({ page }) => {
  await routeSession(page, participant, async () => ({
    status: 200,
    json: queue(participant, {
      noDate: group([item({ kind: "policy_acknowledgement", id: "37", parentId: "501", title: "Acceptable use policy" })]),
    }),
  }));
  await page.route("**/api/policy-acknowledgements*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    return route.fulfill({
      json: before === null
        ? { access: participant, assignments: [assignedPolicy("37", null), assignedPolicy("36", "2026-12-01T10:00:00Z")], nextBefore: "36" }
        : { access: participant, assignments: [assignedPolicy("35", "2026-11-20T10:00:00Z")], nextBefore: null },
    });
  });
  await page.route("**/api/trainings/mine", (route) => route.fulfill({
    json: {
      access: participant,
      trainings: [assignedTraining("5", "overdue"), assignedTraining("4", "complete"), assignedTraining("3", "excluded")],
    },
  }));
  await page.goto("/my-work");

  const progress = page.getByRole("group", { name: "Your progress" });
  const policies = progress.getByRole("progressbar", { name: "Policies accepted" });
  await expect(policies).toHaveAttribute("aria-valuenow", "2");
  await expect(policies).toHaveAttribute("aria-valuemax", "3");
  const training = progress.getByRole("progressbar", { name: "Training complete" });
  await expect(training).toHaveAttribute("aria-valuenow", "1");
  await expect(training).toHaveAttribute("aria-valuemax", "2");
  await expect(progress.getByRole("link")).toHaveAttribute("href", "/assigned-policies");
  await expect(page.getByRole("listitem").filter({ hasText: "Acceptable use policy" })).toBeVisible();
});

test("keeps a participant's queue back until their progress has loaded, so no row moves", async ({ page }) => {
  const policyPage = deferred();
  await routeSession(page, participant, async () => ({
    status: 200,
    json: queue(participant, {
      noDate: group([item({ kind: "policy_acknowledgement", id: "37", parentId: "501", title: "Acceptable use policy" })]),
    }),
  }));
  await page.route("**/api/policy-acknowledgements*", async (route) => {
    await policyPage.promise;
    return route.fulfill({ json: { access: participant, assignments: [assignedPolicy("37", null)], nextBefore: null } });
  });
  await page.route("**/api/trainings/mine", (route) => route.fulfill({ json: { access: participant, trainings: [] } }));
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  await expect(page.getByLabel("Loading work queue").first()).toBeAttached();
  await expect(page.getByText("Acceptable use policy", { exact: true })).toHaveCount(0);

  policyPage.resolve();
  const row = page.getByRole("listitem").filter({ hasText: "Acceptable use policy" });
  await expect(row).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Policies accepted" })).toBeVisible();
  const top = (await row.boundingBox())?.y;
  await page.waitForTimeout(300);
  expect((await row.boundingBox())?.y).toBe(top);
});

test("shows the tiles whose read answered when another progress read fails", async ({ page }) => {
  await routeSession(page, participant, async () => ({
    status: 200,
    json: queue(participant, {
      noDate: group([item({ kind: "policy_acknowledgement", id: "37", parentId: "501", title: "Acceptable use policy" })]),
    }),
  }));
  await page.route("**/api/policy-acknowledgements*", (route) => route.fulfill({ status: 500, json: { error: "internal" } }));
  await page.route("**/api/trainings/mine", (route) => route.fulfill({
    json: { access: participant, trainings: [assignedTraining("5", "due")] },
  }));
  await page.goto("/my-work");
  await expect(page.getByRole("progressbar", { name: "Training complete" })).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Policies accepted" })).toHaveCount(0);
  await expect(page.getByRole("listitem").filter({ hasText: "Acceptable use policy" })).toBeVisible();
});

test("shows no progress to a participant with nothing assigned", async ({ page }) => {
  await routeSession(page, participant, async () => ({ status: 200, json: queue(participant) }));
  await page.route("**/api/trainings/mine", (route) => route.fulfill({ json: { access: participant, trainings: [] } }));
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open assigned policies" })).toBeVisible();
  await expect(page.getByRole("group", { name: "Your progress" })).toHaveCount(0);
});

test("does not read a participant's progress for an operator", async ({ page }) => {
  let read = false;
  await routeSession(page, operator, async () => ({ status: 200, json: operatorQueue }));
  await page.route("**/api/trainings/mine", (route) => {
    read = true;
    return route.fulfill({ json: { access: operator, trainings: [] } });
  });
  await page.route("**/api/policy-acknowledgements*", (route) => {
    read = true;
    return route.fulfill({ json: { access: operator, assignments: [], nextBefore: null } });
  });
  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  await expect(page.getByRole("group", { name: "Your progress" })).toHaveCount(0);
  expect(read).toBe(false);
});

test("does not offer Program overview to a reviewer on My work", async ({ page }) => {
  await routeSession(page, reviewer, async () => ({
    status: 200,
    json: queue(reviewer, {
      noDate: group([item({ kind: "engagement", id: "12", title: "FY2026 SOC 2 Type II audit" })]),
    }),
  }));
  await page.goto("/?view=my-work");
  await expect(rowLink(page, page.getByRole("listitem").filter({ hasText: "FY2026 SOC 2 Type II audit" }), /FY2026 SOC 2 Type II audit/, "Review"))
    .toHaveAttribute("href", "/audits/engagements?engagement=12");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);
  await expect(page.getByRole("search")).toHaveCount(0);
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
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view my work" })).toBeVisible();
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
  const row = page.getByRole("region", { name: "Waiting for you" }).getByRole("listitem").filter({ hasText: "Okta" });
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
  const row = page.getByRole("region", { name: "Waiting for you" }).getByRole("listitem").filter({ hasText: "JumpCloud" });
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
  const intuneRow = waiting.getByRole("listitem").filter({ hasText: "Microsoft Intune" });
  await expect(rowLink(page, intuneRow, "Microsoft Intune", "Open connection")).toHaveAttribute("href", "/intune");
  const jamfRow = waiting.getByRole("listitem").filter({ hasText: "Jamf Pro" });
  await expect(rowLink(page, jamfRow, "Jamf Pro", "Open connection")).toHaveAttribute("href", "/jamf-pro");
  const kandjiRow = waiting.getByRole("listitem").filter({ hasText: "Kandji (Iru)" });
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
  const falconRow = waiting.getByRole("listitem").filter({ hasText: "CrowdStrike Falcon" });
  await expect(rowLink(page, falconRow, "CrowdStrike Falcon", "Open connection")).toHaveAttribute("href", "/crowdstrike-falcon");
  const defenderRow = waiting.getByRole("listitem").filter({ hasText: "Microsoft Defender for Endpoint" });
  await expect(rowLink(page, defenderRow, "Microsoft Defender for Endpoint", "Open connection")).toHaveAttribute("href", "/microsoft-defender-endpoint");
  const datadogRow = waiting.getByRole("listitem").filter({ hasText: "Datadog" });
  await expect(rowLink(page, datadogRow, "Datadog", "Open connection")).toHaveAttribute("href", "/datadog");
  const knowbe4Row = waiting.getByRole("listitem").filter({ hasText: "KnowBe4" });
  await expect(rowLink(page, knowbe4Row, "KnowBe4", "Open connection")).toHaveAttribute("href", "/knowbe4");
  const onepasswordRow = waiting.getByRole("listitem").filter({ hasText: "1Password" });
  await expect(rowLink(page, onepasswordRow, "1Password", "Open connection")).toHaveAttribute("href", "/onepassword");
  const pagerdutyRow = waiting.getByRole("listitem").filter({ hasText: "PagerDuty" });
  await expect(rowLink(page, pagerdutyRow, "PagerDuty", "Open connection")).toHaveAttribute("href", "/pagerduty");
  const bamboohrRow = waiting.getByRole("listitem").filter({ hasText: "BambooHR" });
  await expect(rowLink(page, bamboohrRow, "BambooHR", "Open connection")).toHaveAttribute("href", "/bamboohr");
  const deelRow = waiting.getByRole("listitem").filter({ hasText: "Deel" });
  await expect(rowLink(page, deelRow, "Deel", "Open connection")).toHaveAttribute("href", "/deel");
  const jiraRow = waiting.getByRole("listitem").filter({ hasText: "Jira Cloud" });
  await expect(rowLink(page, jiraRow, "Jira Cloud", "Open connection")).toHaveAttribute("href", "/jira");
  const linearRow = waiting.getByRole("listitem").filter({ hasText: "Linear" });
  await expect(rowLink(page, linearRow, "Linear", "Open connection")).toHaveAttribute("href", "/linear");
  const snykRow = waiting.getByRole("listitem").filter({ hasText: "Snyk" });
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
  const decision = waiting.getByRole("listitem").filter({ hasText: "Shared cloud console" });
  await expect(decision.getByText("Risk acceptance", { exact: true })).toBeVisible();
  await expect(decision.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(decision.getByRole("link", { name: /Shared cloud console/ })).toHaveAttribute(
    "href",
    "/risk-register?risk=31&tab=acceptance",
  );

  const ownerAcceptance = waiting.getByRole("listitem").filter({ hasText: "Unencrypted backup archive" });
  await expect(ownerAcceptance.getByText("Residual risk acceptance", { exact: true })).toBeVisible();
  await expect(ownerAcceptance.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(ownerAcceptance.getByRole("link", { name: /Unencrypted backup archive/ })).toHaveAttribute(
    "href",
    "/risk-register?risk=33&tab=acceptance",
  );

  const review = page.getByRole("region", { name: "Overdue" }).getByRole("listitem").filter({ hasText: "Legacy settlement batch" });
  await expect(review.getByText("Risk acceptance review", { exact: true })).toBeVisible();
  await expect(review.getByText("Overdue", { exact: true })).toBeVisible();
  await expect(review.locator('time[datetime="2026-11-30"]')).toHaveText("30 Nov 2026");
  await expect(review.getByRole("link", { name: /Legacy settlement batch/ })).toHaveAttribute(
    "href",
    "/risk-register?risk=29&tab=acceptance",
  );
});

test("work due today is listed in its own group, apart from work due later", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      dueToday: group([
        item({ kind: "control_review", id: "710", revision: 1, title: "Access review due today", dueOn: "2026-12-03" }),
      ]),
      dueSoon: group([
        item({ kind: "control_review", id: "711", revision: 1, title: "Access review due tomorrow", dueOn: "2026-12-04" }),
      ]),
      upcoming: group([
        item({ kind: "control_review", id: "712", revision: 1, title: "Access review due next month", dueOn: "2026-12-30" }),
      ]),
    }),
  }));
  await page.goto("/my-work");
  const today = page.getByRole("region", { name: "Due today" });
  await expect(today.getByRole("listitem")).toHaveCount(1);
  await expect(today.getByRole("link", { name: /Access review due today/ })).toBeVisible();
  await expect(today.getByRole("listitem").getByText("Due today", { exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Due soon" }).getByRole("link", { name: /due tomorrow/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Upcoming" }).getByRole("link", { name: /due next month/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Upcoming" }).getByText(/due today/)).toHaveCount(0);
});

test("a grouped Due today row opens the register at the owner's reviews due today", async ({ page }) => {
  const priya = person("priya-shah", "Priya Shah");
  const marcus = person("marcus-lee", "Marcus Lee");
  const control = (id: string, title: string, dueOn: string, owner = priya): Control => ({
    id,
    title,
    objective: `${title} on schedule.`,
    scope: "Production",
    ownerMemberId: owner.id,
    ownerActive: true,
    owner,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: dueOn,
    reviewDueOn: dueOn,
    reviewState: dueOn === "2026-12-03" ? "due_soon" : "upcoming",
    freshness: { state: "current", date: "2026-12-01" },
    evidenceCadence: "periodic_manual",
    createdByMemberId: priya.id,
    createdAt: "2026-06-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: priya.id,
    revisedBy: priya,
    revisedAt: "2026-11-01T09:00:00Z",
  });
  const dueToday = [
    control("720", "Access review", "2026-12-03"),
    control("721", "Backup restore test", "2026-12-03"),
    control("722", "Vendor review", "2026-12-03"),
  ];
  const others = [
    control("723", "Incident drill", "2026-12-05"),
    control("724", "Change approval", "2026-12-03", marcus),
  ];
  const registerReads: URLSearchParams[] = [];
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      dueToday: group([item({ kind: "control_review", id: "720", revision: 1, title: "Access review", dueOn: "2026-12-03", count: 3 })]),
      dueSoon: group([item({ kind: "control_review", id: "723", revision: 1, title: "Incident drill", dueOn: "2026-12-05" })]),
    }),
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    registerReads.push(params);
    const controls = [...dueToday, ...others].filter((listed) =>
      (!params.get("owner") || listed.ownerMemberId === params.get("owner"))
      && (params.get("review") !== "due_today" || listed.reviewDueOn === "2026-12-03"));
    return route.fulfill({ json: { access: operator, controls, nextBefore: null, hasMore: false, owners: [priya, marcus] } });
  });

  await page.goto("/my-work");
  const grouped = page.getByRole("region", { name: "Due today" }).getByRole("link", { name: "Review 3 controls", exact: true });
  await expect(grouped).toHaveAttribute("href", "/controls?owner=priya-shah&review=due_today");
  await expect(page.getByRole("region", { name: "Due soon" }).getByRole("link", { name: /Incident drill/ }))
    .toHaveAttribute("href", "/controls/723?revision=1");

  await grouped.click();
  await expect(page).toHaveURL(/\/controls\?owner=priya-shah&review=due_today$/);
  // In the register, not the navigation, whose Program panel names "Access reviews".
  for (const { title } of dueToday) await expect(page.getByRole("main").getByRole("link", { name: title })).toBeVisible();
  await expect(page.getByRole("link", { name: "Incident drill" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Change approval" })).toHaveCount(0);
  expect(registerReads.at(-1)?.get("owner")).toBe("priya-shah");
  expect(registerReads.at(-1)?.get("review")).toBe("due_today");
  await expect(await revealFilterCombobox(page, "Review")).toContainText("Due today");
});

test("a risk whose owner cannot own it opens that risk, not the register", async ({ page }) => {
  await routeSession(page, operator, async () => ({
    status: 200,
    json: queue(operator, {
      noDate: group([item({ kind: "risk_owner", id: "17", title: "Vendor data export without a retention rule" })]),
    }),
  }));
  await page.goto("/my-work");
  const row = page.getByRole("region", { name: "No due date" }).getByRole("listitem").filter({ hasText: "Vendor data export" });
  await expect(row.getByRole("link", { name: /Vendor data export/ })).toHaveAttribute("href", "/risk-register?risk=17");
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
  await page.route(`**/api/checks/${check.id}`, (route) => route.fulfill({ json: { access: operator, check } }));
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
  const row = waiting.getByRole("listitem").filter({ hasText: check.title });
  await expect(row.getByText("Auditor follow-up", { exact: true })).toBeVisible();
  await expect(row.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(row.getByRole("link", { name: check.title, exact: true })).toHaveAttribute("href", `/evidence?check=${check.id}&followUp=17`);

  const readsBeforeRespond = myWorkReads;
  await row.getByRole("link", { name: check.title, exact: true }).click();
  const checkPeek = page.getByRole("dialog", { name: check.title });
  await expect(checkPeek).toBeVisible();
  await checkPeek.getByRole("link", { name: "Open full record", exact: true }).click();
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

  await followRailLink(await openNavigation(page), "My work");
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByText("Nothing is assigned to you.")).toBeVisible();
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
    ["Record program scope", "Record program scope", "/settings/program-scope"],
    ["Record applicability", "Record applicability", "/applicability-statements"],
    ["Add starter controls", "Add starter controls", "/controls?starter=frameworks"],
    ["Schedule control reviews", "Schedule reviews", "/controls"],
    ["Link a policy", "Link a policy", "/policies"],
    ["Add evidence items", "Add evidence items", "/controls"],
    ["Assign policies for acknowledgement", "Assign policies", "/policies"],
    ["Connect a source", "Connect a source", "/connectors"],
    ["Add vendors", "Add vendors", "/vendors"],
    ["Assess risks", "Assess risks", "/risk-register"],
    ["Create an audit engagement", "Create an engagement", "/audits/engagements"],
    ["Information security policy", "Publish policy", "/policies"],
    ["Quarterly access review", "Collect evidence", "/controls/701?tab=evidence"],
  ];
  for (const [title, _label, href] of firstExpected) {
    const row = noDate.getByRole("listitem").filter({ hasText: title });
    const titleLink = row.getByRole("link", { name: title, exact: true });
    await expect(titleLink, title).toHaveAttribute("href", href);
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
    ["Invite an auditor to engagement", "Invite an auditor", "/audits/engagements"],
  ];
  for (const [title, _label, href] of secondExpected) {
    const row = noDate.getByRole("listitem").filter({ hasText: title });
    const titleLink = row.getByRole("link", { name: title, exact: true });
    await expect(titleLink, title).toHaveAttribute("href", href);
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
    for (const [title, kindLabel, _label, href] of scenario.expected) {
      const row = noDate.getByRole("listitem").filter({ hasText: title });
      await expect(row.getByText(kindLabel, { exact: true }), `${scenario.access.memberId}: ${title}`).toBeVisible();
      const titleLink = row.getByRole("link", { name: title, exact: true });
      await expect(titleLink, `${scenario.access.memberId}: ${title}`).toHaveAttribute("href", href);
    }
  }
});

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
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
      dueToday: group(filterItemsByKinds(byGroup.dueToday ?? [], kinds)),
      dueSoon: group(dueSoon),
      upcoming: group(upcoming),
      waiting: group(waiting),
      noDate: group(noDate),
    }),
    scope,
  };
}

test("starts every row title and heading at the same place in every group, also in a group with nothing to select", { tag: "@narrow" }, async ({ page }) => {
  const everyone = buildFilteredQueue(operator, "everyone", {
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
      }),
    ],
    waiting: [item({ kind: "failed_check", id: "chk-failed-1", checkId: "chk-failed-1", title: "Branch protection on main", waitingSince: "2026-12-02" })],
    upcoming: [item({ kind: "vendor_review", id: "71", title: "Payroll provider review", dueOn: "2026-12-17", owner: dana, ownerActive: true })],
    noDate: [item({ kind: "remediation_task", id: "41", checkId: "chk-failed-101", title: "Enable branch protection" })],
  }, null);
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: everyone }));

  await page.goto("/my-work?scope=everyone");
  const groups: Array<[string, string]> = [
    ["Overdue", "Production change approval"],
    ["Waiting", "Branch protection on main"],
    ["Upcoming", "Payroll provider review"],
    ["No due date", "Enable branch protection"],
  ];
  const titleStarts: number[] = [];
  const headingStarts: number[] = [];
  for (const [name, title] of groups) {
    const region = page.getByRole("region", { name });
    const link = await region.getByRole("link", { name: title, exact: true }).boundingBox();
    const heading = await region.getByRole("heading", { level: 2, name, exact: true }).boundingBox();
    expect(link, `${name} title`).not.toBeNull();
    expect(heading, `${name} heading`).not.toBeNull();
    titleStarts.push(Math.round(link!.x));
    headingStarts.push(Math.round(heading!.x));
  }
  expect(new Set(titleStarts).size, `row titles start at ${titleStarts.join(", ")}`).toBe(1);
  expect(new Set(headingStarts).size, `headings start at ${headingStarts.join(", ")}`).toBe(1);
  // The selection slot stays, empty, where a row cannot be selected, so its title lines up with the selectable rows.
  await expect(page.getByRole("columnheader")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Waiting" }).getByRole("checkbox")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Overdue" }).getByRole("checkbox", { name: "Select every item in Overdue" })).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Overdue" }).getByRole("checkbox", { name: "Select Production change approval" })).toBeVisible();
});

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
    dueToday: [item({ kind: "evidence_request", id: "304", parentId: "704", title: "Retention log", dueOn: "2026-12-03" })],
    dueSoon: [item({ kind: "evidence_request", id: "305", parentId: "705", title: "Access report", dueOn: "2026-12-06" })],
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
      item({
        kind: "policy_acknowledgement",
        id: "37",
        parentId: "501",
        title: "Acceptable use policy",
        owner: dana,
        ownerActive: true,
      }),
      item({
        kind: "finding",
        id: "90",
        title: "External pentest finding",
        owner: dana,
        ownerActive: true,
      }),
    ],
  };
  // Neither an expired exception nor a risk acceptance review has an owner the queue can set.
  const unownedException = item({
    kind: "expired_exception",
    id: "9",
    checkId: "chk-failed-102",
    evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
    title: "Branch protection exception",
    dueOn: "2026-11-30",
    owner: former,
    ownerActive: false,
  });
  const unownedReview = item({
    kind: "risk_acceptance_review",
    id: "29",
    parentId: "5",
    revision: 2,
    title: "Legacy settlement batch cannot be signed",
    dueOn: "2026-11-29",
    owner: former,
    ownerActive: false,
  });
  const noOwnerByGroup: Partial<Record<keyof MyWork["groups"], WorkItem[]>> = {
    overdue: [everyoneByGroup.overdue![1]!, unownedException, unownedReview],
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
      const result = buildFilteredQueue(operator, "everyone", everyoneByGroup, kinds);
      const upcoming = result.groups.upcoming.items[0]!;
      result.groups.upcoming = group(Array.from({ length: 30 }, (_, i) => ({
        ...upcoming, id: String(400 + i), title: `Annual review ${i + 1}`,
      })), 31, "2026-12-28|evidence_request|429");
      return route.fulfill({ json: result });
    }
    if (scope === "no_owner") {
      return route.fulfill({ json: buildFilteredQueue(operator, "no_owner", noOwnerByGroup, kinds) });
    }
    return route.fulfill({ json: buildFilteredQueue(operator, "mine", { overdue: [everyoneByGroup.overdue![2]!] }, kinds) });
  });

  await page.route("**/api/my-work/upcoming?*", (route) => route.fulfill({
    json: {
      access: operator, scope: "everyone", asOf: "2026-12-03T09:15:00Z",
      group: { total: 31, items: everyoneByGroup.upcoming, nextCursor: null },
    },
  }));

  await page.goto("/my-work");
  const scopeGroup = page.getByRole("navigation", { name: "Queue scope" });
  await expect(scopeGroup.getByRole("link")).toHaveText(["Mine", "Everyone", "No owner"]);
  await expect(scopeGroup.getByRole("link", { name: "Mine", exact: true })).toHaveAttribute("aria-current", "page");
  expect(queries).toEqual(["/api/my-work"]);

  // Switch to Everyone: each row names its owner on its meta line by display name (never raw member IDs).
  await scopeGroup.getByRole("link", { name: "Everyone", exact: true }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=everyone");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue", "Waiting", "Due today", "Due soon", "Upcoming", "No due date"]);
  const overdue = page.getByRole("region", { name: "Overdue" });
  await expect(page.getByRole("columnheader")).toHaveCount(0);
  const danaRow = overdue.getByRole("listitem").filter({ hasText: "Production change approval" });
  await expect(danaRow).toContainText("Dana Lee");
  await expect(danaRow).not.toContainText("dana-lee");
  // Another member's evidence request links to the request record rather than opening the assignee submit drawer.
  await expect(danaRow.getByRole("link", { name: "Production change approval", exact: true }))
    .toHaveAttribute("href", "/controls?control=701&request=301");
  await expect(danaRow.getByRole("button", { name: "Upload evidence", exact: true })).toHaveCount(0);
  await expect(danaRow.getByRole("button", { name: /^Actions for / })).toHaveCount(0);
  const formerRow = overdue.getByRole("listitem").filter({ hasText: "Firewall review export" });
  await expect(formerRow).toContainText(/Marco Alvarez \(left the workspace\)/i);
  await expect(formerRow.getByText("Overdue", { exact: true })).toBeVisible();
  await expect(formerRow).toContainText("Due 25 Nov 2026");
  const waitingRow = page.getByRole("region", { name: "Waiting" }).getByRole("listitem").filter({ hasText: "Branch protection" });
  await expect(waitingRow).toContainText("Workspace");
  const noDateRegion = page.getByRole("region", { name: "No due date" });
  const noDateRow = noDateRegion.getByRole("listitem").filter({ hasText: "Encryption key rotation" });
  await expect(noDateRow).toContainText("No owner");
  const policyRow = noDateRegion.getByRole("listitem").filter({ hasText: "Acceptable use policy" });
  await expect(policyRow.getByRole("link", { name: "Acceptable use policy", exact: true }))
    .toHaveAttribute("href", "/policies/501?tab=acknowledgements");
  await expect(policyRow.getByRole("link", { name: "Acknowledge", exact: true })).toHaveCount(0);
  const findingRow = noDateRegion.getByRole("listitem").filter({ hasText: "External pentest finding" });
  await expect(findingRow.getByRole("link", { name: "External pentest finding", exact: true })).toBeVisible();
  await expect(findingRow.getByRole("link", { name: "Record report", exact: true })).toHaveCount(0);

  // Filter by Kind = Evidence request and Urgency = Overdue across Everyone.
  await page.getByRole("combobox", { name: "Kind" }).click();
  await page.getByRole("option", { name: "Evidence request", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=everyone&kind=evidence_request");
  const headings = page.getByRole("heading", { level: 2 });
  const filteredGroups = ["Overdue", "Due today", "Due soon", "Upcoming"];
  await expect(headings).toHaveText(filteredGroups);

  // A chip replaces urgency and clears the open record and page, keeping scope and kind.
  await page.getByRole("navigation", { name: "Upcoming pages" }).getByRole("button", { name: "Next page" }).click();
  await page.getByRole("link", { name: "Annual security questionnaire", exact: true }).click();
  await expect(page).toHaveURL((url) => url.searchParams.has("pages") && url.searchParams.get("peek") === "evidence_request:303");
  const week = page.getByRole("button", { name: "This week 2", exact: true });
  await week.click();
  const filteredUrl = "/my-work?scope=everyone&kind=evidence_request";
  await expect(page).toHaveURL(filteredUrl + "&urgency=due_soon%2Cdue_today");
  await expect(week).toHaveAttribute("aria-pressed", "true");
  await expect(headings).toHaveText(["Due today", "Due soon"]);
  await week.click();
  await expect(page).toHaveURL(filteredUrl);
  await expect(week).toHaveAttribute("aria-pressed", "false");
  await expect(headings).toHaveText(filteredGroups);
  await expect(page.getByText("Showing 1–30 of 31")).toBeVisible();

  await page.getByRole("combobox", { name: "Urgency" }).click();
  await page.getByRole("option", { name: "Overdue", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue"]);
  await expect(overdue.getByRole("listitem")).toHaveCount(2);
  await expect(page.getByRole("button", { name: "Overdue 2", pressed: true })).toBeVisible();

  // Switch to No owner and clear filters: lists exactly open unowned items with count.
  await scopeGroup.getByRole("link", { name: "No owner", exact: true }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=no_owner&kind=evidence_request");
  await page.getByRole("button", { name: "Waiting 0", exact: true }).click();
  await expect(page.getByText("No items match the filters.", { exact: true })).toBeVisible();
  await page.getByRole("search", { name: "Filter work queue" }).getByRole("button", { name: "Clear filters" }).click();
  await expect.poll(() => queries.at(-1)).toBe("/api/my-work?scope=no_owner");
  await expect(page.getByRole("button", { name: "Overdue 3" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Later 1" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue", "No due date"]);
  // Work whose owner the queue cannot set cannot be chosen for bulk assignment, and opens the
  // record where one is named: the exception's renewal on its live check, and the risk.
  const exceptionRow = overdue.getByRole("listitem").filter({ hasText: "Branch protection exception" });
  const reviewRow = overdue.getByRole("listitem").filter({ hasText: "Legacy settlement batch" });
  await expect(overdue.getByRole("listitem").filter({ hasText: "Firewall review export" }).getByRole("checkbox")).toHaveCount(1);
  await expect(exceptionRow.getByRole("checkbox")).toHaveCount(0);
  await expect(reviewRow.getByRole("checkbox")).toHaveCount(0);
  await expect(exceptionRow.getByRole("link", { name: "Branch protection exception", exact: true }))
    .toHaveAttribute("href", "/evidence?check=chk-failed-102&renew=9");
  await expect(reviewRow.getByRole("link", { name: "Legacy settlement batch cannot be signed", exact: true }))
    .toHaveAttribute("href", "/risk-register?risk=29&tab=acceptance");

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
    await expect(page.getByRole("navigation", { name: "Queue scope" }), restricted.role).toHaveCount(0);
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
  await page.getByRole("navigation", { name: "Queue scope" }).getByRole("link", { name: "Everyone", exact: true }).click();
  const overdue = page.getByRole("region", { name: "Overdue" });
  await expect(overdue.getByText("Dana Lee")).toBeVisible();
  await expect(overdue.getByText("No owner")).toBeVisible();
  await expect(page.getByRole("region", { name: "Due soon" }).getByText("Left the workspace")).toBeVisible();
  // A group with zero selectable items renders no checkboxes.
  await expect(page.getByRole("region", { name: "Waiting" }).getByRole("checkbox")).toHaveCount(0);

  if (!isWide(page)) {
    await expect(page.getByRole("combobox", { name: "Kind" })).toBeHidden();
    await expect(page.getByRole("combobox", { name: "Urgency" })).toBeHidden();
    const filterToggle = page.getByRole("button", { name: /^Filters/ });
    await expect(filterToggle).toBeVisible();
    await filterToggle.click();
    await expect(page.getByRole("combobox", { name: "Kind" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Urgency" })).toBeVisible();
    await filterToggle.click();
  } else {
    await expect(page.getByRole("button", { name: /^Filters/ })).toHaveCount(0);
    await expect(page.getByRole("combobox", { name: "Kind" })).toBeVisible();
    await expect(page.getByRole("combobox", { name: "Urgency" })).toBeVisible();
  }

  await overdue.getByRole("checkbox", { name: "Production change approval" }).check();
  await page.getByRole("region", { name: "Due soon" }).getByRole("checkbox", { name: "Access review for operators" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected work items" });
  await expect(toolbar).toBeVisible();
  await expect(toolbar).toContainText("2 selected");

  if (!isWide(page)) {
    await expect(toolbar.getByRole("button", { name: "Assign owner", exact: true })).toBeVisible();
    await toolbar.getByRole("button", { name: "More actions for the selected items", exact: true }).click();
    const moveItem = page.getByRole("menuitem", { name: "Move due date", exact: true });
    await expect(moveItem).toBeVisible();
    await moveItem.click();
    const dueDialog = page.getByRole("dialog", { name: "Move due date" });
    await expect(dueDialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dueDialog).toHaveCount(0);
    const active = await page.evaluate(() => ({
      tag: document.activeElement?.tagName ?? null,
      connected: Boolean(document.activeElement?.isConnected),
    }));
    expect(active.connected).toBe(true);
    expect(active.tag).not.toBe("BODY");
  } else {
    await expect(toolbar.getByRole("button", { name: "Assign owner", exact: true })).toBeEnabled();
    await expect(toolbar.getByRole("button", { name: "Move due date", exact: true })).toBeEnabled();
  }

  await expectNoHorizontalOverflow(page);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("keeps the bulk toolbar and the bottom bar both reachable while rows of a long list are selected on a narrow screen", { tag: "@matrix" }, async ({ page }) => {
  const rows = Array.from({ length: 30 }, (_, index) => item({
    kind: "control_review",
    id: String(100 + index),
    revision: 1,
    title: `Control review ${100 + index}`,
    dueOn: "2026-11-20",
    owner: dana,
    ownerActive: true,
    canAssignOwner: true,
    canMoveDueDate: true,
  }));
  const everyoneQueue = buildFilteredQueue(operator, "everyone", { overdue: rows }, null);
  await routeSession(page, operator, async () => ({ status: 200, json: everyoneQueue }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: everyoneQueue }));
  await page.goto("/my-work?scope=everyone");

  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("checkbox", { name: "Control review 100" }).check();
  const toolbar = page.getByRole("toolbar", { name: "Selected work items" });
  await expect(toolbar).toContainText("1 selected");

  // The toolbar sticks to the end of the page while the rows are long, and its action works from there.
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Assign owner" });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  // Below 640 px the bottom bar stays one tap away beneath the toolbar; wider screens have no bar.
  const bar = page.getByRole("navigation", { name: "Primary navigation", exact: true });
  if (isWide(page)) {
    await expect(bar).toHaveCount(0);
    return;
  }
  await bar.getByRole("link", { name: "Home", exact: true }).click({ trial: true });
  await bar.getByRole("link", { name: "My work", exact: true }).click({ trial: true });
  await expect(toolbar.getByRole("button", { name: "Unselect all", exact: true })).toBeVisible();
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
      upcoming: [
        item({
          kind: "remediation_task", id: "910", checkId: "chk-910", primaryAction: "verify_fix",
          title: "Verify branch protection fix", dueOn: "2026-12-18",
          owner: dana, ownerActive: true, canAssignOwner: false, canMoveDueDate: true,
        }),
        item({
          kind: "control_review", id: "804", revision: 1, title: "Backup restore review",
          dueOn: "2026-12-19", owner: dana, ownerActive: true, canAssignOwner: true, canMoveDueDate: true,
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
    route.fulfill({
      json: {
        access: operator,
        memberIds: [omar.id, dana.id],
        members: [
          { memberId: omar.id, displayName: omar.displayName, contactEmail: "omar.haddad@northwind.example" },
          { memberId: dana.id, displayName: dana.displayName, contactEmail: "dana.lee@northwind.example" },
        ],
        nextAfter: null,
      },
    }));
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
  await page.getByRole("navigation", { name: "Queue scope" }).getByRole("link", { name: "Everyone", exact: true }).click();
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

  // The attached FieldStatus stays wired to the input while the open menu overlays a plain,
  // non-live, aria-hidden copy above the listbox without shifting fields below or re-announcing.
  const ownerInput = dialog.getByRole("combobox", { name: /^New owner\b/ });
  const listbox = page.getByRole("listbox");
  await expect(ownerInput).toHaveAttribute("aria-invalid", "true");
  await expect(listbox).toBeVisible();

  const describedById = await ownerInput.getAttribute("aria-describedby");
  expect(describedById).toBeTruthy();
  const attachedStatus = dialog.locator(`[id="${describedById}"]`);
  await expect(attachedStatus).toHaveCount(1);
  await expect(attachedStatus).toContainText("Select an active operator.");

  const menuPopover = listbox.locator("..");
  await expect(menuPopover.locator(`[id="${describedById}"]`)).toHaveCount(0);
  const menuError = menuPopover.getByText("Select an active operator.", { exact: true });
  await expect(menuError).toBeVisible();
  expect(await menuError.evaluate((el) => ({
    ariaHidden: Boolean(el.closest('[aria-hidden="true"]')),
    liveRegion: Boolean(el.closest('[role="alert"], [aria-live]')),
  }))).toEqual({ ariaHidden: true, liveRegion: false });
  const menuErrorBox = await menuError.boundingBox();
  const listboxBox = await listbox.boundingBox();
  expect(menuErrorBox).not.toBeNull();
  expect(listboxBox).not.toBeNull();
  expect(menuErrorBox!.y + menuErrorBox!.height).toBeLessThanOrEqual(listboxBox!.y + 2);

  const reasonField = dialog.getByLabel("Reason");
  const reasonYOpen = (await reasonField.boundingBox())!.y;
  await page.evaluate(() => new Promise<void>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const state = window as unknown as {
        __ocAssertiveEvents?: string[];
        __ocAssertiveObserver?: MutationObserver;
      };
      state.__ocAssertiveEvents = [];
      const observer = new MutationObserver((records) => {
        for (const record of records) {
          const target = record.target instanceof Element ? record.target : record.target.parentElement;
          const region = target?.closest('[aria-live="assertive"], [role="alert"]');
          const text = region?.textContent?.trim();
          if (text) state.__ocAssertiveEvents!.push(text);
        }
      });
      observer.observe(document.body, { childList: true, subtree: true, characterData: true });
      state.__ocAssertiveObserver = observer;
      resolve();
    }));
  }));
  await page.keyboard.press("Escape");
  await expect(listbox).toHaveCount(0);
  await expect(ownerInput).toHaveAttribute("aria-describedby", describedById!);
  await expect(attachedStatus).toBeVisible();
  expect(Math.abs((await reasonField.boundingBox())!.y - reasonYOpen)).toBeLessThanOrEqual(1);
  await ownerInput.click();
  await expect(listbox).toBeVisible();
  expect(Math.abs((await reasonField.boundingBox())!.y - reasonYOpen)).toBeLessThanOrEqual(1);
  const assertiveAfterToggle = await page.evaluate(() => new Promise<string[]>((resolve) => {
    requestAnimationFrame(() => requestAnimationFrame(() => {
      const state = window as unknown as {
        __ocAssertiveEvents?: string[];
        __ocAssertiveObserver?: MutationObserver;
      };
      state.__ocAssertiveObserver?.disconnect();
      resolve(state.__ocAssertiveEvents ?? []);
    }));
  }));
  expect(assertiveAfterToggle).toEqual([]);

  // Shared current owner is disabled with the reason first, contact email dropped, readable without
  // clipping across 1440, 768, and 360 px, and rejects both pointer click and Enter.
  const omarOption = page.getByRole("option", { name: /^Omar Haddad/ });
  const danaOption = page.getByRole("option", { name: /^Dana Lee/ });
  await expect(omarOption).toContainText("omar.haddad@northwind.example");
  await expect(omarOption).not.toHaveAttribute("aria-disabled", "true");
  await expect(danaOption).toHaveAttribute("aria-disabled", "true");
  await expect(danaOption).toContainText("Already owns all selected items");
  await expect(danaOption).not.toContainText("dana.lee@northwind.example");
  const danaText = (await danaOption.textContent()) ?? "";
  expect(danaText.indexOf("Already owns all selected items")).toBeLessThan(danaText.indexOf("Operator"));

  for (const viewport of [
    { width: 1440, height: 1000 },
    { width: 768, height: 1024 },
    { width: 360, height: 800 },
  ]) {
    await page.setViewportSize(viewport);
    if (!(await listbox.isVisible())) await ownerInput.click();
    await expect(danaOption).toBeVisible();
    const fit = await danaOption.evaluate((option) => {
      const optionRect = option.getBoundingClientRect();
      const reasonSpan = Array.from(option.querySelectorAll("span"))
        .find((span) => span.childElementCount === 0 && span.textContent?.includes("Already owns all selected items"));
      const reasonRect = reasonSpan?.getBoundingClientRect();
      const itemContent = option.firstElementChild;
      return {
        found: Boolean(reasonSpan),
        noTextOverflow: reasonSpan ? reasonSpan.scrollWidth <= reasonSpan.clientWidth + 1 : false,
        noSlotOverflow: itemContent ? itemContent.scrollWidth <= itemContent.clientWidth + 1 : false,
        insideOption: reasonRect ? reasonRect.right <= optionRect.right + 1 : false,
      };
    });
    expect(fit, `disabled reason fit at ${viewport.width}px`).toEqual({
      found: true,
      noTextOverflow: true,
      noSlotOverflow: true,
      insideOption: true,
    });
  }
  await page.setViewportSize({ width: 1440, height: 1000 });
  if (!(await listbox.isVisible())) await ownerInput.click();

  await danaOption.click({ force: true });
  await expect(chosenPerson(dialog, "New owner")).toHaveCount(0);
  await expect(listbox).toBeVisible();
  const danaId = await danaOption.getAttribute("id");
  expect(danaId).toBeTruthy();
  for (let step = 0; step < 3 && (await ownerInput.getAttribute("aria-activedescendant")) !== danaId; step += 1) {
    await ownerInput.press("ArrowDown");
  }
  await expect(ownerInput).toHaveAttribute("aria-activedescendant", danaId!);
  await ownerInput.press("Enter");
  await expect(chosenPerson(dialog, "New owner")).toHaveCount(0);
  await expect(listbox).toBeVisible();
  await dialog.getByRole("button", { name: "Assign 5 items", exact: true }).click();
  expect(writes).toHaveLength(0);

  if (!(await listbox.isVisible())) await ownerInput.click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await dialog.getByLabel("Reason").fill("Omar owns Q1 change and review work.");

  // A 422 server error stays in the dialog and keeps selection if cancelled.
  assignStatus = 422;
  await dialog.getByRole("button", { name: "Assign 5 items", exact: true }).click();
  await expect(dialog.getByRole("alert").filter({ hasText: "cannot own all of the selected items" })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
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
  await expect(overdue.getByRole("listitem").filter({ hasText: "Change approval log" })).toContainText("Omar Haddad");
  await expect(dueSoon.getByRole("listitem").filter({ hasText: "Vendor onboarding review" })).toContainText("Omar Haddad");

  // Mixed selection: names ineligible items and items already owned by the chosen owner under
  // Skipped items, and leaves skipped items out of the submit button count.
  const upcoming = page.getByRole("region", { name: "Upcoming" });
  await overdue.getByRole("checkbox", { name: "Change approval log" }).check();
  await upcoming.getByRole("checkbox", { name: "Backup restore review" }).check();
  await upcoming.getByRole("checkbox", { name: "Verify branch protection fix" }).check();
  await expect(toolbar).toContainText("3 selected");
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();

  const mixedDialog = page.getByRole("dialog", { name: "Assign owner" });
  await expect(mixedDialog.getByText("2 of 3 selected items allow assigning an owner")).toBeVisible();
  const skippedList = mixedDialog.getByRole("list", { name: "Skipped items" });
  await expect(skippedList).toContainText("Verify branch protection fix");
  await expect(skippedList).toContainText("Waiting for fix verification");
  await expect(mixedDialog.getByRole("button", { name: "Assign 2 items", exact: true })).toBeVisible();

  await mixedDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await expect(skippedList).toContainText("Change approval log");
  await expect(skippedList).toContainText("Already assigned to this owner");
  await expect(mixedDialog.getByRole("button", { name: "Assign 1 item", exact: true })).toBeVisible();
  await mixedDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(mixedDialog).toHaveCount(0);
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
  await page.getByRole("navigation", { name: "Queue scope" }).getByRole("link", { name: "Everyone", exact: true }).click();
  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("checkbox", { name: "Access export" }).check();
  await overdue.getByRole("checkbox", { name: "Scheduled control review" }).check();
  await overdue.getByRole("checkbox", { name: "Fix branch protection" }).check();

  await page.getByRole("toolbar", { name: "Selected work items" }).getByRole("button", { name: "Move due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Move due date" });
  await expect(dialog.getByText("2 of 3 selected items allow moving due dates")).toBeVisible();
  await expect(dialog.getByRole("list", { name: "Skipped items" })).toContainText("Fix branch protection");

  await dialog.getByLabel("New due date (UTC)").fill("2026-12-02");
  await dialog.getByLabel("Reason").fill("Audit window shifted.");
  await dialog.getByRole("button", { name: "Move 2 due dates", exact: true }).click();
  await expect(dialog.getByLabel("New due date (UTC)")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  const dueOn = "2027-01-15";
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

test("names the report a tester owes on each finding row and opens the finding", async ({ page }) => {
  const testerQueue = queue(tester, {
    noDate: group([
      item({ kind: "finding", id: "90", title: "Public bucket listing", primaryAction: "record_report" }),
      item({ kind: "finding", id: "91", title: "Weak TLS ciphers", primaryAction: "record_retest" }),
    ]),
  });
  await routeSession(page, tester, async () => ({ status: 200, json: testerQueue }));
  await page.goto("/my-work");

  const rows = page.getByRole("region", { name: "No due date" }).getByRole("listitem");
  const original = rows.filter({ hasText: "Public bucket listing" });
  const retest = rows.filter({ hasText: "Weak TLS ciphers" });
  await expect(original.getByText("Record original report", { exact: true })).toBeVisible();
  await expect(retest.getByText("Record retest", { exact: true })).toBeVisible();
  await expect(retest.getByText("Record original report", { exact: true })).toHaveCount(0);
  await expect(retest.getByRole("link", { name: "Weak TLS ciphers", exact: true })).toHaveAttribute("href", /[?&]finding=91\b/);
});

test("keeps written prompt details out of WorkTable rows while showing non-written details", async ({ page }) => {
  const detailsQueue = queue(operator, {
    overdue: group([
      item({
        kind: "evidence_request",
        id: "301",
        parentId: "701",
        title: "Production change approval",
        detail: "Written evidence request prompt.",
        dueOn: "2026-11-28",
      }),
    ]),
    waiting: group([
      item({
        kind: "review_follow_up",
        id: "17",
        checkId: "chk-1",
        title: "Change approval follow-up",
        detail: "Written auditor follow-up prompt.",
        waitingSince: "2026-12-01",
      }),
      item({
        kind: "exception_decision",
        id: "14",
        checkId: "chk-2",
        title: "Signed releases exception",
        detail: "Written exception decision reason.",
        waitingSince: "2026-12-02",
      }),
      item({
        kind: "failed_check",
        id: "chk-3",
        checkId: "chk-3",
        title: "Branch protection check",
        detail: "northwind/payments",
        waitingSince: "2026-12-02",
      }),
    ]),
  });

  await routeSession(page, operator, async () => ({ status: 200, json: detailsQueue }));
  await page.goto("/my-work");

  await expect(page.getByText("Production change approval", { exact: true })).toBeVisible();
  await expect(page.getByText("Written evidence request prompt.")).toHaveCount(0);
  await expect(page.getByText("Written auditor follow-up prompt.")).toHaveCount(0);
  await expect(page.getByText("Written exception decision reason.")).toHaveCount(0);
  await expect(page.getByText("northwind/payments", { exact: true })).toBeVisible();
});

test("keeps toolbar mounted without leaking stale rows on scope error, and disables pagination during root refetch", async ({ page }) => {
  const mineFirstPage = reviewControls(100, 30);
  mineFirstPage[0] = item({
    kind: "control_review",
    id: "100",
    revision: 1,
    title: "Mine only control review",
    dueOn: "2026-11-20",
  });
  const mineQueue = queue(operator, {
    overdue: { total: 35, items: mineFirstPage, nextCursor: "2026-11-20|control_review|129" },
  });
  const noOwnerQueue = buildFilteredQueue(operator, "no_owner", {
    overdue: [
      item({
        kind: "evidence_request",
        id: "302",
        parentId: "702",
        primaryAction: "assign_owner",
        title: "Unowned firewall review",
        dueOn: "2026-11-25",
        owner: former,
        ownerActive: false,
        canAssignOwner: true,
      }),
    ],
  }, null);

  let holdMineRefetch: ReturnType<typeof deferred> | null = null;
  let holdNoOwner: ReturnType<typeof deferred> | null = null;
  let noOwnerFails = true;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, async (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope") ?? "mine";
    if (scope === "no_owner") {
      if (holdNoOwner) await holdNoOwner.promise;
      if (noOwnerFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
      return route.fulfill({ json: noOwnerQueue });
    }
    if (holdMineRefetch) await holdMineRefetch.promise;
    return route.fulfill({ json: mineQueue });
  });

  await page.goto("/my-work");
  const overdue = page.getByRole("region", { name: "Overdue" });
  const nextPage = overdue.getByRole("navigation", { name: "Overdue pages" }).getByRole("button", { name: "Next page" });
  await expect(overdue.getByText("Mine only control review", { exact: true })).toBeVisible();
  await expect(nextPage).toBeEnabled();

  // Hold a root refetch and verify group pagination buttons disable while fetching.
  const mineGate = deferred();
  holdMineRefetch = mineGate;
  const mineRefetchStarted = page.waitForRequest((req) => new URL(req.url()).pathname === "/api/my-work" && !new URL(req.url()).searchParams.has("scope"));
  try {
    await page.evaluate(() => {
      Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await mineRefetchStarted;
    await expect(nextPage).toBeDisabled();
  } finally {
    holdMineRefetch = null;
    mineGate.resolve();
  }
  await expect(nextPage).toBeEnabled();

  // Switch to No owner: while pending and after 500, toolbar stays mounted and prior Mine rows are never shown.
  const scopeGroup = page.getByRole("navigation", { name: "Queue scope" });
  const noOwnerGate = deferred();
  holdNoOwner = noOwnerGate;
  const noOwnerStarted = page.waitForRequest((req) => new URL(req.url()).searchParams.get("scope") === "no_owner");
  try {
    await scopeGroup.getByRole("link", { name: "No owner", exact: true }).click();
    await noOwnerStarted;
    await expect(scopeGroup).toBeVisible();
    await expect(page.getByText("Mine only control review", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("status", { name: "Loading work queue" })).toHaveCount(1);
  } finally {
    holdNoOwner = null;
    noOwnerGate.resolve();
  }

  await expect(scopeGroup).toBeVisible();
  await expect(page.getByText("Mine only control review", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert")).toContainText("Could not load your work");

  noOwnerFails = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByText("Unowned firewall review", { exact: true })).toBeVisible();
});

test("reuses requestId across transient retries, recovers from 409 conflict with a fresh requestId, and handles 403 and 401 refusals", async ({ page }) => {
  const assignWrites: Array<Record<string, unknown>> = [];
  const dueWrites: Array<Record<string, unknown>> = [];
  let assignOutcome: "503" | "409" | "201" | "403" | "401" = "503";
  let dueOutcome: "503" | "201" = "503";
  let sessionReads = 0;

  const singleRow = {
    overdue: [
      item({
        kind: "control_review",
        id: "801",
        revision: 1,
        title: "Key rotation review",
        dueOn: "2026-11-28",
        owner: dana,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
    ],
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    return route.fulfill({ json: buildFilteredQueue(operator, scope, singleRow, null) });
  });
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[omar.id, omar.displayName], [dana.id, dana.displayName]]) }));
  await page.route("**/api/my-work/bulk/assign-owner", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    assignWrites.push(body);
    if (assignOutcome === "503") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    if (assignOutcome === "409") return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    if (assignOutcome === "403") return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    if (assignOutcome === "401") return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ status: 201, json: { access: operator, updated: body.items, skipped: [] } });
  });
  await page.route("**/api/my-work/bulk/due-date", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    dueWrites.push(body);
    if (dueOutcome === "503") return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ status: 201, json: { access: operator, updated: body.items, skipped: [] } });
  });

  await page.goto("/my-work?scope=everyone");
  const overdue = page.getByRole("region", { name: "Overdue" });
  const toolbar = page.getByRole("toolbar", { name: "Selected work items" });

  // 1. Transient 503 keeps the same requestId on retry; 409 clears it so recovery sends a fresh requestId.
  await overdue.getByRole("checkbox", { name: "Key rotation review" }).check();
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
  const assignDialog = page.getByRole("dialog", { name: "Assign owner" });
  await assignDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();

  await assignDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
  await expect(assignDialog.getByRole("alert")).toBeVisible();
  expect(assignWrites).toHaveLength(1);
  const firstRequestId = assignWrites[0]!.requestId;

  assignOutcome = "409";
  const conflictResponse = page.waitForResponse(
    (res) => res.url().includes("/api/my-work/bulk/assign-owner") && res.status() === 409,
  );
  await assignDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
  await conflictResponse;
  const conflictAlert = assignDialog.getByRole("alert");
  await expect(conflictAlert).toContainText(/conflicts/i);
  await expect(conflictAlert).not.toContainText(/request id/i);
  expect(assignWrites).toHaveLength(2);
  expect(assignWrites[1]!.requestId).toBe(firstRequestId);

  assignOutcome = "201";
  await assignDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
  await expect(assignDialog).toHaveCount(0);
  expect(assignWrites).toHaveLength(3);
  expect(assignWrites[2]!.requestId).not.toBe(firstRequestId);

  // 2. Canceling a failed dialog clears requestId so reopening with identical inputs sends a fresh requestId.
  await overdue.getByRole("checkbox", { name: "Key rotation review" }).check();
  await toolbar.getByRole("button", { name: "Move due date", exact: true }).click();
  const dueDialog = page.getByRole("dialog", { name: "Move due date" });
  await dueDialog.getByLabel("New due date (UTC)").fill("2027-01-15");
  await dueDialog.getByLabel("Reason").fill("Audit window shifted.");
  const dueFailResponse = page.waitForResponse(
    (res) => res.url().includes("/api/my-work/bulk/due-date") && res.status() === 503,
  );
  await dueDialog.getByRole("button", { name: "Move due date", exact: true }).click();
  await dueFailResponse;
  await expect(dueDialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  expect(dueWrites).toHaveLength(1);
  await dueDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(dueDialog).toHaveCount(0);

  dueOutcome = "201";
  await toolbar.getByRole("button", { name: "Move due date", exact: true }).click();
  const reopenedDue = page.getByRole("dialog", { name: "Move due date" });
  await reopenedDue.getByLabel("New due date (UTC)").fill("2027-01-15");
  await reopenedDue.getByLabel("Reason").fill("Audit window shifted.");
  await reopenedDue.getByRole("button", { name: "Move due date", exact: true }).click();
  await expect(reopenedDue).toHaveCount(0);
  expect(dueWrites).toHaveLength(2);
  expect(dueWrites[1]!.requestId).not.toBe(dueWrites[0]!.requestId);

  // 3. Bulk 403 closes the dialog, re-reads the session, and shows View unavailable.
  assignOutcome = "403";
  const readsBefore403 = sessionReads;
  await overdue.getByRole("checkbox", { name: "Key rotation review" }).check();
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
  const refusedDialog = page.getByRole("dialog", { name: "Assign owner" });
  await refusedDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await refusedDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
  await expect(refusedDialog).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "View unavailable" })).toBeVisible();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore403);

  // 4. Bulk 401 closes the dialog and prompts to sign in.
  assignOutcome = "401";
  await page.goto("/my-work?scope=everyone");
  await overdue.getByRole("checkbox", { name: "Key rotation review" }).check();
  await toolbar.getByRole("button", { name: "Assign owner", exact: true }).click();
  const expiredDialog = page.getByRole("dialog", { name: "Assign owner" });
  await expiredDialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();
  await expiredDialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
  await expect(expiredDialog).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Sign in to view my work" })).toBeVisible();
});

test("forwards scope and kind on group page requests and resets to page 1 when filters change", async ({ page }) => {
  const firstCursor = "2026-11-20|evidence_request|129";
  const erPage1 = Array.from({ length: 30 }, (_, index) => item({
    kind: "evidence_request",
    id: String(100 + index),
    parentId: "701",
    title: `Evidence request ${100 + index}`,
    dueOn: "2026-11-20",
    owner: dana,
    ownerActive: true,
    canAssignOwner: true,
  }));
  const erPage2 = Array.from({ length: 5 }, (_, index) => item({
    kind: "evidence_request",
    id: String(130 + index),
    parentId: "701",
    title: `Evidence request ${130 + index}`,
    dueOn: "2026-11-20",
    owner: dana,
    ownerActive: true,
    canAssignOwner: true,
  }));
  const pageRequests: Array<{ pathname: string; scope: string | null; kind: string | null; cursor: string | null }> = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    return route.fulfill({
      json: {
        ...queue(operator, { overdue: { total: 35, items: erPage1, nextCursor: firstCursor } }),
        scope,
      },
    });
  });
  await page.route(/\/api\/my-work\/[^/?]+/, (route) => {
    const url = new URL(route.request().url());
    pageRequests.push({
      pathname: url.pathname,
      scope: url.searchParams.get("scope"),
      kind: url.searchParams.get("kind"),
      cursor: url.searchParams.get("cursor"),
    });
    return route.fulfill({
      json: { access: operator, asOf: "2026-12-03T09:20:00Z", scope: "everyone", group: { total: 35, items: erPage2, nextCursor: null } },
    });
  });

  await page.goto("/my-work?scope=everyone&kind=evidence_request");
  const overdue = page.getByRole("region", { name: "Overdue" });
  const pages = overdue.getByRole("navigation", { name: "Overdue pages" });
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();

  await pages.getByRole("button", { name: "Next page" }).click();
  await expect(overdue.getByText("Showing 31–35 of 35")).toBeVisible();
  await expect(overdue.getByText("Evidence request 130", { exact: true })).toBeVisible();
  expect(pageRequests).toEqual([
    { pathname: "/api/my-work/overdue", scope: "everyone", kind: "evidence_request", cursor: firstCursor },
  ]);

  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(overdue.getByText("Showing 1–30 of 35")).toBeVisible();
  await expect(overdue.getByText("Evidence request 100", { exact: true })).toBeVisible();
  await expect(overdue.getByText("Evidence request 130", { exact: true })).toHaveCount(0);
});

test("syncs scope, kind, and urgency filters in the URL across reload and browser history, and clamps non-managers to mine", async ({ page }) => {
  const apiQueries: string[] = [];
  const teamItems: Partial<Record<keyof MyWork["groups"], WorkItem[]>> = {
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
      }),
    ],
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[omar.id, omar.displayName]]) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    apiQueries.push(`${url.pathname}${url.search}`);
    const scope = (url.searchParams.get("scope") ?? "mine") as WorkScope;
    const kinds = url.searchParams.get("kind")?.split(",").filter(Boolean) ?? null;
    if (scope === "mine") {
      return route.fulfill({ json: buildFilteredQueue(operator, "mine", { overdue: [operatorQueue.groups.overdue.items[0]!] }, kinds) });
    }
    return route.fulfill({ json: buildFilteredQueue(operator, scope, teamItems, kinds) });
  });

  await page.goto("/my-work");
  const scopeGroup = page.getByRole("navigation", { name: "Queue scope" });
  await scopeGroup.getByRole("link", { name: "Everyone", exact: true }).click();
  await page.getByRole("combobox", { name: "Kind" }).click();
  await page.getByRole("option", { name: "Evidence request", exact: true }).click();
  await page.keyboard.press("Escape");
  await page.getByRole("combobox", { name: "Urgency" }).click();
  await page.getByRole("option", { name: "Overdue", exact: true }).click();
  await page.keyboard.press("Escape");

  const urlParams = () => {
    const url = new URL(page.url());
    return {
      pathname: url.pathname,
      scope: url.searchParams.get("scope"),
      kind: url.searchParams.get("kind"),
      urgency: url.searchParams.get("urgency"),
    };
  };
  const expectedFiltered = {
    pathname: "/my-work",
    scope: "everyone",
    kind: "evidence_request",
    urgency: "overdue",
  };

  await expect.poll(urlParams).toEqual(expectedFiltered);
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue"]);

  // Reloading restores exact scope, kind, and urgency from the URL.
  await page.reload();
  await expect.poll(urlParams).toEqual(expectedFiltered);
  await expect(scopeGroup.getByRole("link", { name: "Everyone", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue"]);
  const lastApi = new URL(apiQueries.at(-1) ?? "", "http://127.0.0.1");
  expect({
    pathname: lastApi.pathname,
    scope: lastApi.searchParams.get("scope"),
    kind: lastApi.searchParams.get("kind"),
  }).toEqual({
    pathname: "/api/my-work",
    scope: "everyone",
    kind: "evidence_request",
  });

  // Browser Back and Forward restore filters and clear stale selection/dialog state on popstate.
  await (await openNavigation(page)).getByRole("link", { name: "My work", exact: true }).click();
  await expect(page).toHaveURL(/\/my-work$/);
  await expect(scopeGroup.getByRole("link", { name: "Mine", exact: true })).toHaveAttribute("aria-current", "page");

  await page.goBack();
  await expect.poll(urlParams).toEqual(expectedFiltered);
  await expect(scopeGroup.getByRole("link", { name: "Everyone", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("heading", { level: 2 })).toHaveText(["Overdue"]);

  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("checkbox", { name: "Production change approval" }).check();
  await page.getByRole("toolbar", { name: "Selected work items" }).getByRole("button", { name: "Assign owner", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Assign owner" })).toBeVisible();

  await page.goForward();
  await expect(page).toHaveURL(/\/my-work$/);
  await expect(scopeGroup.getByRole("link", { name: "Mine", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("dialog", { name: "Assign owner" })).toHaveCount(0);
  await expect(page.getByRole("toolbar", { name: "Selected work items" })).toHaveCount(0);

  // Non-manager visiting /my-work?scope=everyone is clamped to mine and never requests scope=everyone.
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const nonManagerQueries: string[] = [];
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeSession(page, controlOwner, async () => ({ status: 200, json: queue(controlOwner) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    nonManagerQueries.push(url.search);
    return route.fulfill({ json: queue(controlOwner) });
  });

  await page.goto("/my-work?scope=everyone&kind=evidence_request");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Queue scope" })).toHaveCount(0);
  await expect.poll(() => new URL(page.url()).searchParams.get("scope")).toBeNull();
  expect(nonManagerQueries.every((search) => !search.includes("scope=everyone") && !search.includes("scope=no_owner"))).toBe(true);
});

test("moves focus to the page heading when a bulk update empties the queue and hides Kind filter on unfiltered empty No owner", async ({ page }) => {
  let assigned = false;
  let holdPostBulkRefetch: ReturnType<typeof deferred> | null = null;
  const unownedItem = item({
    kind: "control_review",
    id: "801",
    revision: 1,
    title: "Orphaned access control",
    dueOn: "2026-11-28",
    owner: former,
    ownerActive: false,
    canAssignOwner: true,
  });
  const everyoneItem = item({
    kind: "control_review",
    id: "802",
    revision: 1,
    title: "Active review",
    dueOn: "2026-11-29",
    owner: omar,
    ownerActive: true,
    canAssignOwner: true,
  });

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[omar.id, omar.displayName]]) }));
  await page.route(/\/api\/my-work(?:\?|$)/, async (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    if (scope === "no_owner") {
      if (assigned && holdPostBulkRefetch) await holdPostBulkRefetch.promise;
      return route.fulfill({ json: buildFilteredQueue(operator, "no_owner", assigned ? {} : { overdue: [unownedItem] }, null) });
    }
    return route.fulfill({ json: buildFilteredQueue(operator, scope, { overdue: [everyoneItem] }, null) });
  });
  await page.route("**/api/my-work/bulk/assign-owner", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    assigned = true;
    return route.fulfill({ status: 201, json: { access: operator, updated: body.items, skipped: [] } });
  });

  await page.goto("/my-work?scope=no_owner");
  const overdue = page.getByRole("region", { name: "Overdue" });
  await overdue.getByRole("checkbox", { name: "Orphaned access control" }).check();
  await page.getByRole("toolbar", { name: "Selected work items" }).getByRole("button", { name: "Assign owner", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Assign owner" });
  await dialog.getByRole("combobox", { name: /^New owner\b/ }).click();
  await page.getByRole("option", { name: /^Omar Haddad/ }).click();

  const refetchGate = deferred();
  holdPostBulkRefetch = refetchGate;
  const refetchStarted = page.waitForRequest((req) => new URL(req.url()).searchParams.get("scope") === "no_owner");
  try {
    await dialog.getByRole("button", { name: "Assign 1 item", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await refetchStarted;
  } finally {
    holdPostBulkRefetch = null;
    refetchGate.resolve();
  }

  await expect(page.getByText("Everything has an owner.")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Kind" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeFocused();

  // Switching to Everyone afterwards keeps focus on the tab instead of moving it into the rows.
  const everyoneTab = page.getByRole("navigation", { name: "Queue scope" }).getByRole("link", { name: "Everyone", exact: true });
  await everyoneTab.click();
  await expect(page.getByText("Active review", { exact: true })).toBeVisible();
  await expect(everyoneTab).toBeFocused();
  await expect(page.getByRole("link", { name: "Active review", exact: true })).not.toBeFocused();
});

test("validates bulk due dates against server asOf UTC day and reports singular skipped count", async ({ page }) => {
  // Set browser clock 7 days later than server asOf ("2026-12-03T09:15:00.123456Z").
  await page.clock.setFixedTime(new Date("2026-12-10T12:00:00Z"));
  const writes: Array<Record<string, unknown>> = [];
  const oneControl = {
    overdue: [
      item({
        kind: "control_review",
        id: "801",
        revision: 1,
        title: "Scheduled control review",
        dueOn: "2026-11-29",
        owner: dana,
        ownerActive: true,
        canAssignOwner: true,
        canMoveDueDate: true,
      }),
    ],
  };

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(operator) }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const scope = (new URL(route.request().url()).searchParams.get("scope") ?? "mine") as WorkScope;
    return route.fulfill({ json: buildFilteredQueue(operator, scope, oneControl, null) });
  });
  await page.route("**/api/my-work/bulk/due-date", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push(body);
    const items = body.items as Array<Record<string, unknown>>;
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        updated: [],
        skipped: [{ ...items[0]!, reason: "not_movable" }],
      },
    });
  });

  await page.goto("/my-work?scope=everyone");
  await page.getByRole("region", { name: "Overdue" }).getByRole("checkbox", { name: "Scheduled control review" }).check();
  await page.getByRole("toolbar", { name: "Selected work items" }).getByRole("button", { name: "Move due date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Move due date" });

  // Day before server asOf is rejected.
  await dialog.getByLabel("New due date (UTC)").fill("2026-12-02");
  await dialog.getByLabel("Reason").fill("Align with server clock.");
  await dialog.getByRole("button", { name: "Move due date", exact: true }).click();
  await expect(dialog.getByLabel("New due date (UTC)")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  // Server UTC today ("2026-12-03") is accepted even though the browser clock is 2026-12-10.
  await dialog.getByLabel("New due date (UTC)").fill("2026-12-03");
  await dialog.getByRole("button", { name: "Move due date", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ dueOn: "2026-12-03", reason: "Align with server clock." });

  await expect(page.getByRole("status").filter({ hasText: "1 item left as it was" })).toBeVisible();
  await expect(page.getByText(/left as they were/)).toHaveCount(0);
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
      href: "/privacy/processing-activities/11",
      dueOn: "2026-11-29",
    },
    {
      region: "Overdue",
      title: "DSR-2026-041",
      href: "/privacy/requests?request=22",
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
  await expect(main.getByRole("region").getByRole("listitem")).toHaveCount(expectedRows.length);
  for (const entry of expectedRows) {
    const row = page.getByRole("region", { name: entry.region, exact: true })
      .getByRole("listitem")
      .filter({ hasText: entry.title });
    await expect(row).toHaveCount(1);
    await expect(row.locator(`a[href="${entry.href}"]`)).toHaveCount(1);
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

  // Home reads the register rows for Everyone.
  await page.route("**/api/my-work?scope=everyone", (route) => route.fulfill({ json: { ...registerQueue, scope: "everyone" } }));
  await page.goto("/");
  const needsAttention = page.getByRole("region", { name: "Needs attention", exact: true });
  // Each open section lists up to three rows: three of the four overdue items, both due-soon ones; Later is folded.
  const homePreview = [...expectedRows.slice(0, 3), ...expectedRows.slice(4, 6)];
  await expect(needsAttention.getByRole("link", { name: `All ${expectedRows.length} open`, exact: true })).toHaveAttribute("href", /scope=everyone/);
  await expect(needsAttention.getByRole("list", { name: "Needs attention", exact: true }).getByRole("listitem")).toHaveCount(homePreview.length);
  for (const entry of homePreview) {
    await expect(needsAttention.locator(`a[href="${entry.href}"]`).first()).toBeVisible();
  }
  await expect(needsAttention.getByRole("link", { name: "1 more in My work", exact: true })).toBeVisible();
  await expect(needsAttention.getByText(/\b0 days late\b/)).toHaveCount(0);
});

function waitingCheck(title: string, checkAccount?: WorkItem["checkAccount"], overrides: Partial<WorkItem> = {}) {
  return item({
    kind: "failed_check",
    id: title,
    checkId: title,
    title,
    detail: "Shared subject",
    waitingSince: "2026-12-01",
    checkAccount,
    ...overrides,
  });
}

test("Waiting groups only matching connector failures without loading the catalog", async ({ page }) => {
  const aws = { provider: "aws", targetId: "123456789012", targetName: "Northwind production" } as const;
  const waiting = group([
    waitingCheck("Root account MFA", aws),
    waitingCheck("Public buckets", { ...aws, provider: "google_cloud" }),
    waitingCheck("CloudTrail logging", aws),
    waitingCheck("Legacy check"),
    waitingCheck("Script result", aws, { selfReported: true }),
    waitingCheck("Incomplete inventory", aws, { kind: "insufficient_evidence" }),
  ]);
  let catalogReads = 0;
  async function open(access: WorkspaceAccess) {
    await routeSession(page, access, async () => ({ status: 200, json: queue(access, { waiting }) }));
    // Even a successful catalog response must never be needed to paint the queue.
    await page.route("**/api/test-catalog*", (route) => {
      catalogReads++;
      return route.fulfill({ json: { access, entries: [], unknown: [] } });
    });
    await page.goto("/my-work");
  }

  await open(operator);
  const region = page.getByRole("region", { name: "Waiting for you", exact: true });
  const rows = region.getByRole("listitem");
  await expect(rows).toHaveCount(5);
  for (const title of ["Public buckets", "Legacy check", "Script result", "Incomplete inventory"]) {
    await expect(region.getByRole("link", { name: title, exact: true })).toBeVisible();
  }
  await expect(rows.filter({ hasText: "Incomplete inventory" })).toContainText("Insufficient evidence");
  await region.getByRole("button", { name: "2 failed checks" }).click();
  const panel = page.getByRole("dialog", { name: "2 failed checks" });
  await expect(panel.getByRole("link")).toHaveText(["Root account MFA", "CloudTrail logging"]);
  const download = panel.getByRole("button", { name: "Download JSON" });
  await expect(download).toBeDisabled();
  await panel.getByRole("checkbox", { name: /Select all/ }).check();
  await expect(panel.getByRole("button", { name: "Copy links" })).toBeEnabled();
  await panel.getByRole("checkbox", { name: "Select CloudTrail logging" }).uncheck();
  const downloaded = page.waitForEvent("download");
  await download.click();
  const { readFile } = await import("node:fs/promises");
  const records = JSON.parse(await readFile(await (await downloaded).path(), "utf8"));
  expect(records).toEqual([expect.objectContaining({ title: "Root account MFA", account: aws.targetId })]);
  expect(catalogReads).toBe(0);

  await open({
    ...operator,
    memberId: "program-only",
    capabilities: [{ capability: "program_management", reach: "workspace" }],
  });
  await expect(rows).toHaveCount(6);
  await expect(region.getByRole("link", { name: "Root account MFA" })).toBeVisible();
  expect(catalogReads).toBe(0);
});

test("check rows use account names and safe fallbacks on the first queue response", async ({ page }) => {
  const aws = { provider: "aws", targetId: "123456789012", targetName: "Northwind production" } as const;
  const waiting = group([
    waitingCheck("Audit logging", aws),
    waitingCheck("Storage encryption", aws),
    waitingCheck("Key rotation", { ...aws, targetId: "123456789013", targetName: "Northwind staging" }),
    waitingCheck("Service accounts", { ...aws, provider: "google_cloud", targetName: "Payments" }),
    waitingCheck("Access keys", { ...aws, targetId: "123456789014", targetName: "123456789014" }),
    waitingCheck("Subscription owners", {
      provider: "azure", targetId: "subscription", targetName: "11111111-1111-4111-8111-11111111abcd",
    }),
    waitingCheck("Example check", { ...aws, targetId: "example:aws", targetName: "210987654321" }),
    waitingCheck("Unnamed account", { ...aws, targetId: "123456789015", targetName: "" }),
    waitingCheck("Partial scan", aws, { kind: "insufficient_evidence" }),
  ]);
  await routeSession(page, operator, async () => ({ status: 200, json: queue(operator, { waiting }) }));
  await page.goto("/my-work");
  const region = page.getByRole("region", { name: "Waiting for you", exact: true });
  const rows = region.getByRole("listitem");
  await expect(rows).toHaveCount(8);
  for (const [title, provider, label] of [
    ["2 failed checks", "AWS", "Northwind production"],
    ["Key rotation", "AWS", "Northwind staging"],
    ["Service accounts", "Google Cloud", "Payments"],
    ["Access keys", "AWS", "Account ending in 9014"],
    ["Subscription owners", "Azure", "Account ending in abcd"],
    ["Example check", "AWS", "Example account"],
    ["Unnamed account", "AWS", "Account ending in 9015"],
    ["Partial scan", "AWS", "Northwind production"],
  ] as const) {
    const row = rows.filter({ hasText: title });
    await expect(row).toContainText(provider);
    await expect(row).toContainText(label);
  }
  await expect(rows.filter({ hasText: "Partial scan" })).toContainText("Insufficient evidence");
  await expect(region).not.toContainText(/\d{12}|11111111abcd/);
  await region.getByRole("button", { name: "2 failed checks" }).click();
  await expect(page.getByRole("dialog", { name: "2 failed checks" })).toContainText(aws.targetId);
});
