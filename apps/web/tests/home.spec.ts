import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

type OverdueRow = components["schemas"]["OverdueEvidenceRequest"];
type Pack = components["schemas"]["PackSummary"];

const operator: WorkspaceAccess = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" };
const reviewer: WorkspaceAccess = { ...operator, memberId: "example-reviewer", role: "reviewer" };

const checks: Check[] = [
  {
    id: "chk-failed-104",
    title: "Change approval for release 4.2",
    description: "An independent reviewer approves the final pull request head.",
    repository: "example/payments",
    checkedAt: "2026-12-03T09:20:00Z",
    status: "failed",
    rule: "An independent reviewer approves the final head.",
    observations: [],
  },
  {
    id: "chk-passed-103",
    title: "Branch protection on main",
    description: "Required status checks before merge.",
    repository: "example/ledger",
    checkedAt: "2026-12-03T09:10:00Z",
    status: "passed",
    rule: "Status checks are required before merge.",
    observations: [],
  },
  {
    id: "chk-passed-102",
    title: "Change approval for release 4.1",
    description: "An independent reviewer approves the final pull request head.",
    repository: "example/payments",
    checkedAt: "2026-12-02T16:00:00Z",
    status: "passed",
    rule: "An independent reviewer approves the final head.",
    observations: [],
  },
];

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: checks.length,
    passed: 2,
    failed: 1,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 2,
    latestCheckedAt: checks[0]!.checkedAt,
    recentChecks: checks.map(({ id, title, repository, checkedAt, status }) => ({ id, title, repository, checkedAt, status })),
  };
}

function item(overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "primaryAction" | "id" | "title">): WorkItem {
  return {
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

function group(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const emptyGroup = group([]);

/** The example workspace's operator: one overdue request, one failed check and three reviews due later. */
const myWork: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:30:00Z",
  dueSoonDays: 7,
  groups: {
    overdue: group([
      item({
        kind: "evidence_request",
        primaryAction: "upload_evidence",
        id: "301",
        parentId: "701",
        title: "Upload the approved change record",
        detail: "The latest approved change record for the settlement service.",
        dueOn: "2026-11-28",
      }),
    ]),
    dueSoon: emptyGroup,
    upcoming: group([
      item({ kind: "control_review", primaryAction: "review_control", id: "703", revision: 1, title: "Quarterly access review", dueOn: "2026-12-17", count: 3 }),
    ]),
    waiting: group([
      item({
        kind: "failed_check",
        primaryAction: "open_check",
        id: checks[0]!.id,
        checkId: checks[0]!.id,
        title: checks[0]!.title,
        detail: checks[0]!.repository,
        waitingSince: "2026-12-03",
      }),
    ]),
    noDate: emptyGroup,
  },
};

const overdueRequest: OverdueRow = {
  id: "301",
  controlId: "701",
  controlRevision: 1,
  controlTitle: "Production change approval",
  prompt: "Upload the approved change record",
  assigneeMemberId: operator.memberId,
  assigneeActive: true,
  assignee: person(operator.memberId, "Priya Shah"),
  dueOn: "2026-11-28",
  requestedAt: "2026-11-20T09:00:00Z",
  requestedByMemberId: operator.memberId,
};

const soc2: Pack = {
  origin: "shipped",
  framework: "aicpa-soc2-security",
  edition: "2017",
  name: "SOC 2 Security",
  requirementCount: 61,
  mappedRequirementCount: 12,
  active: true,
  activation: null,
  recorded: null,
  licenceNote: "",
  sourceNote: "",
};

async function routeWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: { ...myWork, access } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [soc2] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access, scope: "mine", asOf: "2026-12-03", totalOverdue: 1, requests: [overdueRequest], nextAfter: null },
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
      asOf: "2026-12-03T09:00:00Z",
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

function isWide(page: Page) {
  return (page.viewportSize()?.width ?? 1440) >= 640;
}

function queue(page: Page) {
  return page.getByRole("region", { name: "Needs attention", exact: true });
}

/** The queue's rows in order, by the title each row shows. */
async function rowTitles(rows: Locator) {
  return rows.locator(".my-work-title").allInnerTexts();
}

test("lists a failed check in the queue with Open check, the queue first on Home", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toHaveText("Needs attention");
  const row = queue(page).getByRole("row").filter({ hasText: checks[0]!.title });
  await expect(row.getByRole("link", { name: "Open check", exact: true })).toHaveAttribute("href", `/evidence?check=${checks[0]!.id}`);
  await expect(row.getByText("Failed", { exact: true })).toBeVisible();
  await expect(row.getByText("checked 3 Dec 2026")).toBeVisible();

  const reviews = queue(page).getByRole("row").filter({ hasText: "Review 3 controls" });
  await expect(reviews.getByRole("link", { name: "Review controls", exact: true }))
    .toHaveAttribute("href", "/controls?owner=example-operator&review=upcoming");
  await expect(queue(page).getByText("3 open · most urgent first", { exact: true })).toBeVisible();
  await expect(queue(page).getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/my-work");
});

test("shows no setup card and no all-clear next to a failure", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  await expect(queue(page).getByRole("row").filter({ hasText: checks[0]!.title })).toBeVisible();
  await expect(page.getByRole("region", { name: "Overdue evidence requests", exact: true })).toBeVisible();

  const main = page.getByRole("main");
  await expect(main.getByText(/Not configured|Scope needed|Not set up|connection unavailable/i)).toHaveCount(0);
  await expect(main.getByText(/Nothing needs attention/i)).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "Recorded GitHub coverage" })).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "GitHub schedule" })).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "Control evidence by program scope" })).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "Exception readiness" })).toHaveCount(0);
});

test("lists the same work as the first page of My work, from one read of the same queue", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/my-work")) reads.push(`${request.method()} ${url.pathname}${url.search}`);
  });
  await page.goto("/");
  const homeRows = queue(page).getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(homeRows).toHaveCount(3);
  const onHome = await rowTitles(homeRows);
  expect(reads).toEqual(["GET /api/my-work"]);

  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  const myWorkRows = page.getByRole("main").getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(myWorkRows).toHaveCount(3);
  expect(await rowTitles(myWorkRows)).toEqual(onHome);
  // Active work comes first, overdue and then waiting, before work that comes due later.
  expect(onHome).toEqual(["Upload the approved change record", checks[0]!.title, "Review 3 controls"]);
});

test("counts every open item when a group holds more than its first page", async ({ page }) => {
  await routeWorkspace(page, operator);
  const more = { ...myWork.groups.overdue, total: 4, nextCursor: "2026-11-28|evidence_request|301" };
  await page.route("**/api/my-work", (route) => route.fulfill({ json: { ...myWork, groups: { ...myWork.groups, overdue: more } } }));
  await page.goto("/");
  await expect(queue(page).getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(3);
  await expect(queue(page).getByText("Showing 3 of 6 open · most urgent first", { exact: true })).toBeVisible();
});

test("says No due date for work without a date, never a blank cell", async ({ page }) => {
  test.skip(!isWide(page), "Below 640 px the row has no Why column");
  await routeWorkspace(page, operator);
  const task = item({ kind: "remediation_task", primaryAction: "open_check", id: "55", checkId: "chk-failed-101", title: "Enable branch protection" });
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: { ...myWork, groups: { ...myWork.groups, noDate: group([task]) } },
  }));
  await page.goto("/");
  const row = queue(page).getByRole("row").filter({ hasText: "Enable branch protection" });
  await expect(row.getByRole("cell").nth(1)).toHaveText("No due date");
});

test("shows every count with its total, each link named for what it counts", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const results = coverage.getByLabel("Check results");
  await expect(results.getByText(/^\d+ of 3 checks$/)).toHaveText(["1 of 3 checks", "0 of 3 checks", "2 of 3 checks"]);
  // No list filters checks by result yet, so a count links nowhere rather than to every check.
  await expect(results.getByRole("link")).toHaveCount(0);
  const frameworks = coverage.getByLabel("Active frameworks");
  const soc2Row = frameworks.getByRole("listitem");
  await expect(soc2Row.locator("[data-mark]")).toHaveAttribute("data-mark", "monogram");
  await expect(soc2Row.locator(".oc-mark-name")).toHaveText("SOC 2 Security");
  const link = frameworks.getByRole("link", { name: "SOC 2 Security requirements with a control: 12 of 61", exact: true });
  await expect(link).toHaveText("12 of 61");
  await expect(link).toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  await expect(coverage.getByText("%")).toHaveCount(0);
});

test("shows the shared failure state when framework counts cannot be read, and reads them again on Retry", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, packs: [soc2] } })));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const failure = coverage.getByRole("alert").filter({ hasText: "Could not load framework counts" });
  await expect(failure).toBeVisible({ timeout: 15_000 });
  fail = false;
  await coverage.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: "SOC 2 Security requirements with a control: 12 of 61", exact: true })).toBeVisible();
});

test("asks the demo workspace for no framework counts", async ({ page }) => {
  const demo: WorkspaceAccess = { ...operator, workspaceId: "demo" };
  await routeWorkspace(page, demo);
  const reads: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.pathname.startsWith("/api/")) reads.push(url.pathname);
  });
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Check results")).toBeVisible();
  await page.waitForLoadState("networkidle");
  expect(reads).not.toContain("/api/framework-packs");
});

test("gives each row one action below 640 px and a title link with its action above", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const rows = queue(page).getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(rows).toHaveCount(3);
  for (const row of await rows.all()) {
    const controls = row.locator("a, button");
    if (isWide(page)) {
      await expect(controls).toHaveCount(2);
    } else {
      await expect(controls).toHaveCount(1);
      const box = await controls.boundingBox();
      expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
    }
  }
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("chooses whose overdue requests to show with one segmented control", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const overdue = page.getByRole("region", { name: "Overdue evidence requests", exact: true });
  const choice = overdue.getByRole("radiogroup", { name: "Overdue requests to show" });
  await expect(choice.getByRole("radio")).toHaveText(["Assigned to me", "All overdue"]);
  await expect(choice.getByRole("radio", { name: "Assigned to me" })).toBeChecked();
  await expect(overdue.getByRole("button", { name: /Assigned to me|All overdue/ })).toHaveCount(0);
});

test("keeps the old Overview address working by moving to Home", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/overview");
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
});

test("keeps the section an old Overview link named", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/overview#overdue-evidence-heading");
  await expect(page).toHaveURL("/#overdue-evidence-heading");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
});

test("lists a request answered from the queue nowhere else on Home", async ({ page }) => {
  await routeWorkspace(page, operator);
  let answered = false;
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: answered ? { ...myWork, groups: { ...myWork.groups, overdue: emptyGroup } } : myWork,
  }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: {
      access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: answered ? 0 : 1,
      requests: answered ? [] : [overdueRequest], nextAfter: null,
    },
  }));
  const request = {
    id: "301", controlId: "701", controlRevision: 1, controlTitle: overdueRequest.controlTitle, prompt: overdueRequest.prompt,
    assigneeMemberId: operator.memberId, assigneeActive: true, assignee: person(operator.memberId, "Priya Shah"),
    dueOn: "2026-11-28", requestedAt: "2026-11-20T09:00:00Z", requestedByMemberId: operator.memberId,
    requestedBy: person(operator.memberId, "Priya Shah"), status: "open", overdue: true, submission: null, history: [], reassignments: [],
  };
  await page.route(/\/api\/controls\/701\/evidence-requests\/301$/, (route) => route.fulfill({ json: { access: operator, request } }));
  await page.route(/\/api\/controls\/701\/evidence-requests\/301\/documents\?/, (route) =>
    route.fulfill({ status: 201, json: { document: { id: "81" }, version: { version: 1 } } }));
  const recordedAt = "2026-12-03T09:40:00Z";
  const receipt = {
    attempt: 1, submittedAt: recordedAt, submittedByMemberId: operator.memberId, submittedBy: request.assignee, manualEvidenceId: null,
    evidence: { controlRevision: 1, title: "Approved change record", documentReference: "document-81-version-1",
      documentDigest: `sha256:${"d".repeat(64)}`, evidenceOn: "2026-11-27", coversFrom: null, coversTo: null, validUntil: null, recordedAt },
    document: { documentId: "81", version: 1, digest: `sha256:${"d".repeat(64)}`, fileName: "change-record.pdf",
      contentType: "application/pdf", sizeBytes: 15 },
  };
  await page.route("**/api/controls/701/evidence-requests/301/submit", (route) => {
    answered = true;
    return route.fulfill({ status: 201, json: { access: operator, request: { ...request, status: "submitted", overdue: false, submission: receipt } } });
  });
  await page.goto("/");
  const overdue = page.getByRole("region", { name: "Overdue evidence requests", exact: true });
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();

  await queue(page).getByRole("row").filter({ hasText: overdueRequest.prompt })
    .getByRole("button", { name: "Upload evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await drawer.locator('input[type="file"]').setInputFiles({ name: "change-record.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 record") });
  await drawer.getByLabel("Evidence title").fill("Approved change record");
  await drawer.getByLabel("Evidence date").fill("2026-11-27");
  await drawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: overdueRequest.prompt })).toHaveCount(0);
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toHaveCount(0);
  await expect(overdue.getByText("No overdue evidence requests assigned to you.")).toBeVisible();
});

test("keeps a reviewer's landing as it was, without the operator queue", async ({ page }) => {
  await routeWorkspace(page, reviewer);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Overview", exact: true })).toBeVisible();
  await expect(queue(page)).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Coverage", exact: true })).toHaveCount(0);
});
