import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { emptyReadiness, TODAY_READING } from "./support/readiness";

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
  asked: ["control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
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
  readiness: { met: 12, applicable: 60, percent: 20, dueSoon: 0, notMet: 48, notApplicable: 1 },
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
  return rows.evaluateAll((elements) => elements.map((row) => {
    const described = row.querySelector<HTMLElement>("[aria-describedby]");
    const describedId = described?.getAttribute("aria-describedby");
    if (describedId) {
      const title = row.querySelector<HTMLElement>(`[id="${CSS.escape(describedId)}"]`);
      if (title) return title.innerText.trim();
    }
    const cell = row.querySelector("td") as HTMLElement | null;
    const link = cell?.querySelector<HTMLElement>("a[href]");
    if (link) return link.innerText.trim();
    return (cell?.innerText ?? "").split("\n").map((line) => line.trim()).find(Boolean) ?? "";
  }));
}

test("lists a failed check in the queue with Open check, Coverage first and the queue next on Home", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const headings = page.getByRole("main").getByRole("heading", { level: 2 });
  await expect(headings.nth(0)).toHaveText("Coverage");
  await expect(headings.nth(1)).toHaveText("Needs attention");
  const row = queue(page).getByRole("row").filter({ hasText: checks[0]!.title });
  await expect(row.getByRole("link", { name: checks[0]!.title, exact: true })).toHaveAttribute("href", `/evidence?check=${checks[0]!.id}`);
  await expect(row.getByText("Failed", { exact: true })).toBeVisible();
  await expect(row.getByText("checked 3 Dec 2026")).toBeVisible();

  const reviews = queue(page).getByRole("row").filter({ hasText: "Review 3 controls" });
  await expect(reviews.getByRole("link", { name: "Review 3 controls", exact: true }))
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
  await expect(results.getByRole("link", { name: "Failed: 1 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=failed");
  await expect(results.getByRole("link", { name: "Insufficient evidence: 0 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=insufficient_evidence");
  await expect(results.getByRole("link", { name: "Passed: 2 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=passed");
  const frameworks = coverage.getByLabel("Active frameworks");
  const soc2Row = frameworks.getByRole("listitem");
  await expect(soc2Row.locator(".oc-mark-name")).toHaveText("SOC 2 Security");
  const link = frameworks.getByRole("link", { name: "SOC 2 Security readiness: 20% ready · 12 of 60 requirements met", exact: true });
  await expect(soc2Row).toContainText("Ready 20% · 12 of 60");
  await expect(link).toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  // A percentage appears only as a framework's readiness, and always beside its count.
  await expect(coverage.getByText("%")).toHaveCount(1);
});

test("Home, the frameworks list and the framework page show the same readiness figure", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.route("**/api/framework-packs/shipped/aicpa-soc2-security/2017/requirements", (route) => route.fulfill({
    json: { access: operator, pack: soc2, counts: { noControl: 0, mapped: 0 }, requirements: [], unmappedCitations: [] },
  }));
  await page.route("**/api/framework-packs/shipped/aicpa-soc2-security/2017/readiness", (route) => route.fulfill({
    json: { access: operator, pack: soc2, readiness: { ...emptyReadiness(), figure: soc2.readiness }, ...TODAY_READING },
  }));
  await page.goto("/");
  const onHome = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Active frameworks").getByRole("listitem");
  await expect(onHome).toContainText(/Ready \d+%/);
  const [, percent, count] = /Ready (\d+%) · (\d+ of \d+)$/.exec((await onHome.innerText()).trim()) ?? [];
  expect([percent, count]).toEqual([`${soc2.readiness!.percent}%`, `${soc2.readiness!.met} of ${soc2.readiness!.applicable}`]);

  await page.goto("/frameworks");
  const listed = page.getByRole("row").filter({ hasText: "SOC 2 Security" });
  await expect(listed).toContainText(percent!);
  await expect(listed).toContainText(count!);

  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  const figure = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(figure).toContainText(percent!);
  await expect(figure).toContainText(count!);
});

test("shows the page's one failure banner when framework counts cannot be read, and reads them again on Retry", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, packs: [soc2] } })));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const failure = page.getByRole("alert").filter({ hasText: /framework counts/ });
  await expect(failure).toBeVisible({ timeout: 15_000 });
  // The banner belongs to the page; the section that has nothing to show says so in place.
  await expect(coverage.getByRole("alert")).toHaveCount(0);
  await expect(coverage.getByText("Framework counts not available")).toBeVisible();
  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: "SOC 2 Security readiness: 20% ready · 12 of 60 requirements met", exact: true })).toBeVisible();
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
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  expect(reads).not.toContain("/api/framework-packs");
});

test("gives each row a clickable title link with no redundant row menus or buttons", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const rows = queue(page).getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(rows).toHaveCount(3);
  for (let index = 0; index < 3; index += 1) {
    await expect(rows.nth(index).locator("a, button")).toHaveCount(1);
  }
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

test("keeps the section an old Overview link named", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/overview");
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

  await page.goto("/overview#overdue-evidence-heading");
  await expect(page).toHaveURL("/#overdue-evidence-heading");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
});

const answeredRequest = {
  id: "301", controlId: "701", controlRevision: 1, controlTitle: overdueRequest.controlTitle, prompt: overdueRequest.prompt,
  assigneeMemberId: operator.memberId, assigneeActive: true, assignee: person(operator.memberId, "Priya Shah"),
  dueOn: "2026-11-28", requestedAt: "2026-11-20T09:00:00Z", requestedByMemberId: operator.memberId,
  requestedBy: person(operator.memberId, "Priya Shah"), status: "open", overdue: true, submission: null, history: [], reassignments: [],
};

/** Routes what answering request 301 from the queue reads and writes. `onAnswered` runs when the answer is recorded. */
async function routeAnswer(page: Page, onAnswered: () => void) {
  await page.route(/\/api\/controls\/701\/evidence-requests\/301$/, (route) => route.fulfill({ json: { access: operator, request: answeredRequest } }));
  await page.route(/\/api\/controls\/701\/evidence-requests\/301\/documents\?/, (route) =>
    route.fulfill({ status: 201, json: { document: { id: "81" }, version: { version: 1 } } }));
  const recordedAt = "2026-12-03T09:40:00Z";
  const receipt = {
    attempt: 1, submittedAt: recordedAt, submittedByMemberId: operator.memberId, submittedBy: answeredRequest.assignee, manualEvidenceId: null,
    evidence: { controlRevision: 1, title: "Approved change record", documentReference: "document-81-version-1",
      documentDigest: `sha256:${"d".repeat(64)}`, evidenceOn: "2026-11-27", coversFrom: null, coversTo: null, validUntil: null, recordedAt },
    document: { documentId: "81", version: 1, digest: `sha256:${"d".repeat(64)}`, fileName: "change-record.pdf",
      contentType: "application/pdf", sizeBytes: 15 },
  };
  await page.route("**/api/controls/701/evidence-requests/301/submit", (route) => {
    onAnswered();
    return route.fulfill({ status: 201, json: { access: operator, request: { ...answeredRequest, status: "submitted", overdue: false, submission: receipt } } });
  });
}

/** Answers the overdue request from the queue's own row, through its peek and submission drawer. */
async function answerFromQueue(page: Page) {
  await queue(page).getByRole("row").filter({ hasText: overdueRequest.prompt })
    .getByRole("link", { name: overdueRequest.prompt, exact: true }).click();
  const peek = page.getByRole("dialog", { name: overdueRequest.prompt });
  await peek.getByRole("button", { name: "Upload evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await drawer.locator('input[type="file"]').setInputFiles({ name: "change-record.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 record") });
  await drawer.getByLabel("Evidence title").fill("Approved change record");
  await drawer.getByLabel("Evidence date").fill("2026-11-27");
  await drawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
}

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
  await routeAnswer(page, () => { answered = true; });
  await page.goto("/");
  const overdue = page.getByRole("region", { name: "Overdue evidence requests", exact: true });
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();

  await answerFromQueue(page);
  await expect(queue(page).getByRole("row").filter({ hasText: overdueRequest.prompt })).toHaveCount(0);
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toHaveCount(0);
  await expect(overdue.getByText("Nothing overdue is assigned to you", { exact: true })).toBeVisible();
});

test("keeps the overdue requests when their refresh fails, and Retry reads the first page again", async ({ page }) => {
  await routeWorkspace(page, operator);
  let answered = false;
  let refresh: "listed" | "failing" | "recovered" = "listed";
  const second = { ...overdueRequest, id: "302", prompt: "Upload the vendor attestation" };
  const reads: URLSearchParams[] = [];
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: answered ? { ...myWork, groups: { ...myWork.groups, overdue: emptyGroup } } : myWork,
  }));
  // The first page holds one of two requests; once 301 is answered, 302 is the one that is left.
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => {
    reads.push(new URL(route.request().url()).searchParams);
    if (refresh === "failing") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({
      json: refresh === "listed"
        ? { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 2, requests: [overdueRequest], nextAfter: { dueOn: overdueRequest.dueOn, id: overdueRequest.id, controlId: overdueRequest.controlId } }
        : { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 1, requests: [second], nextAfter: null },
    });
  });
  await routeAnswer(page, () => { answered = true; });
  await page.goto("/");
  const overdue = page.getByRole("region", { name: "Overdue evidence requests", exact: true });
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();

  refresh = "failing";
  await answerFromQueue(page);
  // The failed refresh is a refresh, not a failed "Load more": the list stays, the page says so once,
  // and the section's heading row says when its list was loaded.
  const stale = page.getByRole("status").filter({ hasText: /overdue evidence requests could not be refreshed/ });
  await expect(stale).toBeVisible();
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();
  await expect(overdue.getByRole("alert")).toHaveCount(0);
  await expect(overdue.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(overdue.locator(".oc-region-title-row")).toContainText(/Loaded .*20\d\d/);
  await expect(stale).not.toContainText(/20\d\d/);
  await expect(overdue.getByRole("button", { name: "Load more overdue requests" })).toHaveCount(0);

  refresh = "recovered";
  const readsBefore = reads.length;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(overdue.getByRole("link", { name: second.prompt })).toBeVisible();
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toHaveCount(0);
  await expect(stale).toHaveCount(0);
  // Retry reads the first page again; it neither asks for the page after 301 nor adds to the list it holds.
  const retried = reads.slice(readsBefore);
  expect(retried).toHaveLength(1);
  expect(retried[0]!.has("afterId")).toBe(false);
});

test("sends a reviewer opening the home path to My work, without operator Home", async ({ page }) => {
  await routeWorkspace(page, reviewer);
  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "My work", exact: true }) });
  await expect(header).toBeVisible();
  await expect(queue(page)).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Coverage", exact: true })).toHaveCount(0);
});

test("shows the Overview header description and empty state in public demo when no checks are recorded", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      total: 0,
      passed: 0,
      failed: 0,
      insufficientEvidence: 0,
      tenantCount: 0,
      repositoryCount: 0,
      latestCheckedAt: null,
      recentChecks: [],
    } satisfies Overview,
  }));
  await page.goto("/");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1, name: "Overview", exact: true }) });
  await expect(header).toBeVisible();
  await expect(page.getByRole("heading", { level: 2, name: "No checks yet", exact: true })).toBeVisible();
  await expect(queue(page)).toHaveCount(0);
});

/** A tab coming back to the foreground, as the browser announces it: the queue and the framework counts read again. */
async function returnToTab(page: Page) {
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
  });
}

test("keeps the whole Home when framework counts are not offered in this scope", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname === "/api/session" || pathname === "/api/framework-packs") reads.push(pathname);
  });
  await page.route("**/api/framework-packs", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByLabel("Check results")).toBeVisible();
  await expect(queue(page).getByRole("row").filter({ hasText: checks[0]!.title })).toBeVisible();
  await expect.poll(() => reads.filter((path) => path === "/api/framework-packs").length).toBe(1);
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  // Only the framework counts are withdrawn: no refresh warning over the rest of the page, no failure banner.
  await expect(page.getByRole("region", { name: "Workspace refresh status" })).toHaveCount(0);
  await expect(coverage.getByLabel("Active frameworks")).toHaveCount(0);
  await expect(coverage.getByRole("alert")).toHaveCount(0);
  expect(reads.filter((path) => path === "/api/session")).toHaveLength(1);
  expect(reads.filter((path) => path === "/api/framework-packs")).toHaveLength(1);
});

test("reads the session once when the framework counts answer is not a list of packs", async ({ page }) => {
  await page.clock.install();
  await routeWorkspace(page, operator);
  const reads: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname === "/api/session" || pathname === "/api/framework-packs") reads.push(pathname);
  });
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: "none" } }));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByLabel("Check results")).toBeVisible();
  await expect.poll(() => reads.filter((path) => path === "/api/framework-packs").length).toBeGreaterThan(0);
  // A loop that discards the session would read it, and the counts, again within a moment.
  await page.clock.fastForward(500);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  expect(reads.filter((path) => path === "/api/session")).toHaveLength(1);
  expect(reads.filter((path) => path === "/api/framework-packs")).toHaveLength(1);
  await expect(coverage.getByLabel("Check results")).toBeVisible();
  await expect(page.getByRole("region", { name: "Workspace refresh status" })).toHaveCount(0);
});

test("failed background framework-packs probe does not expire the session or cache null for Home", async ({ page }) => {
  await routeWorkspace(page, operator);
  const gdpr: Pack = {
    ...soc2,
    framework: "eu-gdpr",
    edition: "2016/679",
    name: "GDPR",
  };
  let packReads = 0;
  await page.route("**/api/framework-packs", (route) => {
    packReads += 1;
    if (packReads === 1) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, packs: [soc2, gdpr] } });
  });

  // Cold-load Evidence so WorkspaceShell's background framework-packs query runs and hits 500.
  await page.goto("/evidence");
  await expect(page.getByRole("heading", { level: 1, name: "Evidence", exact: true })).toBeVisible();
  await expect.poll(() => packReads).toBe(1);
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance" })).toHaveCount(0);

  // Navigating to Home within the same session must NOT see a poisoned 60 s null cache: it re-reads and unlocks Privacy.
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await nav.getByRole("link", { name: "Home", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await expect.poll(() => packReads).toBe(2);
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Active frameworks", { exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Privacy", exact: true })).toBeVisible();
});

test("takes the framework counts away when a pack's readiness is not a readiness figure", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.route("**/api/framework-packs", (route) => route.fulfill({
    json: { access: operator, packs: [{ ...soc2, readiness: { percent: 50 } }] },
  }));
  const packsRead = page.waitForResponse("**/api/framework-packs");
  await page.goto("/");
  await packsRead;
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByLabel("Check results")).toBeVisible();
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  // The figure is not half drawn: the counts are withdrawn and the rest of Home stays.
  await expect(coverage.getByLabel("Active frameworks")).toHaveCount(0);
  await expect(coverage.getByText("undefined")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Workspace refresh status" })).toHaveCount(0);
});

test("asks the session again when framework counts are refused with 401", async ({ page }) => {
  for (const [status, heading] of [
    [401, "Sign in to Open Compliance"],
    [403, "View unavailable"],
  ] as const) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeWorkspace(page, operator);
    await page.route("**/api/framework-packs", (route) => route.fulfill({ status, json: { error: "refused" } }));
    await page.goto("/");
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }
});

test("keeps the framework counts under a refresh warning with their load time when a refresh fails", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = false;
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, packs: [soc2] } })));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const link = coverage.getByRole("link", { name: "SOC 2 Security readiness: 20% ready · 12 of 60 requirements met", exact: true });
  await expect(link).toBeVisible();

  fail = true;
  await returnToTab(page);
  // The read is tried again before it counts as failed, so the warning comes after a few seconds.
  const stale = page.getByRole("status").filter({ hasText: /framework counts could not be refreshed/ });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(link).toBeVisible();
  await expect(coverage.getByRole("alert")).toHaveCount(0);
  await expect(coverage.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(coverage.locator(".oc-region-title-row")).toContainText(/Framework counts loaded .*20\d\d/);

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(link).toBeVisible();
});

test("keeps the answer that no framework is active under a refresh warning when a refresh of the counts fails", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = false;
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, packs: [{ ...soc2, active: false }] } })));
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByText("No active framework", { exact: true })).toBeVisible();

  fail = true;
  await returnToTab(page);
  // The answer was a result, so the page says the counts could not be refreshed, not that they could not be loaded.
  const stale = page.getByRole("status").filter({ hasText: /framework counts/ });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("alert").filter({ hasText: /framework counts/ })).toHaveCount(0);
  await expect(coverage.getByText("No active framework", { exact: true })).toBeVisible();

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(coverage.getByText("No active framework", { exact: true })).toBeVisible();
});

test("says nothing is waiting when the operator's queue is empty", async ({ page }) => {
  await routeWorkspace(page, operator);
  const none = { ...myWork, groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup } };
  await page.route("**/api/my-work", (route) => route.fulfill({ json: none }));
  await page.goto("/");
  const needs = queue(page);
  await expect(needs.getByRole("status").getByText("Nothing is waiting for you", { exact: true })).toBeVisible();
  await expect(needs.getByRole("table")).toHaveCount(0);
  await expect(needs.getByRole("alert")).toHaveCount(0);
  await expect(needs.getByRole("link", { name: "View all", exact: true })).toBeVisible();
});

test("shows the shared failure state when the queue cannot be read, and reads it again on Retry", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/my-work", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: myWork })));
  await page.goto("/");
  const failure = page.getByRole("alert").filter({ hasText: /Could not load the queue/ });
  await expect(failure).toBeVisible();
  await expect(queue(page).getByRole("alert")).toHaveCount(0);
  await expect(queue(page).getByText("Not available", { exact: true })).toBeVisible();
  await expect(queue(page).getByRole("table")).toHaveCount(0);

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: checks[0]!.title })).toBeVisible();
});

test("keeps the queue under a refresh warning with its load time when a refresh fails", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = false;
  await page.route("**/api/my-work", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: myWork })));
  await page.goto("/");
  const row = queue(page).getByRole("row").filter({ hasText: checks[0]!.title });
  await expect(row).toBeVisible();

  fail = true;
  await returnToTab(page);
  const stale = page.getByRole("status").filter({ hasText: /queue could not be refreshed/ });
  await expect(stale).toBeVisible();
  await expect(row).toBeVisible();
  await expect(queue(page).getByRole("alert")).toHaveCount(0);
  await expect(queue(page).getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(queue(page).locator(".oc-region-title-row")).toContainText(/Loaded .*20\d\d/);

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(row).toBeVisible();
});

test("shows one banner for the page when several parts cannot be refreshed, names them, and one Retry reads each again", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads = { queue: 0, counts: 0, overdue: 0 };
  let fail = false;
  await page.route("**/api/my-work", (route) => {
    reads.queue += 1;
    return fail ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork });
  });
  await page.route("**/api/framework-packs", (route) => {
    reads.counts += 1;
    return fail ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } });
  });
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => {
    reads.overdue += 1;
    return fail ? route.fulfill({ status: 500, json: { error: "unavailable" } })
      : route.fulfill({ json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 1, requests: [overdueRequest], nextAfter: null } });
  });
  await routeAnswer(page, () => undefined);
  await page.goto("/");
  const overdue = page.getByRole("region", { name: "Overdue evidence requests", exact: true });
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Active frameworks")).toBeVisible();

  fail = true;
  await returnToTab(page);
  const banner = page.getByRole("status").filter({ hasText: /queue and the framework counts could not be refreshed/ });
  await expect(banner).toBeVisible({ timeout: 20_000 });
  // The overdue requests are refreshed after an answer from the queue, which fails too.
  await answerFromQueue(page);
  await expect(page.getByRole("status").filter({ hasText: /queue, the framework counts and the overdue evidence requests could not be refreshed/ })).toBeVisible();
  // One banner and one Retry for the page, none inside a section, and no time in the banner: each heading row has its own.
  await expect(page.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(1);
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts|overdue evidence requests/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  for (const name of ["Needs attention", "Coverage", "Overdue evidence requests"]) {
    const region = page.getByRole("region", { name, exact: true });
    await expect(region.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
    await expect(region.locator(".oc-region-title-row")).toContainText(/loaded .*20\d\d/i);
  }

  fail = false;
  const before = { ...reads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(banner).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(overdue.getByRole("link", { name: overdueRequest.prompt })).toBeVisible();
  // Each part that failed is read once more, and no other.
  expect({ queue: reads.queue - before.queue, counts: reads.counts - before.counts, overdue: reads.overdue - before.overdue })
    .toEqual({ queue: 1, counts: 1, overdue: 1 });
});

test("shows one error banner for the page when its parts cannot be read, says Not available in each section, and one Retry reads them again", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/my-work", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork })));
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } })));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 1, requests: [overdueRequest], nextAfter: null } })));
  await page.goto("/");
  const failure = page.getByRole("alert").filter({ hasText: /Could not load the queue, the framework counts and the overdue evidence requests/ });
  await expect(failure).toBeVisible({ timeout: 20_000 });
  // The three parts share one banner and one Retry; none of them draws its own.
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts|overdue evidence requests/ })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  for (const name of ["Needs attention", "Coverage", "Overdue evidence requests"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByRole("alert")).toHaveCount(0);
  }
  for (const name of ["Needs attention", "Overdue evidence requests"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByText("Not available", { exact: true })).toBeVisible();
  }
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByText("Framework counts not available")).toBeVisible();

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: checks[0]!.title })).toBeVisible();
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Active frameworks")).toBeVisible();
  await expect(page.getByRole("region", { name: "Overdue evidence requests", exact: true }).getByRole("link", { name: overdueRequest.prompt })).toBeVisible();
});

test("shows the error banner, naming every failed part, when one part has nothing to show and another still shows an earlier result", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads = { queue: 0, counts: 0, overdue: 0 };
  let failQueue = false;
  let failCounts = true;
  await page.route("**/api/my-work", (route) => {
    reads.queue += 1;
    return failQueue ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork });
  });
  await page.route("**/api/framework-packs", (route) => {
    reads.counts += 1;
    return failCounts ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } });
  });
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => {
    reads.overdue += 1;
    return route.fulfill({ json: { access: operator, scope: "mine", asOf: "2026-12-03", totalOverdue: 1, requests: [overdueRequest], nextAfter: null } });
  });
  await routeAnswer(page, () => undefined);
  await page.goto("/");
  const row = queue(page).getByRole("row").filter({ hasText: checks[0]!.title });
  await expect(row).toBeVisible();
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(page.getByRole("alert").filter({ hasText: /framework counts/ })).toBeVisible({ timeout: 20_000 });

  // The queue is read again after an answer from its own row and fails, while the counts still have nothing to show:
  // one error banner names both. (Returning to the tab would read the counts again too, and the banner would change under the test.)
  failQueue = true;
  await answerFromQueue(page);
  const banner = page.getByRole("alert").filter({ hasText: /framework counts/ }).filter({ hasText: /queue/ });
  await expect(banner).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts/ })).toHaveCount(1);
  // It is the error form for the whole page, so no warning is left beside it, and one Retry serves both parts.
  await expect(page.getByRole("status").filter({ hasText: /queue|framework counts/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  // Each section says what it holds in its own place: the queue its earlier rows and their time, the counts that they are not available.
  for (const name of ["Needs attention", "Coverage"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByRole("alert")).toHaveCount(0);
  }
  await expect(row).toBeVisible();
  await expect(queue(page).getByText("Not available", { exact: true })).toHaveCount(0);
  await expect(queue(page).locator(".oc-region-title-row")).toContainText(/Loaded .*20\d\d/);
  await expect(coverage.getByText(/not available/i)).toBeVisible();
  await expect(coverage.locator(".oc-region-title-row")).not.toContainText(/loaded/i);

  failQueue = false;
  failCounts = false;
  const before = { ...reads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts/ })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: /queue|framework counts/ })).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: "SOC 2 Security readiness: 20% ready · 12 of 60 requirements met", exact: true })).toBeVisible();
  await expect(row).toBeVisible();
  // Each part that failed is read once more, and no other.
  expect({ queue: reads.queue - before.queue, counts: reads.counts - before.counts, overdue: reads.overdue - before.overdue })
    .toEqual({ queue: 1, counts: 1, overdue: 0 });
});

test("lists a risk acceptance waiting on the approver and an accepted risk past its review date in Needs attention, each opening the risk register", async ({ page }) => {
  await routeWorkspace(page, operator);
  const decision = item({
    kind: "risk_acceptance_decision", primaryAction: "decide_risk_acceptance", id: "31", parentId: "6", revision: 4,
    title: "Shared cloud console logging gap", waitingSince: "2026-12-01",
  });
  const review = item({
    kind: "risk_acceptance_review", primaryAction: "review_risk_acceptance", id: "29", parentId: "5", revision: 2,
    title: "Legacy settlement batch cannot be signed", dueOn: "2026-11-30",
  });
  await page.route("**/api/my-work", (route) => route.fulfill({ json: {
    ...myWork, access: operator, asked: [...myWork.asked, "risk_acceptance_decision", "risk_acceptance_review"],
    groups: {
      ...myWork.groups,
      overdue: group([...myWork.groups.overdue.items, review]),
      waiting: group([...myWork.groups.waiting.items, decision]),
    },
  } }));
  await page.goto("/");

  const row = queue(page).getByRole("row").filter({ hasText: decision.title });
  await expect(row.getByText("Risk acceptance", { exact: true })).toBeVisible();
  await expect(row.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(row.getByRole("link", { name: decision.title, exact: true })).toHaveAttribute("href", "/risk-register?risk=31&tab=acceptance");
  const due = queue(page).getByRole("row").filter({ hasText: review.title });
  await expect(due.getByText("Risk acceptance review", { exact: true })).toBeVisible();
  await expect(due).toContainText(/Overdue/);
  await expect(due.locator(`time[datetime="${review.dueOn}"]`)).toHaveCount(1);
  await expect(due.getByRole("link", { name: review.title, exact: true })).toHaveAttribute("href", "/risk-register?risk=29&tab=acceptance");
  await expect(queue(page).getByText(/^5 open/)).toBeVisible();
});

test("a fix waiting for verification opens its task in place from Home, and verifying it reads the queue again", async ({ page }) => {
  await routeWorkspace(page, operator);
  const waiting = item({ kind: "remediation_task", primaryAction: "verify_fix", id: "56", checkId: "chk-failed-101", title: "Rotate the deploy key" });
  let verified = false;
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: { ...myWork, groups: { ...myWork.groups, noDate: group(verified ? [] : [waiting]) } },
  }));
  const assignee = person("tomas-reyes", "Tomás Reyes");
  const fixed = {
    id: waiting.id, title: waiting.title, sourceKind: "review_disposition", status: "fixed", checkId: waiting.checkId, owner: assignee,
    dueOn: null, fixDocument: { id: "81", version: 1, title: "Deploy key rotation record" },
    fixedAt: new Date(Date.now() - 60 * 60 * 1000).toISOString(), fixedBy: assignee, checkDetail: null,
  };
  await page.route(/\/api\/remediations\/56(?:\?|$)/, (route) => route.fulfill({ json: fixed }));
  const verifications: unknown[] = [];
  await page.route("**/api/remediations/56/verify", (route) => {
    verifications.push(route.request().postDataJSON());
    verified = true;
    return route.fulfill({ json: { ...fixed, status: "verified", verifiedAt: new Date().toISOString(), verifiedBy: person(operator.memberId, "Example operator") } });
  });

  await page.goto("/");
  await queue(page).getByRole("row").filter({ hasText: waiting.title }).getByRole("link", { name: waiting.title, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: waiting.title });
  await expect(drawer.getByText(assignee.displayName, { exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: waiting.title })).toHaveCount(0);
  expect(verifications).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("lists overdue policy acknowledgements and renewals due on Home with direct links to the filtered tab", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.route(/\/api\/workspace\/readiness\/needs-attention(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      asOf: "2026-12-03T09:30:00Z",
      limitPerGroup: 10,
      groups: {
        overduePolicyAcknowledgements: {
          total: 1,
          partial: false,
          rows: [{
            id: "49",
            label: "Acceptable use policy",
            recordKind: "policy_acknowledgement",
            revision: 2,
            since: "2026-11-25",
            ownerMemberId: operator.memberId,
            ownerActive: true,
            owner: person(operator.memberId, "Priya Shah"),
            checkId: null,
            evidenceRevisionDigest: null,
            scopeEntries: [],
          }],
        },
        policyAcknowledgementRenewalsDue: {
          total: 1,
          partial: false,
          rows: [{
            id: "12",
            label: "Information security policy",
            recordKind: "policy_acknowledgement",
            revision: 1,
            since: "2026-12-01",
            ownerMemberId: operator.memberId,
            ownerActive: true,
            owner: person(operator.memberId, "Priya Shah"),
            checkId: null,
            evidenceRevisionDigest: null,
            scopeEntries: [],
          }],
        },
      },
    },
  }));
  await page.goto("/");

  const section = page.getByRole("region", { name: "Overdue policy acknowledgements", exact: true });
  await expect(section).toBeVisible();
  await expect(section.getByRole("link", { name: "Acceptable use policy", exact: true }))
    .toHaveAttribute("href", "/policies?policy=49&tab=acknowledgements&status=overdue");
  await expect(section.getByRole("link", { name: "Information security policy", exact: true }))
    .toHaveAttribute("href", "/policies?policy=12&tab=acknowledgements");
});

test("offers View all to Policies only when the overdue policy list is cut off by the API", async ({ page }) => {
  const policyRows = (count: number) => Array.from({ length: count }, (_, index) => ({
    id: String(100 + index),
    label: `Policy ${index + 1}`,
    recordKind: "policy_acknowledgement",
    revision: 1,
    since: "2026-11-25",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: person(operator.memberId, "Priya Shah"),
    checkId: null,
    evidenceRevisionDigest: null,
    scopeEntries: [],
  }));
  let partial = true;
  await routeWorkspace(page, operator);
  await page.route(/\/api\/workspace\/readiness\/needs-attention(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      asOf: "2026-12-03T09:30:00Z",
      limitPerGroup: 2,
      groups: {
        overduePolicyAcknowledgements: { total: partial ? 3 : 2, partial, rows: policyRows(2) },
        policyAcknowledgementRenewalsDue: { total: 0, partial: false, rows: [] },
      },
    },
  }));
  await page.goto("/");

  const section = page.getByRole("region", { name: "Overdue policy acknowledgements", exact: true });
  await expect(section.getByRole("listitem")).toHaveCount(2);
  await expect(section.getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/policies");

  partial = false;
  await page.reload();
  await expect(section.getByRole("listitem")).toHaveCount(2);
  await expect(section.getByRole("link", { name: "View all", exact: true })).toHaveCount(0);
});

test("omits setup work items from Needs attention for program management while keeping them for members without the setup checklist", async ({ page }) => {
  const complianceManager: WorkspaceAccess = {
    ...operator,
    memberId: "priya-manager",
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
    ],
  };
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const adminAndOwner: WorkspaceAccess = {
    ...operator,
    memberId: "alex-admin-owner",
    presets: ["administrator", "control_owner"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "own_controls" },
    ],
  };

  const setupStep = item({ kind: "setup_step", primaryAction: "complete_setup", id: "frameworks_active", title: "Activate a framework" });
  const setupPolicy = item({ kind: "setup_policy", primaryAction: "publish_policy", id: "14", title: "Information security policy" });
  const setupEvidence = item({
    kind: "setup_evidence",
    primaryAction: "collect_evidence",
    id: "41",
    parentId: "701",
    title: "Quarterly access review log",
  });
  const connectorStep = item({
    kind: "setup_step",
    primaryAction: "complete_setup",
    id: "connectors_working",
    parentId: "none",
    title: "Connect a source",
  });
  const failedCheck = myWork.groups.waiting.items[0]!;

  // 1. Program management sees only non-setup items in Needs attention with an honest total.
  await routeWorkspace(page, complianceManager);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      access: complianceManager,
      asked: [...myWork.asked, "setup_step", "setup_policy", "setup_evidence"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: group([failedCheck]),
        noDate: group([setupStep, setupPolicy, setupEvidence]),
      },
    },
  }));
  await page.goto("/");
  await expect(queue(page).getByText(/^1 open · most urgent first/)).toBeVisible();
  await expect(queue(page).getByRole("row").filter({ hasText: failedCheck.title })).toBeVisible();
  await expect(queue(page).getByRole("row").filter({ hasText: setupStep.title })).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: setupPolicy.title })).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: setupEvidence.title })).toHaveCount(0);

  // 2. When only setup rows are returned for program management, Needs attention shows its empty state.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, complianceManager);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      access: complianceManager,
      asked: [...myWork.asked, "setup_step", "setup_policy", "setup_evidence"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: group([setupStep, setupPolicy, setupEvidence]),
      },
    },
  }));
  await page.goto("/");
  await expect(queue(page).getByText("Nothing is waiting for you")).toBeVisible();
  await expect(queue(page).getByRole("row")).toHaveCount(0);

  // 3. A control owner without program management sees setup_evidence directly in Needs attention.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, controlOwner);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      access: controlOwner,
      asked: ["control_review", "evidence_request", "remediation_task", "setup_evidence"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: group([setupEvidence]),
      },
    },
  }));
  await page.goto("/");
  await expect(queue(page).getByText(/^1 open · most urgent first/)).toBeVisible();
  const evidenceRow = queue(page).getByRole("row").filter({ hasText: setupEvidence.title });
  await expect(evidenceRow.getByRole("link", { name: setupEvidence.title, exact: true }))
    .toHaveAttribute("href", "/controls/701?tab=evidence");

  // 4. An administrator + control owner without program management sees connectors_working on Home.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, adminAndOwner);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      access: adminAndOwner,
      asked: ["connector_attention", "setup_step", "setup_evidence"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: group([connectorStep]),
      },
    },
  }));
  await page.goto("/");
  await expect(queue(page).getByText(/^1 open · most urgent first/)).toBeVisible();
  const connectorRow = queue(page).getByRole("row").filter({ hasText: connectorStep.title });
  await expect(connectorRow.getByRole("link", { name: connectorStep.title, exact: true }))
    .toHaveAttribute("href", "/connectors");
});

test("opens the peek of an open item that the Home preview does not list, instead of saying it left the queue", async ({ page }) => {
  const unlisted = checks[0]!;
  const listed = Array.from({ length: 5 }, (_, index) => item({
    kind: "control_review",
    primaryAction: "review_control",
    id: String(710 + index),
    revision: 1,
    title: `Quarterly access review ${index + 1}`,
    dueOn: `2026-11-0${index + 1}`,
  }));
  await routeWorkspace(page, operator);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      groups: {
        ...myWork.groups,
        overdue: group(listed),
        upcoming: emptyGroup,
        waiting: group([item({
          kind: "failed_check",
          primaryAction: "open_check",
          id: unlisted.id,
          checkId: unlisted.id,
          title: unlisted.title,
          detail: unlisted.repository,
          waitingSince: "2026-12-03",
        })]),
      },
    },
  }));
  await page.route(`**/api/checks/${unlisted.id}`, (route) => route.fulfill({ json: { access: operator, check: unlisted } }));
  await page.goto(`/?peek=failed_check:${unlisted.id}`);

  await expect(queue(page).getByText("Showing 5 of 6 open · most urgent first", { exact: true })).toBeVisible();
  await expect(queue(page).getByRole("link", { name: unlisted.title, exact: true })).toHaveCount(0);
  const peek = page.getByRole("dialog", { name: unlisted.title });
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute("href", `/evidence?check=${unlisted.id}`);
  await expect(page.getByText("This item is no longer in your queue.")).toHaveCount(0);
});

test("does not claim a false total in Needs attention when program management has a full noDate page with more items beyond it", async ({ page }) => {
  const complianceManager: WorkspaceAccess = {
    ...operator,
    memberId: "priya-manager",
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
    ],
  };
  const thirtyOwners: WorkItem[] = Array.from({ length: 30 }, (_, index) => item({
    kind: "control_owner",
    primaryAction: "assign_owner",
    id: String(index + 1),
    revision: 1,
    title: `Unowned control ${index + 1}`,
  }));

  await routeWorkspace(page, complianceManager);
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      ...myWork,
      access: complianceManager,
      asked: [...myWork.asked, "setup_step", "setup_policy", "setup_evidence"],
      groups: {
        overdue: emptyGroup,
        dueSoon: emptyGroup,
        upcoming: emptyGroup,
        waiting: emptyGroup,
        noDate: { total: 35, items: thirtyOwners, nextCursor: "-|control_owner|30" },
      },
    },
  }));
  await page.goto("/");

  await expect(queue(page).getByText("Showing 5 open · most urgent first", { exact: true })).toBeVisible();
  await expect(queue(page).getByText(/of 35/)).toHaveCount(0);
  await expect(queue(page).getByRole("row").filter({ hasText: "Unowned control 1" }).first()).toBeVisible();
  await expect(queue(page).getByRole("row").filter({ hasText: "Unowned control 5" })).toBeVisible();
});
