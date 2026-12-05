import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { expectMarked, setAppearance } from "./support/marks";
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
  framework: "soc2",
  edition: "2017",
  name: "SOC 2",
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
  await expect(queue(page).getByText("3 open · oldest first")).toBeVisible();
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

test("lists the same work as the first page of My work, from one read of the same queue", { tag: "@matrix" }, async ({ page }) => {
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
  expect(onHome).toEqual(["Upload the approved change record", "Review 3 controls", checks[0]!.title]);
});

for (const mode of ["light", "dark"] as const) {
  test(`marks each active framework with its monogram before its name in ${mode} mode`, async ({ page }) => {
    await routeWorkspace(page, operator);
    const shipped = { ...soc2, framework: "aicpa-soc2-security", name: "SOC 2 Security (Common Criteria)" };
    await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [shipped] } }));
    await setAppearance(page, mode);
    await page.goto("/");
    const frameworks = page.getByRole("region", { name: "Coverage", exact: true }).getByLabel("Active frameworks");
    await expectMarked(frameworks.getByText(shipped.name, { exact: true }), "monogram");
  });
}

for (const mode of ["light", "dark"] as const) {
  test(`marks the GitHub remediations heading with GitHub's file in ${mode} mode`, async ({ page }) => {
    await routeWorkspace(page, operator);
    await setAppearance(page, mode);
    await page.goto("/");
    await expectMarked(page.getByRole("heading", { level: 2, name: "GitHub remediations" }), "file", "lg");
  });
}

test("shows every count with its total, linked to its records", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const results = coverage.getByLabel("Check results");
  await expect(results.getByRole("link")).toHaveText(["1 of 3 checks", "0 of 3 checks", "2 of 3 checks"]);
  for (const link of await results.getByRole("link").all()) await expect(link).toHaveAttribute("href", "/evidence");
  const frameworks = coverage.getByLabel("Active frameworks");
  await expect(frameworks.getByRole("listitem")).toHaveText([/^SOC 2\s*·\s*Requirements with a control:\s*12 of 61$/]);
  await expect(frameworks.getByRole("link")).toHaveText(["12 of 61"]);
  await expect(frameworks.getByRole("link")).toHaveAttribute("href", "/frameworks?pack=shipped%2Fsoc2%2F2017");
  for (const link of await coverage.getByRole("link").all()) {
    await expect(link).toHaveText(/^\d+ of \d+( checks?)?$/);
  }
  await expect(coverage.getByText("%")).toHaveCount(0);
});

test("gives each row one action below 640 px and a title link with its action above", { tag: "@matrix" }, async ({ page }) => {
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

test("keeps a reviewer's landing as it was, without the operator queue", async ({ page }) => {
  await routeWorkspace(page, reviewer);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Overview", exact: true })).toBeVisible();
  await expect(queue(page)).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Coverage", exact: true })).toHaveCount(0);
});
