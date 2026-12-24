import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { RECENT_PREFIX } from "../src/command-search/recentStorage";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { sessionScopeKey } from "../src/shared/access";
import { routeChecks } from "./support/checkRoutes";

type Pack = components["schemas"]["PackSummary"];

const operator: WorkspaceAccess = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" };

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
    dueToday: emptyGroup,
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

/** A finding's open task, owned by the operator: its panel asks for the document that shows the fix. */
const fixTask = {
  id: "901",
  sourceKind: "external_finding",
  sourceId: null,
  title: "Redirect plain HTTP to HTTPS",
  owner: { id: "example-operator", displayName: "Example operator", active: true },
  status: "open",
  history: [],
};

const requestPrompt = "Upload the approved change record";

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
  await page.route("**/api/overview*", (route) => route.fulfill({ json: overviewFor(access) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks } }));
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: { ...myWork, access } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [soc2] } }));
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

function queue(page: Page) {
  return page.getByRole("region", { name: "Needs attention", exact: true });
}

/** The queue's work rows that show, one list item each: those of the chosen tab. */
function queueRows(page: Page) {
  return queue(page).getByRole("list", { name: "Needs attention", exact: true }).getByRole("listitem");
}

/** The queue's tabs in order, each its label and count ("Overdue 1"). */
function sectionTabs(page: Page) {
  return queue(page).locator("button[aria-pressed]");
}

/** The queue's list rows in order, by the title link each shows. */
async function listRowTitles(rows: Locator) {
  return rows.evaluateAll((elements) => elements.map((row) => row.querySelector<HTMLElement>("a[href]")?.innerText.trim() ?? ""));
}

test("names every kind of open work on Home, the late work first, with Coverage next", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const headings = page.getByRole("main").getByRole("heading", { level: 2 });
  await expect(headings.nth(0)).toHaveText("Needs attention");
  await expect(headings.nth(1)).toHaveText("Coverage");
  // The failed check keeps a tab of its own, so its count shows without opening anything; the late work is chosen.
  await expect(sectionTabs(page)).toHaveText(["Overdue 1", "Failed checks 1", "Later 1"]);
  expect(await sectionTabs(page).evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-pressed"))))
    .toEqual(["true", "false", "false"]);
  expect(await listRowTitles(queueRows(page))).toEqual([requestPrompt]);
  await queue(page).getByRole("button", { name: "Failed checks 1", exact: true }).click();
  const row = queueRows(page).filter({ hasText: checks[0]!.title });
  await expect(row.getByRole("link", { name: checks[0]!.title, exact: true })).toHaveAttribute("href", `/evidence?check=${checks[0]!.id}`);

  await queue(page).getByRole("button", { name: "Later 1", exact: true }).click();
  const reviews = queueRows(page).filter({ hasText: "Review 3 controls" });
  await expect(reviews.getByRole("link", { name: "Review 3 controls", exact: true }))
    .toHaveAttribute("href", "/controls?owner=example-operator&review=upcoming");
  await expect(queue(page).getByRole("link", { name: "All 3 open", exact: true })).toHaveAttribute("href", "/my-work?scope=everyone");

  // Failed checks that fill the first page hide no other waiting work: each kind keeps its tab, its count and its rows.
  const failed = myWork.groups.waiting.items[0]!;
  const page1 = Array.from({ length: 30 }, (_, index) => ({ ...failed, id: `chk-${index}`, checkId: `chk-${index}` }));
  const waiting: WorkGroup = { total: 41, records: 41, items: page1, nextCursor: "2026-12-03|failed_check|chk-29" };
  const connection = item({ kind: "connector_attention", primaryAction: "open_connection", id: "aws", title: "AWS", waitingSince: "2026-12-03" });
  await page.route("**/api/my-work?scope=everyone", (route) => route.fulfill({ json: {
    ...myWork,
    scope: "everyone",
    groups: { ...myWork.groups, waiting },
    waitingKinds: [{ kind: "connector_attention", records: 1 }, { kind: "failed_check", records: 40 }],
    waitingMore: [connection],
  } }));
  await page.reload();
  await expect(sectionTabs(page)).toHaveText(["Overdue 1", "Connections 1", "Failed checks 40", "Later 1"]);
  await queue(page).getByRole("button", { name: "Connections 1", exact: true }).click();
  await expect(queueRows(page)).toHaveCount(1);

  // A notification links straight to a task: My work opens with the task's panel, its fix form included.
  await page.route(`**/api/remediations/${fixTask.id}`, (route) => route.fulfill({ json: fixTask }));
  await page.goto(`/my-work?peek=remediation_task:${fixTask.id}`);
  await expect(page.getByRole("heading", { name: fixTask.title, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Record fix", exact: true })).toBeEnabled();

  // Opening the search window records no view: a test and a finding opened here before are not read by their own routes,
  // nor is the list of tests read unsearched, because both are written into Activity.
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await page.evaluate(
    ([key, ids]) => localStorage.setItem(key, ids),
    [`${RECENT_PREFIX}${JSON.stringify(sessionScopeKey(operator))}`, JSON.stringify([`record:evidence:${checks[0]!.id}`, "record:finding:5", "record:risk:29"])] as const,
  );
  const requested: URL[] = [];
  page.on("request", (request) => requested.push(new URL(request.url())));
  const riskRead = page.waitForRequest("**/api/program/risks/29");
  await page.getByRole("button", { name: /^Search/ }).click();
  await riskRead;
  const recordsView = ({ pathname, searchParams }: URL) => /^\/api\/(checks|external-findings)\//.test(pathname)
    || (pathname === "/api/check-summaries" && !searchParams.has("search"));
  expect(requested.filter(recordsView).map(String)).toEqual([]);
});
