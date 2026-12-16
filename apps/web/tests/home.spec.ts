import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { activeFramework } from "./support/frameworkCatalogue";
import { emptyReadiness, TODAY_READING } from "./support/readiness";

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
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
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

/** The active frameworks in Home's facts column: the group they sit in. */
function readinessTiles(page: Page) {
  return page.getByRole("region", { name: "Coverage", exact: true }).getByRole("group", { name: "Readiness", exact: true });
}

/** One framework's lines: the block that holds the link it is named by. */
function frameworkTile(page: Page, name: string) {
  return readinessTiles(page).locator(":scope > *").filter({ has: page.getByRole("link", { name, exact: true }) });
}

const SOC2_TILE = "SOC 2 Security readiness: 20% ready · 12 of 60 requirements met";

function queue(page: Page) {
  return page.getByRole("region", { name: "Needs attention", exact: true });
}

/** The queue's work rows that show, one list item each, in every section's list. A folded section's rows do not show. */
function queueRows(page: Page) {
  return queue(page).getByRole("list", { name: "Needs attention", exact: true }).getByRole("listitem");
}

/** The facts column's frameworks block. */
function frameworksBlock(page: Page) {
  return page.getByRole("region", { name: "Coverage", exact: true }).getByRole("region", { name: "Frameworks", exact: true });
}

/** The queue's section triggers in order, each its label and count ("Overdue 1"). */
function sectionTriggers(page: Page) {
  return queue(page).locator("button[aria-expanded]");
}

/** Opens every folded section of the queue. */
async function openSections(page: Page) {
  const folded = queue(page).locator('button[aria-expanded="false"]');
  await expect(sectionTriggers(page).first()).toBeVisible();
  while (await folded.count() > 0) await folded.first().click();
}

/** The queue's list rows in order, by the title link each shows. */
async function listRowTitles(rows: Locator) {
  return rows.evaluateAll((elements) => elements.map((row) => row.querySelector<HTMLElement>("a[href]")?.innerText.trim() ?? ""));
}

test("lists a failed check in the queue first on Home, with Coverage next", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");

  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  const headings = page.getByRole("main").getByRole("heading", { level: 2 });
  await expect(headings.nth(0)).toHaveText("Needs attention");
  await expect(headings.nth(1)).toHaveText("Coverage");
  // The failed check keeps an open section of its own, so it shows without opening anything; later work is folded.
  await expect(sectionTriggers(page)).toHaveText(["Overdue 1", "Failed checks 1", "Later 1"]);
  expect(await sectionTriggers(page).evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-expanded"))))
    .toEqual(["true", "true", "false"]);
  expect(await listRowTitles(queueRows(page))).toEqual([requestPrompt, checks[0]!.title]);
  const row = queueRows(page).filter({ hasText: checks[0]!.title });
  await expect(row.getByRole("link", { name: checks[0]!.title, exact: true })).toHaveAttribute("href", `/evidence?check=${checks[0]!.id}`);
  await expect(row.getByText("Failed", { exact: true })).toBeVisible();
  await expect(row.getByText("checked 3 Dec 2026")).toBeVisible();

  await queue(page).getByRole("button", { name: "Later 1", exact: true }).click();
  const reviews = queueRows(page).filter({ hasText: "Review 3 controls" });
  await expect(reviews.getByRole("link", { name: "Review 3 controls", exact: true }))
    .toHaveAttribute("href", "/controls?owner=example-operator&review=upcoming");
  await expect(queue(page).getByText("Everyone · 3 open", { exact: true })).toBeVisible();
  await expect(queue(page).getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/my-work?scope=everyone");
});

test("keeps a check with insufficient evidence open beside a failed check, and shows both without opening anything", async ({ page }) => {
  await routeWorkspace(page, operator);
  const insufficient = item({
    kind: "insufficient_evidence", primaryAction: "open_check", id: "chk-insufficient-104", checkId: "chk-insufficient-104",
    title: "Approval evidence for release 4.3", detail: "example/payments", waitingSince: "2026-12-02",
  });
  await page.route("**/api/my-work*", (route) => route.fulfill({
    json: { ...myWork, groups: { ...myWork.groups, waiting: group([...myWork.groups.waiting.items, insufficient]) } },
  }));
  await page.goto("/");
  await expect(sectionTriggers(page)).toHaveText(["Overdue 1", "Failed checks 1", "Insufficient evidence 1", "Later 1"]);
  expect(await sectionTriggers(page).evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-expanded"))))
    .toEqual(["true", "true", "true", "false"]);
  expect(await listRowTitles(queueRows(page))).toEqual([requestPrompt, checks[0]!.title, insufficient.title]);
  await expect(queueRows(page).filter({ hasText: insufficient.title }).getByRole("link", { name: insufficient.title, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${insufficient.checkId}`);
});

test("shows no setup card and no all-clear next to a failure", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();

  const main = page.getByRole("main");
  await expect(main.getByText(/Not configured|Scope needed|Not set up|connection unavailable/i)).toHaveCount(0);
  await expect(main.getByText(/Nothing needs attention/i)).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "Recorded GitHub coverage" })).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "GitHub schedule" })).toHaveCount(0);
  await expect(main.getByRole("heading", { name: "Exception readiness" })).toHaveCount(0);
});

test("keeps program issues visible alongside a large overdue backlog and links personal counts to Mine", async ({ page }) => {
  await routeWorkspace(page, operator);
  const overdue = Array.from({ length: 6 }, (_, index) => ({
    ...myWork.groups.overdue.items[0]!, id: String(400 + index), title: `Team request ${index + 1}`,
  }));
  const waiting = [
    item({ kind: "connector_attention", primaryAction: "open_connection", id: "github", title: "GitHub", waitingSince: "2026-11-29" }),
    item({ kind: "review_follow_up", primaryAction: "respond", id: "engagement:4", parentId: "52", title: "Audit sample", waitingSince: "2026-12-01" }),
    myWork.groups.waiting.items[0]!,
    item({ kind: "exception_decision", primaryAction: "decide_exception", id: "77", title: "Production change exception", waitingSince: "2026-12-02" }),
  ];
  const certificate = item({
    kind: "vendor_certificate", primaryAction: "record_vendor_review", id: "76", title: "Example certificate", dueOn: "2026-12-06",
  });
  await page.route("**/api/my-work?scope=everyone", (route) => route.fulfill({ json: {
    ...myWork, scope: "everyone", groups: { ...myWork.groups, overdue: group(overdue), waiting: group(waiting), dueSoon: group([certificate]) },
  } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: {
    ...myWork, scope: "mine", groups: { ...myWork.groups, waiting: { ...myWork.groups.waiting, total: 83, nextCursor: "more" } },
  } }));
  await page.goto("/");
  // The connection, the failed check and the auditor follow-up keep an open section each; the other waiting work is
  // folded. Overdue lists its five rows first, and every later open section still lists one.
  await expect(sectionTriggers(page)).toHaveText(["Overdue 6", "Due soon 1", "Connections 1", "Failed checks 1", "Auditor follow-ups 1", "Waiting 1", "Later 1"]);
  expect(await sectionTriggers(page).evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-expanded"))))
    .toEqual(["true", "true", "true", "true", "true", "false", "false"]);
  await expect(queueRows(page)).toHaveCount(9);
  expect(await listRowTitles(queueRows(page))).toEqual([
    "Team request 1", "Team request 2", "Team request 3", "Team request 4", "Team request 5",
    "Example certificate", "GitHub", checks[0]!.title, "Audit sample",
  ]);
  await expect(queue(page).getByRole("link", { name: "1 more", exact: true })).toHaveAttribute("href", "/my-work?scope=everyone&urgency=overdue");
  await queue(page).getByRole("button", { name: "Waiting 1", exact: true }).click();
  expect(await listRowTitles(queueRows(page))).toContain("Production change exception");
  const yours = queue(page).getByRole("list", { name: "Assigned to you", exact: true });
  await expect(yours.getByRole("link", { name: "Overdue 1" })).toHaveAttribute("href", "/my-work?urgency=overdue");
  await expect(yours.getByRole("listitem").filter({ hasText: "Due soon" })).toContainText("0");
  await expect(yours.getByRole("link", { name: /^Due soon/ })).toHaveCount(0);
  await yours.getByRole("link", { name: "Waiting 83" }).click();
  await expect(page).toHaveURL("/my-work?urgency=waiting");
  await expect(page.getByRole("region", { name: "Waiting for you" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Overdue" })).toHaveCount(0);
});

test("fills the open sections in order: overdue rows first, then what is left of five for due work, and one row of each later section", async ({ page }) => {
  await routeWorkspace(page, operator);
  const overdue = [1, 2].map((number) => ({ ...myWork.groups.overdue.items[0]!, id: String(500 + number), title: `Team request ${number}` }));
  const certificates = [1, 2, 3, 4].map((number) => item({
    kind: "vendor_certificate", primaryAction: "record_vendor_review", id: String(80 + number), title: `Certificate ${number}`, dueOn: "2026-12-06",
  }));
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: {
    ...myWork, groups: { ...myWork.groups, overdue: group(overdue), dueSoon: group(certificates) },
  } }));
  await page.goto("/");
  await expect(sectionTriggers(page)).toHaveText(["Overdue 2", "Due soon 4", "Failed checks 1", "Later 1"]);
  expect(await listRowTitles(queueRows(page))).toEqual([
    "Team request 1", "Team request 2", "Certificate 1", "Certificate 2", "Certificate 3", checks[0]!.title,
  ]);
  await expect(queue(page).getByRole("link", { name: "1 more", exact: true })).toBeVisible();
});

const dueReview = () => item({ kind: "control_review", primaryAction: "review_control", id: "801", revision: 1, title: "Quarterly access review", dueOn: "2026-12-05" });
const dueRequest = () => item({ kind: "evidence_request", primaryAction: "upload_evidence", id: "802", parentId: "702", title: "Audit evidence request", dueOn: "2026-12-05" });
const dueCertificate = () => item({ kind: "vendor_certificate", primaryAction: "record_vendor_review", id: "803", title: "Example certificate", dueOn: "2026-12-06" });

for (const [name, due, kept] of [
  ["a due vendor certificate", [dueReview(), dueRequest(), dueCertificate()], "Example certificate"],
  ["a due evidence request when no certificate is due", [dueReview(), dueRequest()], "Audit evidence request"],
] as const) {
  test(`keeps ${name} listed when overdue work fills the rows`, async ({ page }) => {
    await routeWorkspace(page, operator);
    const overdue = Array.from({ length: 6 }, (_, index) => ({
      ...myWork.groups.overdue.items[0]!, id: String(600 + index), title: `Team request ${index + 1}`,
    }));
    await page.route("**/api/my-work*", (route) => route.fulfill({ json: {
      ...myWork, groups: { ...myWork.groups, overdue: group(overdue), dueSoon: group([...due]) },
    } }));
    await page.goto("/");
    await expect(sectionTriggers(page).filter({ hasText: "Due soon" })).toHaveText(`Due soon ${due.length}`);
    // Overdue takes its five rows; due work still lists the row it keeps, not its first.
    expect(await listRowTitles(queueRows(page))).toEqual([
      "Team request 1", "Team request 2", "Team request 3", "Team request 4", "Team request 5", kept, checks[0]!.title,
    ]);
    await expect(queue(page).locator('a[href*="scope=everyone"][href*="urgency=due_soon"]')).toHaveText(`${due.length - 1} more`);
  });
}

test("links the waiting audit count to the open requests, excluding sent and closed answers", async ({ page }) => {
  await routeWorkspace(page, operator);
  const engagement = {
    ...releasedTeam, workspaceId: operator.workspaceId, id: "eng-1", title: "Annual review",
    periodFrom: "2026-01-01", periodUntil: "2026-12-31", periodState: "in_progress",
    createdByMemberId: operator.memberId, createdAt: "2026-01-01T12:00:00Z",
  };
  await page.route("**/api/audit-engagements?list=open", (route) => route.fulfill({
    json: { access: operator, engagements: [engagement], nextAfter: null },
  }));
  const requests = ["open", "returned", "in_review", "submitted", "accepted", "withdrawn"].map((state, index) => ({
    id: String(index + 1), number: index + 1, title: `Sample ${index}`, detail: "", state,
    controlId: null, controlTitle: null, populationId: null, sampleOrdinal: null, sampleLabel: null,
    auditorDueOn: null, dueState: "none", internalDueOn: index ? null : "2026-01-08",
    internalDueState: index ? "none" : "overdue", owner: null, importKey: null,
    requestedBy: person("reviewer", "Example reviewer"), requestedByRole: "reviewer",
    requestedAt: engagement.createdAt, stateChangedAt: engagement.createdAt, messageCount: 0, sentAnswers: 0,
  }));
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/audit-engagements/eng-1/requests", async (route) => {
    await gate;
    await route.fulfill({ json: { access: operator, requests } });
  });
  const personalCounts = queue(page).getByRole("status", { name: "Loading personal counts" });
  const team = page.waitForResponse("**/api/my-work?scope=everyone");
  const mine = page.waitForResponse("**/api/my-work");
  await page.goto("/");
  try {
    await Promise.all([team, mine]);
    await expect(personalCounts).toBeVisible();
    await expect(queue(page).getByRole("status", { name: "Loading your work" })).toHaveCount(1);
    await expect(queueRows(page).getByRole("link")).toHaveCount(0);
    await expect(queue(page).getByText("Assigned to you", { exact: true })).toHaveCount(0);
  } finally {
    release();
  }
  await expect(queue(page).getByRole("button", { name: "Audit requests 3", exact: true })).toHaveAttribute("aria-expanded", "true");
  await expect(queue(page).getByRole("link", { name: "Annual review", exact: true }))
    .toHaveAttribute("href", "/audits/engagements?engagement=eng-1&section=requests");
  const requestRow = queue(page).getByRole("list", { name: "Audit requests", exact: true }).getByRole("listitem");
  await expect(requestRow).toContainText("3 requests waiting");
  await expect(requestRow).toContainText("1 overdue");
  await expect(queue(page).getByText("Assigned to you", { exact: true })).toBeVisible();
  await expect(personalCounts).toHaveCount(0);

  await page.route("**/api/audit-engagements/eng-1/requests", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.reload();
  await expect(queue(page).getByText("Assigned to you", { exact: true })).toBeVisible();
  await expect(queue(page).getByRole("link", { name: requestPrompt, exact: true })).toBeVisible();
  await expect(queue(page).getByRole("list", { name: "Audit requests" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
});

test("counts every open item when a group holds more than its first page", async ({ page }) => {
  await routeWorkspace(page, operator);
  const more = { ...myWork.groups.overdue, total: 4, nextCursor: "2026-11-28|evidence_request|301" };
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: { ...myWork, groups: { ...myWork.groups, overdue: more } } }));
  await page.goto("/");
  await expect(queue(page).getByRole("button", { name: "Overdue 4", exact: true })).toBeVisible();
  // The overdue request and the failed check, which keeps an open section of its own.
  await expect(queueRows(page)).toHaveCount(2);
  await expect(queue(page).getByRole("link", { name: "3 more", exact: true })).toHaveAttribute("href", "/my-work?scope=everyone&urgency=overdue");
  await expect(queue(page).getByText("Everyone · 6 open", { exact: true })).toBeVisible();
});

test("shows every count with its total, each link named for what it counts", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const results = coverage.getByRole("group", { name: "Check results" });
  await expect(results.getByText(/^\d+ of 3 checks$/)).toHaveText(["1 of 3 checks", "0 of 3 checks", "2 of 3 checks"]);
  await expect(results.getByRole("link", { name: "Failed: 1 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=failed");
  await expect(results.getByRole("link", { name: "Insufficient evidence: 0 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=insufficient_evidence");
  await expect(results.getByRole("link", { name: "Passed: 2 of 3 checks", exact: true }))
    .toHaveAttribute("href", "/evidence?result=passed");
  const tile = frameworkTile(page, SOC2_TILE);
  await expect(tile.locator(".oc-mark-name")).toHaveText("SOC 2 Security");
  await expect(tile).toContainText("20%");
  await expect(tile).toContainText("12 of 60");
  await expect(readinessTiles(page).getByRole("link", { name: SOC2_TILE, exact: true }))
    .toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017");
  // A percentage appears only as a framework's readiness, and always beside its count.
  await expect(coverage.getByText("%")).toHaveCount(1);
});

test("zero readiness counts distinct unmet requirements and opens their gaps", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page, operator);
  const figure = { met: 0, applicable: 2, percent: 0, dueSoon: 0, notMet: 2, notApplicable: 1 };
  const pack = { ...soc2, requirementCount: 3, mappedRequirementCount: 3, readiness: figure };
  const policy = { required: true, state: "no_policy_linked", controls: [], requirements: ["A", "B", "C"] };
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access: operator, packs: [pack] } }));
  await page.route("**/api/framework-packs/**/readiness", (route) => route.fulfill({
    json: { access: operator, pack, ...TODAY_READING, readiness: {
      ...emptyReadiness(), figure,
      requirements: ["A", "B"].map((identifier) => ({ identifier, title: identifier, state: "not_met" })),
      policies: { met: 0, total: 2, missing: ["Access", "Risk"].map((title) => ({ ...policy, title })) },
    } },
  }));
  await page.goto("/");
  const tiles = readinessTiles(page);
  await expect(tiles).toContainText("0 of 2");
  await expect(tiles).toContainText("2 requirements need a policy in force");
  await expect(tiles.getByRole("link", { name: /SOC 2 Security readiness/ }))
    .toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&missing=requirements");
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
  const onHome = frameworkTile(page, SOC2_TILE);
  const shown = (await onHome.innerText()).trim();
  const percent = /\b(\d+%)/.exec(shown)?.[1];
  const count = /\b(\d+ of \d+)\b/.exec(shown)?.[1];
  expect([percent, count]).toEqual([`${soc2.readiness!.percent}%`, `${soc2.readiness!.met} of ${soc2.readiness!.applicable}`]);

  await page.goto("/frameworks");
  // The list shows SOC 2 as one framework, whose figure is its one active category's.
  const listed = activeFramework(page, "SOC 2");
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
  await expect(coverage.getByRole("link", { name: SOC2_TILE, exact: true })).toBeVisible();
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
  await openSections(page);
  const rows = queueRows(page);
  await expect(rows).toHaveCount(3);
  for (let index = 0; index < 3; index += 1) {
    await expect(rows.nth(index).locator("a, button")).toHaveCount(1);
  }
});

test("lines each row's title up with the facts under it, on narrow screens too", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/");
  await openSections(page);
  await expect(queueRows(page)).toHaveCount(3);
  /** Where the text itself starts, not the box around it: a centred title starts right of its box's edge. */
  const textLeft = (target: Locator) => target.evaluate((element) => {
    const range = document.createRange();
    range.selectNodeContents(element);
    return Math.round(range.getBoundingClientRect().left);
  });
  for (const [title, kind] of [
    ["Upload the approved change record", "Evidence request"],
    [checks[0]!.title, "Check"],
    ["Review 3 controls", "Control review"],
  ] as const) {
    const row = queueRows(page).filter({ hasText: title });
    const titleLeft = await textLeft(row.getByRole("link", { name: title, exact: true }));
    const kindLeft = await textLeft(row.getByText(kind, { exact: true }));
    expect(titleLeft, `"${title}" starts where "${kind}" under it starts`).toBe(kindLeft);
  }
});

test("keeps the section an old Overview link named", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.goto("/overview");
  await expect(page).toHaveURL("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

  await page.goto("/overview#home-counts-heading");
  await expect(page).toHaveURL("/#home-counts-heading");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
});

const answeredRequest = {
  id: "301", controlId: "701", controlRevision: 1, controlTitle: "Production change approval", prompt: requestPrompt,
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
  await queueRows(page).filter({ hasText: requestPrompt })
    .getByRole("link", { name: requestPrompt, exact: true }).click();
  const peek = page.getByRole("dialog", { name: requestPrompt });
  await peek.getByRole("button", { name: "Upload evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Submit evidence", exact: true });
  await drawer.locator('input[type="file"]').setInputFiles({ name: "change-record.pdf", mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.7 record") });
  await drawer.getByLabel("Evidence title").fill("Approved change record");
  await drawer.getByLabel("Evidence date").fill("2026-11-27");
  await drawer.getByRole("button", { name: "Submit evidence", exact: true }).click();
  await expect(drawer).toHaveCount(0);
}

test("a request answered from the queue's own row leaves the queue", async ({ page }) => {
  await routeWorkspace(page, operator);
  let answered = false;
  await page.route("**/api/my-work*", (route) => route.fulfill({
    json: answered ? { ...myWork, groups: { ...myWork.groups, overdue: emptyGroup } } : myWork,
  }));
  await routeAnswer(page, () => { answered = true; });
  await page.goto("/");
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toHaveCount(1);

  await answerFromQueue(page);
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toHaveCount(0);
  await expect(sectionTriggers(page)).toHaveText(["Failed checks 1", "Later 1"]);
});

test("opens an overdue request's peek from anywhere on its row", async ({ page }) => {
  await routeWorkspace(page, operator);
  await page.route(/\/api\/controls\/701\/evidence-requests\/301$/, (route) => route.fulfill({ json: { access: operator, request: answeredRequest } }));
  await page.goto("/");

  await queueRows(page).filter({ hasText: requestPrompt }).getByText("Evidence request", { exact: true }).click();
  await expect(page.getByRole("dialog", { name: requestPrompt })).toBeVisible();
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
  // The shell probes privacy records only after the packs request settles. Hold the lazy Home
  // chunk until then so an in-flight request cannot mask a second fetch on mount.
  const shellSettled = page.waitForRequest(/\/api\/data-subject-requests(?:\?|$)/);
  await page.route(/OverviewScreen(?:-[^/]+)?\.(?:js|tsx)(?:\?|$)/, async (route) => {
    await shellSettled;
    await route.continue();
  });
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByLabel("Check results")).toBeVisible();
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();
  await expect.poll(() => reads.filter((path) => path === "/api/framework-packs").length).toBe(1);
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  // Only the framework counts are withdrawn: no refresh warning over the rest of the page, no failure banner.
  await expect(page.getByRole("region", { name: "Workspace refresh status" })).toHaveCount(0);
  await expect(readinessTiles(page)).toHaveCount(0);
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
  await expect(readinessTiles(page)).toBeVisible();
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
  await expect(readinessTiles(page)).toHaveCount(0);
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
  const link = coverage.getByRole("link", { name: SOC2_TILE, exact: true });
  await expect(link).toBeVisible();

  fail = true;
  await returnToTab(page);
  // The read is tried again before it counts as failed, so the warning comes after a few seconds.
  const stale = page.getByRole("status").filter({ hasText: /framework counts could not be refreshed/ });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(link).toBeVisible();
  await expect(coverage.getByRole("alert")).toHaveCount(0);
  await expect(coverage.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(frameworksBlock(page)).toContainText(/Framework counts loaded .*20\d\d/);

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
  await expect(coverage.getByText("No active framework")).toBeVisible();

  fail = true;
  await returnToTab(page);
  // The answer was a result, so the page says the counts could not be refreshed, not that they could not be loaded.
  const stale = page.getByRole("status").filter({ hasText: /framework counts/ });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(page.getByRole("alert").filter({ hasText: /framework counts/ })).toHaveCount(0);
  await expect(coverage.getByText("No active framework")).toBeVisible();

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(coverage.getByText("No active framework")).toBeVisible();
});

test("says nothing is waiting when the operator's queue is empty", async ({ page }) => {
  await routeWorkspace(page, operator);
  const none = { ...myWork, groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup } };
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: none }));
  await page.goto("/");
  const needs = queue(page);
  await expect(needs.getByText("Nothing is waiting for you.", { exact: true })).toBeVisible();
  await expect(queueRows(page)).toHaveCount(0);
  await expect(needs.getByRole("alert")).toHaveCount(0);
  await expect(needs.getByRole("link", { name: "View all", exact: true })).toBeVisible();
});

test("shows the shared failure state when the queue cannot be read, and reads it again on Retry", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/my-work*", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: myWork })));
  await page.goto("/");
  const failure = page.getByRole("alert").filter({ hasText: /Could not load the queue/ });
  await expect(failure).toBeVisible();
  await expect(queue(page).getByRole("alert")).toHaveCount(0);
  await expect(queue(page).getByText("Not available", { exact: true })).toBeVisible();
  await expect(queueRows(page)).toHaveCount(0);

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();
});

test("keeps the queue under a refresh warning with its load time when a refresh fails", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = false;
  await page.route("**/api/my-work*", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } })
    : route.fulfill({ json: myWork })));
  await page.goto("/");
  const row = queueRows(page).filter({ hasText: requestPrompt });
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

/** Answers the activity read with no events, or with a failure while `fail()` says so; counts each read. */
async function routeActivity(page: Page, reads: { activity: number }, fail: () => boolean) {
  await page.route("**/api/workspace/activity*", (route) => {
    reads.activity += 1;
    return fail()
      ? route.fulfill({ status: 500, json: { error: "unavailable" } })
      : route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
  });
}

test("shows one banner for the page when several parts cannot be refreshed, names them, and one Retry reads each again", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads = { queue: 0, counts: 0, activity: 0 };
  let fail = false;
  let failActivity = false;
  await page.route("**/api/my-work?scope=everyone", (route) => {
    reads.queue += 1;
    return fail ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork });
  });
  await page.route("**/api/framework-packs", (route) => {
    reads.counts += 1;
    return fail ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } });
  });
  await routeActivity(page, reads, () => failActivity);
  await page.goto("/");
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();
  await expect(readinessTiles(page)).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toBeVisible();

  fail = true;
  await returnToTab(page);
  const banner = page.getByRole("status").filter({ hasText: /queue and the framework counts could not be refreshed/ });
  await expect(banner).toBeVisible({ timeout: 20_000 });
  // A third part that fails on the next read joins the same banner.
  failActivity = true;
  await returnToTab(page);
  await expect(page.getByRole("status").filter({ hasText: /queue, the framework counts and recent activity could not be refreshed/ })).toBeVisible({ timeout: 20_000 });
  // One banner and one Retry for the page, none inside a section, and no time in the banner: each heading row has its own.
  await expect(page.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(1);
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts|recent activity/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  for (const name of ["Needs attention", "Coverage", "Recent activity"]) {
    const region = page.getByRole("region", { name, exact: true });
    await expect(region.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  }
  for (const heading of [queue(page).locator(".oc-region-title-row"), frameworksBlock(page),
    page.getByRole("region", { name: "Recent activity", exact: true }).locator(".oc-region-title-row")]) {
    await expect(heading).toContainText(/loaded .*20\d\d/i);
  }

  fail = false;
  failActivity = false;
  const before = { ...reads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(banner).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "could not be refreshed" })).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();
  // Each part that failed is read once more, and no other.
  expect({ queue: reads.queue - before.queue, counts: reads.counts - before.counts, activity: reads.activity - before.activity })
    .toEqual({ queue: 1, counts: 1, activity: 1 });
});

test("shows one error banner for the page when its parts cannot be read, says Not available in each section, and one Retry reads them again", async ({ page }) => {
  await routeWorkspace(page, operator);
  let fail = true;
  await page.route("**/api/my-work*", (route) => (fail
    ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork })));
  await page.route("**/api/framework-packs", (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } })));
  await routeActivity(page, { activity: 0 }, () => fail);
  await page.goto("/");
  const failure = page.getByRole("alert").filter({ hasText: /Could not load the queue, the framework counts and recent activity/ });
  await expect(failure).toBeVisible({ timeout: 20_000 });
  // The three parts share one banner and one Retry; none of them draws its own.
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts|recent activity/ })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  for (const name of ["Needs attention", "Coverage", "Recent activity"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByRole("alert")).toHaveCount(0);
  }
  for (const name of ["Needs attention", "Recent activity"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByText("Not available", { exact: true })).toBeVisible();
  }
  await expect(page.getByRole("region", { name: "Coverage", exact: true }).getByText("Framework counts not available")).toBeVisible();

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: requestPrompt })).toBeVisible();
  await expect(readinessTiles(page)).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true }).getByText("No recent activity yet.")).toBeVisible();
});

test("shows the error banner, naming every failed part, when one part has nothing to show and another still shows an earlier result", async ({ page }) => {
  await routeWorkspace(page, operator);
  const reads = { queue: 0, counts: 0, activity: 0 };
  let failQueue = false;
  let failCounts = true;
  await page.route("**/api/my-work?scope=everyone", (route) => {
    reads.queue += 1;
    return failQueue ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fulfill({ json: myWork });
  });
  await page.route("**/api/framework-packs", (route) => {
    reads.counts += 1;
    return failCounts ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, packs: [soc2] } });
  });
  await routeActivity(page, reads, () => false);
  await routeAnswer(page, () => undefined);
  await page.goto("/");
  const row = queueRows(page).filter({ hasText: requestPrompt });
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
  await expect(frameworksBlock(page)).not.toContainText(/loaded/i);

  failQueue = false;
  failCounts = false;
  const before = { ...reads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /the queue|framework counts/ })).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: /queue|framework counts/ })).toHaveCount(0);
  await expect(coverage.getByRole("link", { name: SOC2_TILE, exact: true })).toBeVisible();
  await expect(row).toBeVisible();
  // Each part that failed is read once more, and no other.
  expect({ queue: reads.queue - before.queue, counts: reads.counts - before.counts, activity: reads.activity - before.activity })
    .toEqual({ queue: 1, counts: 1, activity: 0 });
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
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: {
    ...myWork, access: operator, asked: [...myWork.asked, "risk_acceptance_decision", "risk_acceptance_review"],
    groups: {
      ...myWork.groups,
      overdue: group([...myWork.groups.overdue.items, review]),
      waiting: group([...myWork.groups.waiting.items, decision]),
    },
  } }));
  await page.goto("/");
  await openSections(page);

  const row = queueRows(page).filter({ hasText: decision.title });
  await expect(row.getByText("Risk acceptance", { exact: true })).toBeVisible();
  await expect(row.getByText("Waiting since 1 Dec 2026")).toBeVisible();
  await expect(row.getByRole("link", { name: decision.title, exact: true })).toHaveAttribute("href", "/risk-register?risk=31&tab=acceptance");
  const due = queueRows(page).filter({ hasText: review.title });
  await expect(due.getByText("Risk acceptance review", { exact: true })).toBeVisible();
  await expect(due).toContainText(/Overdue/);
  await expect(due.locator(`time[datetime="${review.dueOn}"]`)).toHaveCount(1);
  await expect(due.getByRole("link", { name: review.title, exact: true })).toHaveAttribute("href", "/risk-register?risk=29&tab=acceptance");
  await expect(queue(page).getByText(/\b5 open$/)).toBeVisible();
});

test("a fix waiting for verification opens its task in place from Home, and verifying it reads the queue again", async ({ page }) => {
  await routeWorkspace(page, operator);
  const waiting = item({ kind: "remediation_task", primaryAction: "verify_fix", id: "56", checkId: "chk-failed-101", title: "Rotate the deploy key" });
  let verified = false;
  await page.route("**/api/my-work*", (route) => route.fulfill({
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
  await openSections(page);
  await queueRows(page).filter({ hasText: waiting.title }).getByRole("link", { name: waiting.title, exact: true }).click();
  const drawer = page.getByRole("dialog", { name: waiting.title });
  await expect(drawer.getByText(assignee.displayName, { exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Verify fix", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: waiting.title })).toHaveCount(0);
  expect(verifications).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("lists the owner's overdue policy acknowledgements and renewals due in Needs attention, linked to the policy's acknowledgements", async ({ page }) => {
  await routeWorkspace(page, operator);
  const overdue = item({
    kind: "policy_acknowledgements_overdue", primaryAction: "send_reminders", id: "49", revision: 2,
    title: "Acceptable use policy", detail: "1 overdue", dueOn: "2026-11-25",
  });
  const renewal = item({
    kind: "policy_acknowledgement_renewal", primaryAction: "start_renewal", id: "12", revision: 1,
    title: "Information security policy", dueOn: "2026-12-01",
  });
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: {
    ...myWork,
    asked: [...myWork.asked, "policy_acknowledgements_overdue", "policy_acknowledgement_renewal"],
    groups: { ...myWork.groups, overdue: group([...myWork.groups.overdue.items, overdue, renewal]) },
  } }));
  const attentionReads: string[] = [];
  page.on("request", (request) => {
    if (/\/api\/workspace\/readiness\/needs-attention(?:\?|$)/.test(request.url())) attentionReads.push(request.url());
  });
  await page.goto("/");

  await expect(queueRows(page).filter({ hasText: overdue.title }).getByRole("link", { name: overdue.title, exact: true }))
    .toHaveAttribute("href", "/policies/49?tab=acknowledgements&status=overdue");
  await expect(queueRows(page).filter({ hasText: renewal.title }).getByRole("link", { name: renewal.title, exact: true }))
    .toHaveAttribute("href", "/policies/12?tab=acknowledgements");
  await expect(page.getByRole("main").getByRole("heading", { level: 2 })).not.toContainText(["Overdue policy acknowledgements"]);
  expect(attentionReads).toEqual([]);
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
  await page.route("**/api/my-work*", (route) => route.fulfill({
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
  await expect(queue(page).getByText(/\b1 open$/)).toBeVisible();
  await expect(sectionTriggers(page)).toHaveText(["Failed checks 1"]);
  await expect(queueRows(page).filter({ hasText: failedCheck.title })).toBeVisible();
  await expect(queueRows(page).filter({ hasText: setupStep.title })).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: setupPolicy.title })).toHaveCount(0);
  await expect(queueRows(page).filter({ hasText: setupEvidence.title })).toHaveCount(0);

  // 2. When only setup rows are returned for program management, Needs attention shows its empty state.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, complianceManager);
  await page.route("**/api/my-work*", (route) => route.fulfill({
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
  await expect(queueRows(page)).toHaveCount(0);

  // 3. A control owner without program management sees setup_evidence directly in Needs attention.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, controlOwner);
  const teamReads: string[] = [];
  page.on("request", (request) => {
    const url = new URL(request.url());
    if ((url.pathname === "/api/my-work" && url.searchParams.has("scope")) || url.pathname === "/api/audit-engagements") {
      teamReads.push(url.pathname);
    }
  });
  await page.route("**/api/my-work*", (route) => route.fulfill({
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
  await expect(queue(page).getByText(/\b1 open$/)).toBeVisible();
  expect(teamReads).toEqual([]);
  await expect(queue(page).getByRole("link", { name: "View all" })).toHaveAttribute("href", "/my-work");
  await queue(page).getByRole("button", { name: "Later 1", exact: true }).click();
  const evidenceRow = queueRows(page).filter({ hasText: setupEvidence.title });
  await expect(evidenceRow.getByRole("link", { name: setupEvidence.title, exact: true }))
    .toHaveAttribute("href", "/controls/701?tab=evidence");

  // 4. An administrator + control owner without program management sees connectors_working on Home.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeWorkspace(page, adminAndOwner);
  await page.route("**/api/my-work*", (route) => route.fulfill({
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
  await expect(queue(page).getByText(/\b1 open$/)).toBeVisible();
  await queue(page).getByRole("button", { name: "Later 1", exact: true }).click();
  const connectorRow = queueRows(page).filter({ hasText: connectorStep.title });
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
  await page.route("**/api/my-work*", (route) => route.fulfill({
    json: {
      ...myWork,
      groups: {
        ...myWork.groups,
        overdue: group([...listed, item({
          kind: "failed_check",
          primaryAction: "open_check",
          id: unlisted.id,
          checkId: unlisted.id,
          title: unlisted.title,
          detail: unlisted.repository,
          dueOn: "2026-11-30",
        })]),
        upcoming: emptyGroup,
        waiting: emptyGroup,
      },
    },
  }));
  await page.route(`**/api/checks/${unlisted.id}`, (route) => route.fulfill({ json: { access: operator, check: unlisted } }));
  await page.goto(`/?peek=failed_check:${unlisted.id}`);

  await expect(queue(page).getByRole("button", { name: "Overdue 6", exact: true })).toBeVisible();
  await expect(queueRows(page)).toHaveCount(5);
  await expect(queue(page).getByRole("link", { name: "1 more", exact: true })).toBeVisible();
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
  await page.route("**/api/my-work*", (route) => route.fulfill({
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

  // Later folds and shows no count, since the setup work left out of its total cannot be told apart.
  await expect(sectionTriggers(page)).toHaveText(["Later"]);
  await expect(queue(page).locator(".oc-region-title-row")).not.toContainText(/open/);
  await expect(queue(page).getByText(/35/)).toHaveCount(0);
  await queue(page).getByRole("button", { name: "Later", exact: true }).click();
  await expect(queueRows(page)).toHaveCount(5);
  await expect(queueRows(page).filter({ hasText: "Unowned control 1" }).first()).toBeVisible();
  await expect(queueRows(page).filter({ hasText: "Unowned control 5" })).toBeVisible();
  await expect(queue(page).getByRole("link", { name: "More in My work", exact: true }))
    .toHaveAttribute("href", "/my-work?scope=everyone&urgency=no_date%2Cupcoming");
});

test("Home and My work show the same count of open work, a row of many reviews counting every review", async ({ page }) => {
  await routeWorkspace(page, operator);
  const counted: MyWork = {
    ...myWork,
    groups: {
      overdue: { ...myWork.groups.overdue, records: 1 },
      dueToday: { ...emptyGroup, records: 0 },
      dueSoon: { ...emptyGroup, records: 0 },
      upcoming: { ...myWork.groups.upcoming, records: 3 },
      waiting: { ...myWork.groups.waiting, records: 1 },
      noDate: { ...emptyGroup, records: 0 },
    },
  };
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: { ...counted, access: operator } }));

  await page.goto("/");
  await expect(sectionTriggers(page)).toHaveText(["Overdue 1", "Failed checks 1", "Later 3"]);
  await expect(queue(page).getByText(/\bopen$/)).toHaveText("Everyone · 5 open");

  await page.goto("/my-work");
  await expect(page.getByRole("button", { name: "Overdue 1" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Waiting 1" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Later 3" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Upcoming" }).getByText("3 items", { exact: true })).toBeVisible();
});

test("Home and My work count rows alike when the queue does not report records", async ({ page }) => {
  await routeWorkspace(page, operator);

  await page.goto("/");
  await expect(sectionTriggers(page)).toHaveText(["Overdue 1", "Failed checks 1", "Later 1"]);
  await expect(queue(page).getByText(/\bopen$/)).toHaveText("Everyone · 3 open");

  await page.goto("/my-work");
  await expect(page.getByRole("button", { name: "Overdue 1" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Waiting 1" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Later 1" })).toBeVisible();
});
