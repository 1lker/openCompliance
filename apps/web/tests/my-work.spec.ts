import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkAction, WorkGroup, WorkItem, WorkKind } from "../src/my-work/transport";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lindqvist", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" };
const participant: WorkspaceAccess = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" };

const emptyGroup: WorkGroup = { total: 0, partial: false, items: [] };

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 1,
    passed: 1,
    failed: 0,
    insufficientEvidence: 0,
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
  policy_acknowledgement: "acknowledge_policy",
  finding: "record_report",
  engagement: "review_audit",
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
    daysLate: null,
    ...overrides,
  };
}

function group(items: WorkItem[], total = items.length): WorkGroup {
  return { total, partial: total > items.length, items };
}

function queue(access: WorkspaceAccess, groups: Partial<MyWork["groups"]> = {}, dueSoonDays: number | null = 7): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00.123456Z",
    dueSoonDays,
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, noDate: emptyGroup, ...groups },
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
      daysLate: 5,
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
    item({
      kind: "exception_decision",
      id: "9",
      checkId: "chk-failed-102",
      evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
      title: "Branch protection exception",
      dueOn: null,
    }),
  ]),
});

async function routeSession(page: Page, access: WorkspaceAccess, myWork: () => Promise<{ status: number; json: unknown }>) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
  await page.route("**/api/checks", (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings*", (route) => route.fulfill({ json: { findings: [], nextAfter: null } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access, assignments: [], nextBefore: null } }));
  await page.route("**/api/my-work*", async (route) => route.fulfill(await myWork()));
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

async function expectNoHorizontalOverflow(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
}

test("shows the member's own work in four groups, most urgent first, with a link to where it is done", async ({ page }) => {
  await routeSession(page, operator, async () => ({ status: 200, json: operatorQueue }));
  await page.goto("/?view=my-work");

  await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
  const headings = page.getByRole("heading", { level: 2 });
  await expect(headings).toHaveText(["Overdue", "Due soon", "Upcoming", "No due date"]);
  await expect(page.getByText("Due within 7 days")).toBeVisible();

  const overdue = page.getByRole("region", { name: "Overdue" });
  const requestRow = overdue.getByRole("row").filter({ hasText: "Production change approval" });
  const requestHref = "/?view=controls&control=701&request=301";
  await expect(requestRow.getByRole("link", { name: "Production change approval" })).toHaveAttribute("href", requestHref);
  await expect(requestRow.getByRole("link", { name: "Upload evidence" })).toHaveAttribute("href", requestHref);
  await expect(requestRow.getByText("Overdue · 5 days late")).toBeVisible();
  await expect(requestRow.getByText("Evidence request")).toBeVisible();
  await expect(requestRow.locator('time[datetime="2026-11-28"]')).toHaveText("28 Nov 2026");
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    await expect(overdue.getByRole("columnheader")).toHaveText(["Item", "Why", "Owner", "Action"]);
    await expect(requestRow.getByRole("cell").nth(2)).toHaveText("You");
  } else {
    await expect(overdue.getByRole("columnheader")).toHaveText(["Item"]);
    await expect(requestRow.getByText("Evidence request · You")).toBeVisible();
  }

  const reviewRow = page.getByRole("region", { name: "Due soon" }).getByRole("row").filter({ hasText: "Access review" });
  await expect(reviewRow.getByRole("link", { name: "Review control" }))
    .toHaveAttribute("href", "/?view=controls&control=702&revision=3");
  await expect(reviewRow.getByText("Review due")).toBeVisible();
  await expect(reviewRow.locator('time[datetime="2026-12-06"]')).toHaveText("6 Dec 2026");

  await expect(page.getByRole("region", { name: "Upcoming" }).getByRole("link", { name: /Quarterly independent/ }))
    .toHaveAttribute("href", "/?view=controls&control=703&revision=1");

  const undated = page.getByRole("region", { name: "No due date" });
  await expect(undated.getByRole("link", { name: /Enable branch protection/ }))
    .toHaveAttribute("href", "/?view=evidence&check=chk-failed-101");
  await expect(undated.getByRole("link", { name: /Branch protection exception/ })).toHaveAttribute(
    "href",
    `/?view=evidence&check=chk-failed-102&revision=sha256%3A${"a".repeat(64)}&exception=9`,
  );

  await expect(page.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
  await expect(page.getByText(/sha256:/)).toHaveCount(0);
  await expect(page.getByText(/chk-failed/)).toHaveCount(0);

  for (const action of await page.getByRole("link", { name: /^(Upload evidence|Review control|Open check|Decide)$/ }).all()) {
    const box = await action.boundingBox();
    expect(box?.height ?? 0).toBeGreaterThanOrEqual(44);
  }
  await expectNoHorizontalOverflow(page);
  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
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
  await expect(page.getByText(/Due within/)).toHaveCount(0);
});

for (const [access, text] of [
  [operator, "Control reviews, evidence requests and remediation tasks assigned to you appear here."],
  [reviewer, "Audit engagements and exception decisions waiting for you appear here."],
  [tester, "Findings assigned to you appear here."],
  [participant, "Policies assigned to you for acknowledgement appear here."],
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
  await expect(page.getByRole("link", { name: /Production change approval/ })).toBeVisible();

  response = { status: 200, json: operatorQueue };
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(stale).toHaveCount(0);
});

test("treats a response for another member as unavailable and shows none of its items", async ({ page }) => {
  const other = queue({ ...operator, memberId: "someone-else" }, operatorQueue.groups);
  await routeSession(page, operator, async () => ({ status: 200, json: other }));
  await page.goto("/?view=my-work");
  await expect(page.getByRole("alert")).toContainText("My work is not available in this workspace");
  await expect(page.getByRole("link", { name: /Production change approval/ })).toHaveCount(0);
});

test("is reachable from the navigation of every role", async ({ page }) => {
  for (const access of [operator, reviewer, tester]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeSession(page, access, async () => ({ status: 200, json: queue(access) }));
    await page.goto(access.role === "operator" ? "/" : "/?view=roadmap");
    const nav = await openNavigation(page);
    const link = nav.getByRole("link", { name: "My work", exact: true });
    await expect(link).toHaveAttribute("href", "/?view=my-work");
    await link.click();
    await expect(page).toHaveURL("/?view=my-work");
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
  const row = page.getByRole("link", { name: /Acceptable use policy/ });
  await expect(row).toHaveAttribute("href", "/?view=assigned-policies");
  await expect(page.getByRole("link", { name: "Program overview" })).toHaveCount(0);

  await page.getByRole("link", { name: "Assigned policies", exact: true }).click();
  await expect(page).toHaveURL("/?view=assigned-policies");
  await expect(page.getByRole("heading", { level: 1, name: "Assigned policies" })).toBeVisible();

  await page.getByRole("link", { name: "My work", exact: true }).click();
  await expect(page).toHaveURL("/?view=my-work");
  await expect(page.getByRole("link", { name: /Acceptable use policy/ })).toBeVisible();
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
  await expect(page.getByRole("link", { name: /FY2026 SOC 2 Type II audit/ })).toHaveAttribute("href", "/?view=engagements&engagement=12");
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
