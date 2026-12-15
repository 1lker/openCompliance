import { expect, test, type Locator, type Page } from "@playwright/test";
import {
  check, digest, engagementRecord, mockOperatorWorld, mockReviewerWorld, northwindWorld, priya, reviewerEngagements,
} from "./support/auditTeamMocks";
import { changePolicy, routeContinuity, scopeRegisterEntry, socPack } from "./support/engagementAssurance";
import { continueToEvidence, fillEngagementScope } from "./support/engagementPicker";

async function openScopePicker(drawer: Locator) {
  const trigger = drawer.getByRole("button", { name: "Choose scope entries", exact: true });
  if (await trigger.isVisible()) await trigger.click();
  const table = drawer.getByRole("table", { name: "Scope entries", exact: true });
  await expect(table).toBeVisible();
  return table;
}

async function choose(page: Page, field: RegExp, option: RegExp) {
  await page.getByRole("dialog", { name: "Create audit engagement" }).getByRole("combobox", { name: field }).click();
  await page.getByRole("option", { name: option }).click();
  // A multiple choice keeps its list open; a single choice closes it, and Escape would close the drawer.
  if (await page.getByRole("listbox").isVisible()) await page.keyboard.press("Escape");
}

type ScopePeriod = { inScopeFrom: string; retiredOn: string | null };

/**
 * The register's rule for the days from `from` up to the day before `until`, which its list and its engagement
 * check both apply: an entry is in scope when one of its periods holds one of them. A period holds the days up to its
 * retirement day, so one retired on the day it began holds none.
 */
function holdsADay(periods: readonly ScopePeriod[], from: string, until: string) {
  return periods.some((period) => period.inScopeFrom < until
    && (period.retiredOn === null || (period.retiredOn > from && period.retiredOn > period.inScopeFrom)));
}

test("operator opens a SOC 2 Type 1 at an as-of date with its framework, scope, auditor firm and policy", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    world.writes.push({ path: "/api/audit-engagements", body });
    const created = engagementRecord({
      id: "eng-new", title: body.title, assuranceType: body.assuranceType, asOfOn: body.asOfOn,
      periodFrom: body.asOfOn, periodUntil: "2026-11-01", lifecycle: "planned", auditorFirm: body.auditorFirm,
      frameworkPack: { origin: socPack.origin, framework: socPack.framework, edition: socPack.edition, name: socPack.name },
      scopeEntries: [{ id: "11", kind: "system", name: "Ledger" }, { id: "12", kind: "system", name: "Payments API" }],
      accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn, activeReviewers: 1,
    });
    world.engagements.unshift(created);
    world.reviewers["eng-new"] = [];
    return route.fulfill({ status: 201, json: created });
  });
  await page.route(/\/api\/audit-engagements\/eng-new$/, (route) => {
    const engagement = world.engagements.find((candidate) => candidate.id === "eng-new");
    return route.fulfill({
      json: {
        access: { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" }, engagement, reviewers: [],
        selections: [],
        policies: [{ policyId: changePolicy.id, revision: 2, title: changePolicy.title, effectiveFrom: "2026-03-01" }],
      },
    });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type I");
  await choose(page, /^Audit type/, /^SOC 2 Type 1/);
  await expect(drawer.getByLabel("Audit period start")).toHaveCount(0);
  await drawer.getByLabel("As of", { exact: true }).fill("2026-10-31");
  await drawer.getByLabel("Auditor firm").fill("Halden & Partners LLP");
  await choose(page, /^Framework pack/, /^SOC 2 Trust Services Criteria/);
  const scopeTable = await openScopePicker(drawer);
  await scopeTable.getByRole("checkbox", { name: "Payments API", exact: true }).check();
  await scopeTable.getByRole("checkbox", { name: "Ledger", exact: true }).check();
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await continueToEvidence(drawer);
  await drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Create engagement" }).click();

  await expect(drawer).toHaveCount(0);
  const created = world.writes.find(({ path }) => path === "/api/audit-engagements")!.body;
  expect(created).toMatchObject({
    assuranceType: "soc2_type1", asOfOn: "2026-10-31", auditorFirm: "Halden & Partners LLP",
    frameworkPack: { origin: "custom", framework: "soc2", edition: "2017" },
    scopeEntryIds: ["11", "12"], policyIds: ["7"],
  });
  expect(created).not.toHaveProperty("periodFrom");
  expect(created).not.toHaveProperty("periodUntil");

  const detail = page.locator("#engagement-detail");
  await expect(detail.getByText("SOC 2 Type 1", { exact: true })).toBeVisible();
  await expect(detail.getByText("As of (UTC)")).toBeVisible();
  await expect(detail.getByText("As of 31 Oct 2026")).toBeVisible();
  await expect(page.getByRole("region", { name: "GitHub collection continuity" })).toHaveCount(0);
  await expect(detail.getByText("SOC 2 Trust Services Criteria, edition 2017")).toBeVisible();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  const scope = detail.getByRole("list", { name: "Program scope entries" }).getByRole("listitem");
  await expect(scope).toHaveCount(2);
  await expect(scope.nth(0)).toContainText("Ledger");
  await expect(scope.nth(1)).toContainText("Payments API");
  const policies = page.getByRole("list", { name: "Pinned policy versions" });
  await expect(policies.getByText("Version 2, in force from 1 Mar 2026")).toBeVisible();
});

test("a create refused because the session ended reaches the server again on the next save", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const creates: Array<Record<string, unknown>> = [];
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    creates.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type I");
  await choose(page, /^Audit type/, /^SOC 2 Type 1/);
  await drawer.getByLabel("As of", { exact: true }).fill("2026-10-31");
  await drawer.getByLabel("Auditor firm").fill("Halden & Partners LLP");
  await choose(page, /^Framework pack/, /^SOC 2 Trust Services Criteria/);
  const scopeTable = await openScopePicker(drawer);
  await scopeTable.getByRole("checkbox", { name: "Payments API", exact: true }).check();
  await scopeTable.getByRole("checkbox", { name: "Ledger", exact: true }).check();
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await continueToEvidence(drawer);
  await drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  const create = drawer.getByRole("button", { name: "Create engagement" });
  await create.click();
  await expect.poll(() => creates.length).toBe(1);
  await expect(create).not.toHaveAttribute("aria-busy", "true");
  await expect(drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true })).toBeChecked();

  await create.click();
  await expect.poll(() => creates.length).toBe(2);
  expect(creates[1]?.requestId).toBe(creates[0]?.requestId);
});

test("a GDPR review is judged over an operating period, not at an as-of date", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await choose(page, /^Audit type/, /^GDPR review/);
  await expect(drawer.getByLabel("Audit period start")).toBeVisible();
  await expect(drawer.getByLabel("Audit period end")).toBeVisible();
  await expect(drawer.getByLabel("As of", { exact: true })).toHaveCount(0);
});

test("each register the drawer offers loads on its own: one that fails leaves the others usable, and a long one loads more", async ({ page }) => {
  await mockOperatorWorld(page, northwindWorld());
  const access = { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" };
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  const scopeReads: (string | null)[] = [];
  await page.route("**/api/program/scope*", (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    scopeReads.push(before);
    return route.fulfill({
      json: before === null
        ? { access, nextBefore: "12", entries: [
          scopeRegisterEntry({ id: "13", name: "Data warehouse", description: "Reporting store" }),
          scopeRegisterEntry({ id: "12", name: "Payments API", description: "Customer payments" }),
        ] }
        : { access, nextBefore: null, entries: [scopeRegisterEntry({ id: "11", name: "Ledger", description: "General ledger" })] },
    });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await choose(page, /^Framework pack/, /^SOC 2 Trust Services Criteria/);
  const scopeTable = await openScopePicker(drawer);
  await expect(scopeTable.getByRole("checkbox", { name: "Payments API", exact: true })).toBeVisible();
  await expect(scopeTable.getByRole("checkbox", { name: "Ledger", exact: true })).toHaveCount(0);

  await drawer.getByRole("button", { name: "Load more scope entries", exact: true }).click();
  await scopeTable.getByRole("checkbox", { name: "Ledger", exact: true }).check();
  await expect(drawer.getByRole("button", { name: "Load more scope entries", exact: true })).toHaveCount(0);
  expect(scopeReads).toContain("12");

  // The evidence register that fails has its own step and says so there.
  await fillEngagementScope(page);
  await continueToEvidence(drawer);
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not load evidence records." })).toBeVisible();
});

test("a reviewer sees a three-week March outage of a Type 2 period listed as a gap and cannot change the type", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  Object.assign(engagement!, {
    assuranceType: "soc2_type2", lifecycle: "fieldwork", periodFrom: "2026-01-01", periodUntil: "2026-07-01",
    auditorFirm: "Halden & Partners LLP",
  });
  await mockReviewerWorld(page, [engagement!]);
  await routeContinuity(page, { workspaceId: "northwind", memberId: "priya-shah", role: "reviewer" }, [{
    source: "github", repositoryId: "42", repository: "northwind/payments-api", gaps: 1,
    intervals: [
      { from: "2026-01-01T00:00:00Z", until: "2026-03-01T00:00:00Z", state: "complete" },
      { from: "2026-03-01T00:00:00Z", until: "2026-03-22T00:00:00Z", state: "not_connected" },
      { from: "2026-03-22T00:00:00Z", until: "2026-07-01T00:00:00Z", state: "complete" },
    ],
  }]);
  await page.goto("/?view=engagements");
  await page.getByRole("link", { name: engagement!.title, exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();

  const continuity = page.getByRole("region", { name: "GitHub collection continuity" });
  await expect(continuity.getByText("northwind/payments-api", { exact: true })).toBeVisible();
  await expect(continuity.getByText("1 gap", { exact: true })).toBeVisible();
  const intervals = continuity.getByRole("list", { name: "Collection of northwind/payments-api over the period" });
  await expect(intervals.getByRole("listitem")).toHaveCount(3);
  await expect(intervals.getByRole("listitem").nth(0).locator('[data-status-form="done"]')).toBeVisible();
  const notConnected = intervals.getByRole("listitem").nth(1);
  const notConnectedStatus = notConnected.locator('[data-status-form="plain"]', { hasText: "Not connected" });
  await expect(notConnectedStatus).toBeVisible();
  await expect(notConnectedStatus).toHaveAttribute("data-status-tone", "neutral");
  await expect(notConnected.locator('[data-status-form="attention"]')).toHaveCount(0);
  await expect(notConnected).toContainText("1 Mar 2026, 00:00 UTC to 22 Mar 2026, 00:00 UTC");
  await expect(page.getByText("SOC 2 Type 2", { exact: true }).first()).toBeVisible();
  await expect(page.getByRole("combobox", { name: /Audit type/ })).toHaveCount(0);
});

test("continuity names the connectors it does not check, and without GitHub offers to connect it", async ({ page }) => {
  const world = northwindWorld();
  world.engagements[0] = { ...world.engagements[0]!, assuranceType: "soc2_type2", periodFrom: "2026-01-01", periodUntil: "2026-07-01", periodState: "ended" };
  await mockOperatorWorld(page, world);
  await routeContinuity(page, { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" }, [], {
    githubConnected: false, uncheckedConnectors: ["google_workspace"],
  });
  await page.goto("/?view=engagements&engagement=eng-1&section=governance");

  const continuity = page.getByRole("region", { name: "GitHub collection continuity" });
  await expect(continuity).toContainText("Google Workspace");
  await expect(continuity.getByRole("heading", { name: "GitHub is not connected" })).toBeVisible();
  await expect(continuity.getByRole("link", { name: "Open GitHub connection" })).toHaveAttribute("href", "/github");
});

test("the scope picker shows each entry's in-scope dates, and a refused entry is named with its dates", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const posts: Record<string, unknown>[] = [];
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posts.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({
      status: 409,
      json: {
        error: "scope_entry_not_in_scope",
        scopeEntries: [{ id: "13", kind: "system", name: "Data warehouse", inScope: [{ inScopeFrom: "2026-11-15", retiredOn: null }] }],
      },
    });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type I");
  await choose(page, /^Audit type/, /^SOC 2 Type 1/);
  await drawer.getByLabel("As of", { exact: true }).fill("2026-10-31");
  const scopeSection = drawer.getByRole("region", { name: "Program scope", exact: true });
  const scopeTable = await openScopePicker(drawer);
  await expect(scopeTable.getByRole("row").filter({ hasText: "Data warehouse" })).toContainText("15 Nov 2026");
  await expect(scopeTable.getByRole("row").filter({ hasText: "Payments API" })).toContainText("1 Nov 2025");
  await scopeTable.getByRole("checkbox", { name: "Payments API", exact: true }).check();
  await scopeTable.getByRole("checkbox", { name: "Data warehouse", exact: true }).check();
  await drawer.getByLabel("Access starts").fill("2027-01-04");
  await drawer.getByLabel("Access ends").fill("2027-03-31");
  await continueToEvidence(drawer);
  await drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Create engagement" }).click();

  // The refused entry belongs to the first step's scope and dates, so the drawer returns there and names it.
  await expect(scopeSection).toContainText(/Data warehouse \(in scope[^)]*15 Nov 2026/);
  await expect(scopeSection).not.toContainText(/Payments API \(in scope/);
  const reopened = await openScopePicker(drawer);
  await expect(reopened.getByRole("row").filter({ hasText: "Data warehouse" })).toContainText("Refused on submit");
  await expect(reopened.getByRole("row").filter({ hasText: "Payments API" })).not.toContainText("Refused on submit");
  expect(posts).toHaveLength(1);
  expect(posts[0]).toMatchObject({ scopeEntryIds: ["12", "13"] });

  await reopened.getByRole("checkbox", { name: "Data warehouse", exact: true }).uncheck();
  await expect(scopeSection).not.toContainText(/Data warehouse \(in scope/);
  await expect(drawer).toBeVisible();
});

test("the engagement shows each scope entry's in-scope dates, and its audit team reads each change made during fieldwork", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  const ledger = { id: "11", kind: "system", name: "Ledger" };
  const payments = { id: "12", kind: "system", name: "Payments API" };
  Object.assign(engagement!, {
    assuranceType: "iso27001_stage2", lifecycle: "fieldwork", periodFrom: "2026-01-01", periodUntil: "2026-07-01",
    auditorFirm: "Halden & Partners LLP",
    scopeEntries: [
      { ...ledger, inScope: [{ inScopeFrom: "2025-06-01", retiredOn: null }] },
      { ...payments, inScope: [{ inScopeFrom: "2026-04-15", retiredOn: null }] },
    ],
    assuranceChanges: [{
      id: "3", reason: "The client added the ledger to the audit scope.",
      changedBy: { id: "ilker-yoru", displayName: "Ilker Yoru" }, changedAt: "2026-05-02T10:15:00Z",
      previous: { assuranceType: "soc2_type2", frameworkPack: null, scopeEntries: [payments], auditorFirm: "Halden & Partners LLP" },
      current: { assuranceType: "iso27001_stage2", frameworkPack: null, scopeEntries: [ledger, payments], auditorFirm: "Halden & Partners LLP" },
    }],
  });
  await mockReviewerWorld(page, [engagement!]);
  await page.goto("/?view=engagements");
  await page.getByRole("link", { name: engagement!.title, exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();

  const scope = page.getByRole("list", { name: "Program scope entries" }).getByRole("listitem");
  await expect(scope).toHaveCount(2);
  await expect(scope.nth(0).locator('time[datetime="2025-06-01"]')).toBeVisible();
  await expect(scope.nth(1).locator('time[datetime="2026-04-15"]')).toBeVisible();
  const changes = page.getByRole("list", { name: "Changes during fieldwork" }).getByRole("listitem");
  await expect(changes).toHaveCount(1);
  await expect(changes.first()).toContainText("Ilker Yoru");
  await expect(changes.first()).toContainText("The client added the ledger to the audit scope.");
  await expect(changes.first().locator('time[datetime="2026-05-02T10:15:00Z"]')).toBeVisible();
  await expect(changes.first()).not.toContainText("ilker-yoru");
  await expect(changes.first()).not.toContainText("Auditor firm");
});

test("a past period offers a retired entry that was in scope then, not one that was not, and the choices follow the dates", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const access = { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" };
  const register = [
    { ...scopeRegisterEntry({ id: "22", name: "Old CRM", description: "Customer records", inScopeFrom: "2024-01-01" }), status: "retired", retiredOn: "2025-06-01" },
    { ...scopeRegisterEntry({ id: "21", name: "Legacy billing", description: "Invoicing", inScopeFrom: "2025-01-01" }), status: "retired", retiredOn: "2026-09-01" },
    scopeRegisterEntry({ id: "12", name: "Payments API", description: "Customer payments" }),
  ];
  // The register's rule: in scope on a day from periodFrom up to the day before periodUntil; without a period, in scope today or later.
  const reads: string[] = [];
  await page.route("**/api/program/scope*", (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const from = url.searchParams.get("periodFrom");
    const until = url.searchParams.get("periodUntil");
    const entries = register.filter((entry) => from !== null && until !== null
      ? entry.inScopeFrom < until && (entry.retiredOn === null || entry.retiredOn > from)
      : entry.retiredOn === null);
    return route.fulfill({ json: { access, nextBefore: null, entries } });
  });
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    world.writes.push({ path: "/api/audit-engagements", body });
    const created = engagementRecord({
      id: "eng-past", title: body.title, assuranceType: body.assuranceType, periodFrom: body.periodFrom,
      periodUntil: body.periodUntil, lifecycle: "planned",
      scopeEntries: [{ id: "21", kind: "system", name: "Legacy billing", inScope: [{ inScopeFrom: "2025-01-01", retiredOn: "2026-09-01" }] }],
      accessStartsOn: body.accessStartsOn, accessEndsOn: body.accessEndsOn, activeReviewers: 1,
    });
    world.engagements.unshift(created);
    world.reviewers["eng-past"] = [];
    return route.fulfill({ status: 201, json: created });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type II");
  await choose(page, /^Audit type/, /^SOC 2 Type 2/);
  const scopeTable = await openScopePicker(drawer);
  await expect(scopeTable.getByRole("checkbox", { name: "Legacy billing", exact: true })).toHaveCount(0);

  await drawer.getByLabel("Audit period start").fill("2025-01-01");
  await drawer.getByLabel("Audit period end").fill("2025-04-30");
  await expect(scopeTable.getByRole("checkbox", { name: "Old CRM", exact: true })).toBeVisible();
  await expect(scopeTable.getByRole("checkbox", { name: "Legacy billing", exact: true })).toBeVisible();
  await expect(scopeTable.getByRole("checkbox", { name: "Payments API", exact: true })).toHaveCount(0);

  await drawer.getByLabel("Audit period start").fill("2026-01-01");
  await drawer.getByLabel("Audit period end").fill("2026-06-30");
  await expect(scopeTable.getByRole("row").filter({ hasText: "Legacy billing" })).toContainText("31 Aug 2026");
  await expect(scopeTable.getByRole("checkbox", { name: "Payments API", exact: true })).toBeVisible();
  await expect(scopeTable.getByRole("checkbox", { name: "Old CRM", exact: true })).toHaveCount(0);
  expect(reads).toContain(`?${new URLSearchParams({ periodFrom: "2026-01-01", periodUntil: "2026-07-01" })}`);

  await scopeTable.getByRole("checkbox", { name: "Legacy billing", exact: true }).check();
  await drawer.getByLabel("Access starts").fill("2026-07-06");
  await drawer.getByLabel("Access ends").fill("2027-09-30");
  await continueToEvidence(drawer);
  await drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Create engagement" }).click();

  await expect(drawer).toHaveCount(0);
  const created = world.writes.find(({ path }) => path === "/api/audit-engagements")!.body;
  expect(created).toMatchObject({ periodFrom: "2026-01-01", periodUntil: "2026-07-01", scopeEntryIds: ["21"] });
});

test("a refusal after an entry is retired on its first day says it was in scope on no day, not dates before it began", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const access = { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" };
  const firstDay = "2026-02-10";
  const entry = scopeRegisterEntry({ id: "23", name: "Same-day sandbox", description: "Added in error", inScopeFrom: firstDay });
  // One state answers both calls by the register's rule. The form loads the entry as in scope with no end date; another
  // operator then retires it on its first day, and the refusal is what the register answers once that has happened.
  let retiredOn: string | null = null;
  const periods = () => [{ inScopeFrom: firstDay, retiredOn }];
  const reads: string[] = [];
  const offered: boolean[] = [];
  await page.route("**/api/program/scope*", (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const from = url.searchParams.get("periodFrom");
    const until = url.searchParams.get("periodUntil");
    const listed = from !== null && until !== null ? holdsADay(periods(), from, until) : retiredOn === null;
    const current = { ...entry, retiredOn, status: retiredOn === null ? "active" : "retired" };
    return route.fulfill({ json: { access, nextBefore: null, entries: listed ? [current] : [] } });
  });
  await page.route("**/api/audit-engagements*", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as { periodFrom: string; periodUntil: string };
    offered.push(holdsADay(periods(), body.periodFrom, body.periodUntil));
    return route.fulfill({
      status: 409,
      json: {
        error: "scope_entry_not_in_scope",
        scopeEntries: [{ id: "23", kind: "system", name: "Same-day sandbox", inScope: periods() }],
      },
    });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await drawer.getByLabel("Engagement title").fill("FY2026 SOC 2 Type II");
  await choose(page, /^Audit type/, /^SOC 2 Type 2/);
  await drawer.getByLabel("Audit period start").fill("2026-01-01");
  await drawer.getByLabel("Audit period end").fill("2026-06-30");
  const scopeSection = drawer.getByRole("region", { name: "Program scope", exact: true });
  const scopeTable = await openScopePicker(drawer);
  await expect(scopeTable.getByRole("row").filter({ hasText: "Same-day sandbox" })).toContainText("10 Feb 2026 – no end date");

  await scopeTable.getByRole("checkbox", { name: "Same-day sandbox", exact: true }).check();
  await drawer.getByLabel("Access starts").fill("2026-07-06");
  await drawer.getByLabel("Access ends").fill("2027-09-30");
  await continueToEvidence(drawer);
  await drawer.getByRole("table", { name: "Evidence records", exact: true }).getByRole("checkbox", { name: changePolicy.title, exact: true }).check();
  retiredOn = firstDay;
  await drawer.getByRole("button", { name: "Create engagement" }).click();
  await expect(scopeSection).toContainText(/Same-day sandbox \(in scope on no day\)/);
  await expect(scopeSection).not.toContainText(/Never in scope/);
  await expect(scopeSection).not.toContainText(/9 Feb 2026/);
  expect(offered).toEqual([false]);
  expect(reads).toContain(`?${new URLSearchParams({ periodFrom: "2026-01-01", periodUntil: "2026-07-01" })}`);
});

test("the picker describes a re-entered entry by its latest period without calling the entry never in scope", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);
  const access = { workspaceId: "northwind", memberId: "ilker-yoru", role: "operator" };
  // The register lists the latest period (re-entered 1 Jun 2026 and retired the same day); an earlier period held all of 2025.
  const entry = { ...scopeRegisterEntry({ id: "24", name: "Billing service", description: "Invoicing", inScopeFrom: "2026-06-01" }), status: "retired", retiredOn: "2026-06-01" as string | null };
  const periods = [{ inScopeFrom: "2025-01-01", retiredOn: "2026-01-01" }, { inScopeFrom: "2026-06-01", retiredOn: "2026-06-01" }];
  const reads: string[] = [];
  // An entry is offered when one of its periods held a day of the audit period, or when active on an undated read.
  await page.route("**/api/program/scope*", (route) => {
    const url = new URL(route.request().url());
    reads.push(url.search);
    const from = url.searchParams.get("periodFrom");
    const until = url.searchParams.get("periodUntil");
    const listed = from !== null && until !== null ? holdsADay(periods, from, until) : entry.retiredOn === null;
    return route.fulfill({ json: { access, nextBefore: null, entries: listed ? [entry] : [] } });
  });
  await page.goto("/?view=engagements");

  await page.getByRole("button", { name: "New engagement" }).click();
  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await choose(page, /^Audit type/, /^SOC 2 Type 2/);
  await drawer.getByLabel("Audit period start").fill("2025-01-01");
  await drawer.getByLabel("Audit period end").fill("2025-12-31");
  const scopeTable = await openScopePicker(drawer);
  const row = scopeTable.getByRole("row").filter({ hasText: "Billing service" });
  await expect(row).toContainText("0 days in scope (retired 1 Jun 2026)");
  await expect(row).not.toContainText("Never in scope");
  await expect(row).not.toContainText("In scope 0 days");
  expect(reads).toContain(`?${new URLSearchParams({ periodFrom: "2025-01-01", periodUntil: "2026-01-01" })}`);
});

test("the engagement names a scope entry that never held a day, and leaves out such a stretch beside real ones", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  Object.assign(engagement!, {
    assuranceType: "iso27001_stage2", lifecycle: "fieldwork", periodFrom: "2026-01-01", periodUntil: "2026-07-01",
    scopeEntries: [
      { id: "31", kind: "system", name: "Same-day sandbox", inScope: [{ inScopeFrom: "2026-02-10", retiredOn: "2026-02-10" }] },
      {
        id: "32", kind: "system", name: "Billing test",
        inScope: [{ inScopeFrom: "2026-01-05", retiredOn: "2026-01-05" }, { inScopeFrom: "2026-03-01", retiredOn: null }],
      },
    ],
  });
  await mockReviewerWorld(page, [engagement!]);
  await page.goto("/?view=engagements");
  await page.getByRole("link", { name: engagement!.title, exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();

  const scope = page.getByRole("list", { name: "Program scope entries" }).getByRole("listitem");
  await expect(scope).toHaveCount(2);
  await expect(scope.nth(0)).toContainText("Never in scope (retired 10 Feb 2026)");
  await expect(scope.nth(0)).not.toContainText("In scope Never");
  await expect(scope.nth(1)).toContainText("In scope 1 Mar 2026 – no end date");
  await expect(scope.nth(1)).not.toContainText("Never in scope");
  await expect(scope.nth(1).locator('time[datetime="2026-01-04"]')).toHaveCount(0);
});

test("the engagement names an entry that never held a day once, with its newest retirement, however often it was added and retired", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  Object.assign(engagement!, {
    assuranceType: "iso27001_stage2", lifecycle: "fieldwork", periodFrom: "2026-01-01", periodUntil: "2026-07-01",
    scopeEntries: [
      {
        id: "33", kind: "system", name: "Twice added",
        inScope: [{ inScopeFrom: "2026-02-10", retiredOn: "2026-02-10" }, { inScopeFrom: "2026-02-10", retiredOn: "2026-02-10" }],
      },
      {
        id: "34", kind: "system", name: "Added again later",
        inScope: [{ inScopeFrom: "2026-02-10", retiredOn: "2026-02-10" }, { inScopeFrom: "2026-03-01", retiredOn: "2026-03-01" }],
      },
    ],
  });
  await mockReviewerWorld(page, [engagement!]);
  await page.goto("/?view=engagements");
  await page.getByRole("link", { name: engagement!.title, exact: true }).click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();

  const scope = page.getByRole("list", { name: "Program scope entries" }).getByRole("listitem");
  await expect(scope).toHaveCount(2);
  await expect(scope.nth(0)).toHaveText(/^Twice added\s*Never in scope \(retired 10 Feb 2026\)$/);
  await expect(scope.nth(1)).toHaveText(/^Added again later\s*Never in scope \(retired 1 Mar 2026\)$/);
});

test("an engagement without an audit type offers the operator to set one, from the types that fit its dates", async ({ page }) => {
  const world = northwindWorld();
  const engagement = world.engagements[0]!;
  Object.assign(engagement, {
    assuranceType: "unspecified", state: "released", releasedAt: "2026-12-02T09:00:00Z", auditorFirm: "Halden & Partners LLP",
    frameworkPack: { origin: socPack.origin, framework: socPack.framework, edition: socPack.edition, name: socPack.name },
    scopeEntries: [{ id: "12", kind: "system", name: "Payments API" }],
  });
  await mockOperatorWorld(page, world);
  await page.route("**/api/audit-engagements/*/assurance", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    world.writes.push({ path: "assurance", body });
    Object.assign(engagement, { assuranceType: body.assuranceType });
    return route.fulfill({ json: engagement });
  });
  await page.goto("/?view=engagements&engagement=eng-1");
  const detail = page.locator("#engagement-detail");
  await expect(detail).not.toContainText("SOC 2 Type 2");
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await page.getByRole("menuitem", { name: "Set audit type" }).click();
  const dialog = page.getByRole("dialog", { name: "Set audit type" });
  await dialog.getByRole("combobox", { name: /^Audit type/ }).click();
  // The engagement has a period, so a point-in-time type is not offered.
  await expect(page.getByRole("option", { name: /^SOC 2 Type 1/ })).toHaveCount(0);
  await page.getByRole("option", { name: /^SOC 2 Type 2/ }).click();
  const submit = dialog.getByRole("button", { name: "Set audit type", exact: true });
  await expect(submit).toBeDisabled();
  await expect(dialog.locator("form").getByRole("status").filter({ hasText: /\S/ })).toBeVisible();
  // Released to its audit team, the change needs a reason.
  expect(world.writes.filter(({ path }) => path === "assurance")).toHaveLength(0);
  await dialog.getByLabel("Reason").fill("The engagement letter names a Type 2.");
  await submit.click();
  await expect(dialog).toHaveCount(0);
  expect(world.writes.find(({ path }) => path === "assurance")!.body).toMatchObject({
    assuranceType: "soc2_type2", frameworkPack: { origin: socPack.origin, framework: socPack.framework, edition: socPack.edition },
    scopeEntryIds: ["12"], auditorFirm: "Halden & Partners LLP", reason: "The engagement letter names a Type 2.",
  });
  await expect(detail.getByText("SOC 2 Type 2", { exact: true })).toBeVisible();
  await detail.getByRole("button", { name: "More engagement actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Set audit type" })).toHaveCount(0);
  // Returning to the engagements register shows the updated type on the engagement's row.
  await page.getByRole("navigation", { name: "Audit engagement navigation" }).getByRole("link", { name: "Audit engagements" }).click();
  await expect(page.getByRole("table", { name: "Engagements" }).getByRole("row").filter({ hasText: engagement.title as string })).toContainText("SOC 2 Type 2");
});

test("an engagement whose access has no end offers no Extend access, and one with a last day does", async ({ page }) => {
  const world = northwindWorld();
  const engagement = world.engagements[0]!;
  Object.assign(engagement, {
    state: "released", releasedAt: "2026-12-02T09:00:00Z", accessStartsOn: "2026-01-01", accessEndsOn: "9999-12-31",
  });
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements&engagement=eng-1");
  const menu = page.locator("#engagement-detail").getByRole("button", { name: "More engagement actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Complete engagement" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Extend access" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  engagement.accessEndsOn = "2027-03-31";
  await page.reload();
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Extend access" })).toBeVisible();
});

test("an audit team whose access has no end shows no year 9999 in the list or on the engagement", async ({ page }) => {
  const world = northwindWorld();
  Object.assign(world.engagements[0]!, {
    state: "released", releasedAt: "2026-12-02T09:00:00Z", accessStartsOn: "2026-01-01", accessEndsOn: "9999-12-31",
  });
  await mockOperatorWorld(page, world);
  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  await expect(page.getByRole("heading", { name: "Audit team", exact: true })).toBeVisible();
  await expect(page.locator("#engagement-detail").locator('time[datetime="2026-01-01"]').first()).toBeVisible();
  await expect(page.locator("body")).not.toContainText("9999");
});

test("the review summary counts change when the reviewer accepts an item", async ({ page }) => {
  const [engagement] = reviewerEngagements(1);
  await mockReviewerWorld(page, [engagement!]);
  let summary = { accepted: 0, flagged: 0, waitingForReview: 1 };
  await page.route(/\/api\/audit-engagements\/eng-1$/, (route) => route.fulfill({
    json: {
      access: priya, engagement, reviewers: [],
      selections: [{ kind: "check", checkId: "check-1", evidenceRevisionDigest: digest, title: check.title }],
      reviewSummary: summary,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as Record<string, unknown>;
    summary = { accepted: 1, flagged: 0, waitingForReview: 0 };
    return route.fulfill({
      status: 201,
      json: {
        id: "21", kind: "disposition", selection: body.selection, followUpId: null, disposition: body.disposition,
        message: body.rationale, authorMemberId: priya.memberId, authorRole: "reviewer", recordedAt: "2026-12-04T10:00:00Z",
      },
    });
  });
  await page.goto("/?view=engagements&engagement=eng-1&section=evidence");
  const review = page.getByRole("region", { name: "Review summary", exact: true });
  await expect(review).toContainText(/Accepted\s*0/);
  await expect(review).toContainText(/Waiting for review\s*1/);
  await page.getByRole("button", { name: "Record disposition", exact: true }).click();
  const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
  await dispDrawer.getByRole("radio", { name: "Accepted" }).check();
  await dispDrawer.getByLabel("Disposition rationale").fill("Reviewed the pinned evidence.");
  await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
  await expect(review).toContainText(/Accepted\s*1/);
  await expect(review).toContainText(/Waiting for review\s*0/);
});
