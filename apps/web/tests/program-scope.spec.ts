import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import type { ScopeRegisterEntry } from "../src/program-scope/transport";
import { scanAccessibility } from "./support/accessibility";
import { filterScopeEntries, showTrayItems, trayCount } from "./support/engagementPicker";
import { person } from "./support/people";
import { overlaysOverSettings } from "./support/settingsDialog";
import { notifications } from "./support/toast";
import { mockEmptyScopeEvidence } from "./support/scopeEvidence";

type Entry = ScopeRegisterEntry;
type Create = components["schemas"]["CreateScopeEntry"];
type CorrectFirstDay = components["schemas"]["CorrectScopeFirstDay"];
type Attach = components["schemas"]["AttachScopeEntry"];
type Assignment = components["schemas"]["ScopeAssignment"];
const scopePath = /\/api\/program\/scope(?:\?|$)/;
const assignmentPath = /\/api\/controls\/12\/scope-links(?:\?|$)/;
const operator = { workspaceId: "scope-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const control: Control = {
  id: "12", title: "Review production changes", objective: "Review changes before release.", scope: "Existing human scope",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 2, revisedAt: "2026-12-01T12:00:00Z", revisedByMemberId: operator.memberId,
};
const environment: Entry = {
  id: "22", kind: "environment", name: "Production", description: "Customer-facing deployments.",
  createdAt: "2026-12-01T10:11:12.123456Z", createdByMemberId: "prior-operator", createdBy: person("prior-operator", "Dana Okafor"),
  revision: 1, revisedAt: "2026-12-01T10:11:12.123456Z", revisedByMemberId: "prior-operator", revisedBy: person("prior-operator", "Dana Okafor"),
  status: "active",
  latestPeriodId: "7", inScopeFrom: "2026-12-01", retiredOn: null, linkedControls: 2, linkedRisks: 1,
};
const system: Entry = { ...environment, id: "20", kind: "system", name: "Payments API", description: "Processes test payments." };
const entity: Entry = { ...environment, id: "18", kind: "entity", name: "Engineering", description: "The engineering group." };
const historical: Assignment = {
  id: "34", scopeEntry: environment, controlRevision: 1,
  linkedAt: "2026-12-02T10:11:12Z", linkedByMemberId: "prior-operator", linkedBy: person("prior-operator", "Dana Okafor"),
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => operator) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockEmptyScopeEvidence(page, operator);
}

async function mockControlRecord(page: Page) {
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/12/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/reviews*", (route) => route.fulfill({ json: {
    access: operator, reviews: [], nextBefore: null,
    schedule: { intervalMonths: 12, dueOn: "2027-02-01", state: null, revision: 2, intervalMonthsMax: 95_676 },
  } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

async function openControl(page: Page) {
  await page.goto(`/controls/${control.id}?tab=mappings`);
  return page.getByRole("region", { name: "Scope assignments", exact: true });
}

async function selectEntry(form: Locator, name: string) {
  await form.getByRole("table", { name: "Scope entries", exact: true }).getByRole("checkbox", { name, exact: true }).check();
}

test("records a scope entry with an exact canonical retry and reads older entries by cursor", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const writes: Create[] = [];
  const cursors: Array<string | null> = [];
  let createdEntry: Entry | undefined;
  await page.route(scopePath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      createdEntry = {
        ...environment, id: "24", kind: body.kind, name: body.name, inScopeFrom: body.inScopeFrom ?? environment.inScopeFrom,
        description: body.description, createdByMemberId: body.memberId, createdBy: person(body.memberId, "Priya Shah"),
      };
      return route.fulfill({ status: 200, json: { access: operator, entry: createdEntry } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    return route.fulfill({ json: {
      access: operator, entries: before ? [system, entity] : [environment], nextBefore: before ? null : environment.id,
    } });
  });
  await page.route("**/api/program/scope/24", (route) => route.fulfill({ json: {
    access: operator, entry: createdEntry ?? environment,
    periods: [{
      id: "8", inScopeFrom: (createdEntry ?? environment).inScopeFrom, enteredAt: environment.createdAt,
      enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"),
      entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
    }],
  } }));
  await page.route("**/api/program/scope/24/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: (createdEntry ?? environment).name, description: (createdEntry ?? environment).description,
      revisedAt: environment.createdAt, revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"),
    }],
    nextBefore: null,
  } }));
  await page.goto("/?view=program-scope");
  const compact = page.viewportSize()!.width < 1024;
  await expect(page.getByRole("heading", { name: "Program scope", exact: true, level: 1 })).toBeVisible();
  if (compact) await navigationToggle(page).press("Enter");
  const nav = compact ? page.getByRole("dialog", { name: "Navigation" }) : page.getByRole("navigation", { name: "Workspace navigation" });
  await expect(nav.getByRole("link", { name: "Settings", exact: true })).toHaveAttribute("href", "/settings");
  if (compact) {
    await page.keyboard.press("Escape");
    await expect(nav).toBeHidden();
  }

  await page.getByRole("button", { name: "Add scope entry" }).click();
  const form = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await form.getByRole("combobox", { name: /^Scope type/ }).click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  await form.getByRole("textbox", { name: /^Name/ }).fill(" Billing service ");
  await form.getByRole("textbox", { name: /^Description/ }).fill(" Processes invoices. ");
  await form.getByRole("button", { name: "Save scope entry" }).click();
  // The date field keeps an empty live region of its own; the failure is the alert with text.
  await expect(form.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await form.getByRole("textbox", { name: /^Name/ }).fill("Billing service");
  await form.getByRole("button", { name: "Save scope entry" }).click();
  await expect(notifications(page).getByText("Scope entry saved.")).toBeVisible();
  await expect(form).toBeHidden();
  await expect(page).toHaveURL(/[?&]entry=24$/);
  const createdPeek = page.getByRole("dialog", { name: "Billing service", exact: true });
  await expect(createdPeek).toBeVisible();
  await createdPeek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(createdPeek).toBeHidden();
  await expect(overlaysOverSettings(page)).toHaveCount(0);
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    kind: "system", name: "Billing service", description: "Processes invoices.", inScopeFrom: writes[0]!.inScopeFrom,
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
  });
  expect(writes[1]).toEqual(writes[0]);
  const rows = page.getByRole("table", { name: "Scope entries", exact: true });
  const created = rows.getByRole("row").filter({ hasText: "Billing service" });
  await expect(created).toContainText("Active");
  await expect(created.locator(`time[datetime="${writes[0]!.inScopeFrom}"]`)).toBeVisible();
  const scopePages = page.getByRole("navigation", { name: "Scope entry pages" });
  await scopePages.getByRole("button", { name: "Go to next page" }).press("Enter");
  await expect(rows.getByRole("row").filter({ hasText: entity.name })).toContainText("Organizational entity");
  await scopePages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(rows.getByRole("row").filter({ hasText: environment.name })).toContainText("Environment");
  expect(cursors.filter((cursor) => cursor !== null)).toEqual([environment.id]);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("adding an entry states its first day in scope: today unless an earlier day is chosen", async ({ page }) => {
  await mockSession(page);
  const writes: Create[] = [];
  const createdById = new Map<string, Entry>();
  await page.route(scopePath, (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { access: operator, entries: [environment], nextBefore: null } });
    }
    const body: Create = route.request().postDataJSON();
    writes.push(body);
    const id = String(30 + writes.length);
    const entry: Entry = {
      ...environment, id, kind: body.kind, name: body.name, inScopeFrom: body.inScopeFrom ?? environment.inScopeFrom,
      description: body.description, createdByMemberId: body.memberId, createdBy: person(body.memberId, "Priya Shah"),
    };
    createdById.set(id, entry);
    return route.fulfill({ status: 201, json: { access: operator, entry } });
  });
  await page.route(/\/api\/program\/scope\/(31|32)$/, (route) => {
    const id = route.request().url().split("/").pop()!;
    const entry = createdById.get(id) ?? environment;
    return route.fulfill({ json: {
      access: operator, entry,
      periods: [{
        id: "8", inScopeFrom: entry.inScopeFrom, enteredAt: environment.createdAt,
        enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"),
        entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
      }],
    } });
  });
  await page.route(/\/api\/program\/scope\/(31|32)\/revisions$/, (route) => {
    const id = route.request().url().split("/").slice(-2, -1)[0]!;
    const entry = createdById.get(id) ?? environment;
    return route.fulfill({ json: {
      access: operator,
      revisions: [{
        revision: 1, name: entry.name, description: entry.description, revisedAt: environment.createdAt,
        revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"),
      }],
      nextBefore: null,
    } });
  });
  await page.goto("/?view=program-scope");
  const today = new Date().toISOString().slice(0, 10);

  async function add(name: string, inScopeFrom?: string) {
    await page.getByRole("button", { name: "Add scope entry" }).click();
    const form = page.getByRole("dialog", { name: "Add scope entry", exact: true });
    await form.getByRole("combobox", { name: /^Scope type/ }).click();
    await page.getByRole("option", { name: "System", exact: true }).click();
    await form.getByRole("textbox", { name: /^Name/ }).fill(name);
    await form.getByRole("textbox", { name: /^Description/ }).fill("Processes invoices.");
    if (inScopeFrom) await form.getByLabel("In scope from").fill(inScopeFrom);
    await form.getByRole("button", { name: "Save scope entry" }).click();
    await expect(form).toBeHidden();
    const peek = page.getByRole("dialog", { name, exact: true });
    await expect(peek).toBeVisible();
    await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
    await expect(peek).toBeHidden();
    await expect(overlaysOverSettings(page)).toHaveCount(0);
  }

  await add("Billing service");
  await add("Ledger", "2025-06-01");
  expect(writes.map(({ name, inScopeFrom }) => ({ name, inScopeFrom }))).toEqual([
    { name: "Billing service", inScopeFrom: today },
    { name: "Ledger", inScopeFrom: "2025-06-01" },
  ]);
  const rows = page.getByRole("table", { name: "Scope entries", exact: true });
  await expect(rows.getByRole("row").filter({ hasText: "Ledger" }).locator('time[datetime="2025-06-01"]')).toBeVisible();
});

test("picks an older scope entry and requires explicit reload and a fresh choice after a revision conflict", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  let reloads = 0;
  await page.route("**/api/controls/12/revisions*", (route) => {
    reloads += 1;
    const revisions = reloads === 1 ? [control] : [{ ...control, revision: 3 }, control];
    return route.fulfill({ json: { access: operator, revisions, nextBefore: null } });
  });
  const catalogCursors: Array<string | null> = [];
  await page.route(scopePath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    catalogCursors.push(before);
    return route.fulfill({ json: {
      access: operator, entries: before ? [system] : [environment], nextBefore: before ? null : environment.id,
    } });
  });
  const writes: Attach[] = [];
  let assignmentReads = 0;
  const assigned: Assignment[] = [];
  await page.route(assignmentPath, (route) => {
    if (route.request().method() === "GET") {
      assignmentReads += 1;
      const before = new URL(route.request().url()).searchParams.get("before");
      return route.fulfill({ json: {
        access: operator, links: before ? [{ ...historical, id: "30", scopeEntry: entity }] : [...assigned, historical],
        nextBefore: before ? null : historical.id,
      } });
    }
    const request: Attach = route.request().postDataJSON();
    writes.push(request);
    if (request.expectedRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    const link = {
      ...historical, id: "40", controlRevision: 3, scopeEntry: system, linkedByMemberId: operator.memberId,
      linkedBy: person(operator.memberId, "Priya Shah"),
    };
    assigned.unshift(link);
    return route.fulfill({ status: 201, json: { access: operator, link } });
  });

  const section = await openControl(page);
  const rows = section.getByRole("list", { name: "Control scope assignments" });
  await expect(rows).toContainText(environment.name);
  expect(catalogCursors).toHaveLength(0);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows).toContainText(entity.name);
  await expect(rows).not.toContainText(environment.name);
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
  await form.getByRole("button", { name: "Load more scope entries", exact: true }).click();
  await selectEntry(form, system.name);
  await form.getByRole("button", { name: "Save scope assignment" }).click();
  await expect(section.getByRole("alert").filter({ hasText: "The control revision changed." })).toBeVisible();
  expect(reloads).toBe(1);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByText(control.scope, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  await expect(section.getByRole("button", { name: "Assign scope entry", exact: true })).toHaveCount(0);
  await section.getByRole("button", { name: "Reload control revision" }).click();
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  await expect(form).toContainText(control.title);
  const submit = form.getByRole("button", { name: "Save scope assignment" });
  await expect(submit).toBeDisabled();
  const loadMore = form.getByRole("button", { name: "Load more scope entries", exact: true });
  if (await loadMore.isVisible()) await loadMore.click();
  await selectEntry(form, system.name);
  await submit.click();
  await expect(notifications(page).getByText("Scope entry assigned.")).toBeVisible();
  await expect(rows.getByRole("listitem").filter({ hasText: system.name })).toBeVisible();
  await expect(rows.getByRole("listitem").filter({ hasText: environment.name })).toBeVisible();
  expect(writes).toEqual([2, 3].map((expectedRevision) => ({
    expectedRevision, workspaceId: operator.workspaceId, memberId: operator.memberId, scopeEntryId: system.id,
  })));
  expect(assignmentReads).toBeGreaterThanOrEqual(4);
  expect(reloads).toBe(2);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("unassigning the last row of a later page moves back to the page before it", async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  const listed: Assignment[] = [historical, { ...historical, id: "30", scopeEntry: entity }];
  await page.route(assignmentPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const rest = listed.filter(({ id }) => before === null || BigInt(id) < BigInt(before));
    return route.fulfill({ json: { access: operator, links: rest.slice(0, 1), nextBefore: rest.length > 1 ? rest[0]!.id : null } });
  });
  await page.route("**/api/controls/12/scope-links/30", (route) => {
    listed.splice(listed.findIndex(({ id }) => id === "30"), 1);
    return route.fulfill({ json: { access: operator } });
  });

  const section = await openControl(page);
  const rows = section.getByRole("list", { name: "Control scope assignments" });
  await expect(rows).toContainText(environment.name);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows).toContainText(entity.name);
  await rows.getByRole("button", { name: `Unassign ${entity.name}`, exact: true }).click();
  await expect(rows).toContainText(environment.name);
  await expect(rows).not.toContainText(entity.name);
  await expect(section.getByRole("button", { name: "Go to previous page" })).toHaveCount(0);
  await expect(section.getByRole("button", { name: "Go to next page" })).toHaveCount(0);
});

test("clears program scope on a mismatched or missing actor and blocks anonymous, demo and restricted reads", async ({ page }) => {
  let active: WorkspaceAccess | undefined = operator;
  let omitAccess = false;
  await mockSession(page, () => active);
  let reads = 0;
  await page.route(scopePath, (route) => {
    reads += 1;
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, entries: [environment], nextBefore: environment.id } });
    }
    const body = { entries: [system], nextBefore: null };
    return route.fulfill({ json: omitAccess ? body : { ...body, access: { ...operator, memberId: "other-operator" } } });
  });

  await page.goto("/?view=program-scope");
  for (const absent of [false, true]) {
    omitAccess = absent;
    await expect(page.getByRole("table", { name: "Scope entries" })).toContainText(environment.name);
    await page.getByRole("navigation", { name: "Scope entry pages" }).getByRole("button", { name: "Go to next page" }).click();
    await expect(page.getByRole("heading", { name: "Program scope unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("table", { name: "Scope entries" })).toHaveCount(0);
    await expect(page.getByText(system.name, { exact: true })).toHaveCount(0);
    if (!absent) await page.getByRole("button", { name: "Recheck access" }).click();
  }
  const operatorReads = reads;
  active = undefined;
  await page.goto("/?view=program-scope");
  await expect(page.getByRole("heading", { name: "Sign in to view program scope" })).toBeVisible();
  for (const restricted of [{ ...operator, role: "reviewer" }, { ...operator, role: "tester" }, { ...operator, workspaceId: "demo" }] as const) {
    active = restricted;
    await page.goto("/?view=program-scope");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    if (page.viewportSize()!.width < 1024) await navigationToggle(page).press("Enter");
    await expect(page.getByRole("link", { name: "Program scope", exact: true })).toHaveCount(0);
  }
  expect(reads).toBe(operatorReads);
});

test("previews distinct coverage for entries with the same name and type before assigning the exact entry", async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  const internal: Entry = {
    ...environment, id: "21",
    description: `Internal deployments only.\n${"a".repeat(320)}`,
  };
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route(scopePath, (route) => route.fulfill({ json: { access: operator, entries: [environment, internal], nextBefore: null } }));
  const writes: Attach[] = [];
  await page.route(assignmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: operator, link: {
      ...historical, scopeEntry: internal, controlRevision: control.revision, linkedByMemberId: operator.memberId,
      linkedBy: person(operator.memberId, "Priya Shah"),
    } } });
  });
  const section = await openControl(page);
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
  const pickerTable = form.getByRole("table", { name: "Scope entries", exact: true });
  const submit = form.getByRole("button", { name: "Save scope assignment" });
  const firstCheckbox = pickerTable.getByRole("row").filter({ hasText: environment.description }).getByRole("checkbox");
  const secondCheckbox = pickerTable.getByRole("row").filter({ hasText: "Internal deployments only." }).getByRole("checkbox");
  await firstCheckbox.check();
  const preview = form.locator("#selected-scope-description");
  await expect(preview).toHaveText(environment.description);
  await expect(secondCheckbox).toBeEnabled();
  await firstCheckbox.uncheck();
  await secondCheckbox.check();
  await expect(preview).toBeVisible();
  await expect(preview).toHaveJSProperty("textContent", internal.description);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  expect(writes).toHaveLength(0);
  await submit.click();
  await expect(notifications(page).getByText("Scope entry assigned.")).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRevision: control.revision, scopeEntryId: internal.id,
  }]);
});

test("accepts the original assignment actor on an exact replay and drops history after an invalid receipt", async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route(scopePath, (route) => route.fulfill({ json: { access: operator, entries: [environment, system], nextBefore: null } }));
  let writes = 0;
  const saved = { ...historical, id: "40", controlRevision: 2 };
  await page.route(assignmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: [saved, historical], nextBefore: null } });
    writes += 1;
    return route.fulfill({ status: writes === 1 ? 200 : 201, json: { access: operator, link: saved } });
  });
  const section = await openControl(page);
  const form = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  await selectEntry(form, environment.name);
  await form.getByRole("button", { name: "Save scope assignment" }).click();
  await expect(notifications(page).getByText("Scope entry already assigned.")).toBeVisible();
  const rows = section.getByRole("list", { name: "Control scope assignments" }).getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await rows.first().getByRole("link", { name: environment.name }).click();
  const detailPeek = page.getByRole("dialog", { name: environment.name });
  await expect(detailPeek).toContainText("Dana Okafor");
  await expect(detailPeek).toContainText("Revision 2");
  await detailPeek.getByRole("button", { name: "Close" }).click();
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  await selectEntry(form, system.name);
  await form.getByRole("button", { name: "Save scope assignment" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Control unavailable" })).toBeVisible();
  await expect(section).toHaveCount(0);
});

test("an assignment the server already holds leaves the page on screen as it is and reads nothing", async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  await page.route(scopePath, (route) => route.fulfill({ json: { access: operator, entries: [environment, system, entity], nextBefore: null } }));
  const listed: Assignment[] = [
    { ...historical, controlRevision: control.revision },
    { ...historical, id: "30", scopeEntry: entity, controlRevision: control.revision },
  ];
  const cursors: Array<string | null> = [];
  const writes: Attach[] = [];
  await page.route(assignmentPath, (route) => {
    if (route.request().method() === "POST") {
      const input: Attach = route.request().postDataJSON();
      writes.push(input);
      return route.fulfill({ status: 200, json: { access: operator, link: listed.find(({ scopeEntry }) => scopeEntry.id === input.scopeEntryId) } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    const rest = listed.filter(({ id }) => before === null || BigInt(id) < BigInt(before));
    return route.fulfill({ json: { access: operator, links: rest.slice(0, 1), nextBefore: rest.length > 1 ? rest[0]!.id : null } });
  });
  async function assign(section: Locator, name: string) {
    await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
    await selectEntry(form, name);
    await form.getByRole("button", { name: "Save scope assignment" }).click();
    await expect(form).toBeHidden();
  }

  const section = await openControl(page);
  const rows = section.getByRole("list", { name: "Control scope assignments" });
  await expect(rows).toContainText(environment.name);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows).toContainText(entity.name);
  // The assignment is on the first page: a 200 moves no rows, so the second page stays on screen.
  await assign(section, environment.name);
  await expect(notifications(page).getByText("Scope entry already assigned.")).toBeVisible();
  await expect(rows).toContainText(entity.name);
  await expect(rows).not.toContainText(environment.name);
  await section.getByRole("button", { name: "Go to previous page" }).click();
  await expect(rows).toContainText(environment.name);
  // The answer to the write read nothing: only the walk between pages did.
  expect(cursors).toEqual([null, historical.id, null]);

  // The first page holds the assignment, so the same answer changes the row in place and reads nothing.
  await assign(section, environment.name);
  await expect(rows).toContainText(environment.name);
  await section.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows).toContainText(entity.name);
  expect(cursors).toEqual([null, historical.id, null, historical.id]);
  expect(writes.map(({ scopeEntryId }) => scopeEntryId)).toEqual([environment.id, environment.id]);
});

test("retires an entry from its detail with a required reason and lists open requests before confirming", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const retiredOn = "2026-12-31";
  let current: Entry = { ...environment, inScopeFrom: "2026-01-01" };
  const retirements: Array<Record<string, unknown>> = [];
  const filters: Array<string | null> = [];
  await page.route(scopePath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    filters.push(status);
    return route.fulfill({ json: { access: operator, entries: status === "retired" ? [] : [current, system], nextBefore: null } });
  });
  const period = { id: "7", inScopeFrom: "2026-01-01", enteredAt: "2026-01-01T08:11:35.777237Z",
    enteredByMemberId: "prior-operator", entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null,
    retirementReason: null };
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: { access: operator, entry: current,
    periods: [current.retiredOn ? { ...period, retiredOn, retiredAt: "2026-12-03T10:00:00Z",
      retiredByMemberId: operator.memberId, retirementReason: "Region closed." } : period] } }));
  await page.route("**/api/program/scope/22/revisions", (route) => route.fulfill({ json: { access: operator, revisions: [{
    revision: 1, name: current.name, description: current.description, revisedAt: current.createdAt,
    revisedByMemberId: current.createdByMemberId }], nextBefore: null } }));
  await page.route("**/api/program/scope/22/open-work", (route) => route.fulfill({ json: { access: operator,
    evidenceRequests: [{ id: "5", controlId: "12", controlTitle: control.title, assigneeMemberId: operator.memberId,
      prompt: "Send the deployment approvals.", dueOn: "2026-12-20" }], openEvidenceRequests: 1 } }));
  // A retirement sent too early stays pending, so the dialog stays busy and the test sees it.
  let releaseRetirement = () => {};
  const retirementReleased = new Promise<void>((resolve) => { releaseRetirement = () => resolve(); });
  await page.route("**/api/program/scope/22/retirement", async (route) => {
    const body = route.request().postDataJSON();
    retirements.push(body);
    await retirementReleased;
    current = { ...current, status: "retiring", retiredOn };
    return route.fulfill({ status: 201, json: { access: operator, entry: current } });
  });

  await page.goto("/?view=program-scope");
  const table = page.getByRole("table", { name: "Scope entries" });
  await expect(page.getByText("2 entries", { exact: true })).toBeVisible();
  await table.getByRole("link", { name: environment.name }).click();
  const peek = page.getByRole("dialog", { name: environment.name });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "In-scope periods" })).toBeVisible();
  await expect(peek.getByText("08:11:35.777237")).toHaveCount(0);
  await expect(peek.locator("code")).toHaveCount(0);
  await expect(peek).toContainText("Entered by Unknown member on 1 Jan 2026");
  await expect(peek).not.toContainText("prior-operator");

  await peek.getByRole("button", { name: `More actions for ${environment.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const dialog = page.getByRole("dialog", { name: `Retire ${environment.name}?` });
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await expect(dialog.getByRole("heading", { name: "Open evidence requests on assigned controls" })).toBeVisible();
  await expect(dialog.getByRole("list", { name: "Open evidence requests" })).toContainText(control.title);
  await dialog.getByRole("button", { name: "Retire entry" }).click();
  expect(retirements).toHaveLength(0);
  // While the field holds a date it rejects, it says why, in place of the form's own message for an empty day.
  const retiredOnField = dialog.getByLabel(/First day out of scope/);
  const emptyDayMessage = dialog.getByText("Choose the first day out of scope.");
  await expect(emptyDayMessage.first()).toBeVisible();
  await retiredOnField.fill("31 Feb 2026");
  await retiredOnField.press("Tab");
  await expect(retiredOnField).toHaveAttribute("aria-invalid", "true");
  await expect(emptyDayMessage).toHaveCount(0);
  await retiredOnField.fill("");
  await retiredOnField.press("Tab");
  await expect(emptyDayMessage.first()).toBeVisible();
  // Enter on text that is not a date sends nothing, even with an earlier day and the reason set.
  await retiredOnField.fill("2026-12-30");
  await retiredOnField.press("Tab");
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill(" Region closed. ");
  await retiredOnField.fill("abc");
  await retiredOnField.press("Enter");
  await retiredOnField.press("Enter");
  await expect(dialog.getByRole("button", { name: "Retire entry" })).toBeEnabled();
  expect(retirements).toHaveLength(0);
  await retiredOnField.fill(retiredOn);
  await retiredOnField.press("Tab");
  await expect(retiredOnField).toHaveValue("31 Dec 2026");
  releaseRetirement();
  await dialog.getByRole("button", { name: "Retire entry" }).click();
  await expect(dialog).toBeHidden();
  expect(retirements).toEqual([{
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    periodId: "7", retiredOn, reason: "Region closed.",
  }]);
  await expect(notifications(page).getByText(`${environment.name} retires on 31 Dec 2026.`)).toBeVisible();
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Retires on");
  await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(peek).toBeHidden();
  const retiringRow = table.getByRole("row").filter({ hasText: environment.name });
  await expect(retiringRow).toContainText("Retires on");
  await expect(retiringRow.locator(".oc-status-badge", { hasText: "Retires on" }).locator("time")).toHaveCount(0);
  await expect(retiringRow.locator('[data-status-form="plain"] time')).toHaveCount(1);

  await page.getByRole("combobox", { name: /^Show/ }).click();
  await page.getByRole("option", { name: "Retired", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No retired scope entries" })).toBeVisible();
  expect(filters).toContain("retired");
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("keeps the filter and selected entry in the URL, opens them on load and returns focus on back", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  const retired: Entry = { ...environment, status: "retired", inScopeFrom: "2026-01-01", retiredOn: "2026-11-01" };
  await page.route(scopePath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    return route.fulfill({ json: { access: operator, entries: status === "retired" ? [retired] : [system], nextBefore: null } });
  });
  const period = { id: "7", inScopeFrom: "2026-01-01", enteredAt: "2026-01-01T08:00:00Z", enteredByMemberId: "prior-operator",
    entryReason: null, retiredOn: "2026-11-01", retiredAt: "2026-10-20T08:00:00Z", retiredByMemberId: operator.memberId,
    retirementReason: "Region closed." };
  for (const entry of [retired, system]) {
    await page.route(`**/api/program/scope/${entry.id}`, (route) => route.fulfill({ json: { access: operator, entry,
      periods: [entry === retired ? period : { ...period, retiredOn: null, retiredAt: null, retiredByMemberId: null, retirementReason: null }] } }));
    await page.route(`**/api/program/scope/${entry.id}/revisions`, (route) => route.fulfill({ json: { access: operator,
      revisions: [{ revision: 1, name: entry.name, description: entry.description, revisedAt: entry.createdAt,
        revisedByMemberId: entry.createdByMemberId }], nextBefore: null } }));
  }
  await page.route(/\/api\/program\/scope\/99(?:\/|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto(`/?view=program-scope&show=retired&entry=${retired.id}`);
  const retiredPeek = page.getByRole("dialog", { name: retired.name });
  await expect(retiredPeek).toBeVisible();
  await retiredPeek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(retiredPeek).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/program-scope\?show=retired$/);
  await expect(page.getByRole("combobox", { name: /^Show/ })).toContainText("Retired");

  await page.getByRole("combobox", { name: /^Show/ }).click();
  await page.getByRole("option", { name: "Active and upcoming", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  const table = page.getByRole("table", { name: "Scope entries" });
  const row = table.getByRole("link", { name: system.name });
  await expect(row).toHaveAttribute("href", `/settings/program-scope?entry=${system.id}`);
  await row.focus();
  await row.press("Enter");
  await expect(page).toHaveURL(new RegExp(`[?&]entry=${system.id}$`));
  const systemPeek = page.getByRole("dialog", { name: system.name });
  await expect(systemPeek).toBeVisible();
  await expect(page.locator(`a[href="/settings/program-scope?entry=${system.id}"]`)).toHaveAttribute("aria-current", "true");

  await page.keyboard.press("Escape");
  await expect(systemPeek).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(row).toBeFocused();

  await page.goto("/?view=program-scope&entry=99");
  const missingPeek = page.getByRole("dialog", { name: "Scope entry" });
  await expect(missingPeek.getByRole("heading", { name: "Scope entry not found", level: 3 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Program scope unavailable" })).toHaveCount(0);
});

test("shows a scope entry retired on its first day without an inverted date range", async ({ page }) => {
  await mockSession(page);
  const startDay = "2026-12-05";
  let current: Entry = {
    ...system, id: "25", name: "Same-day billing test", description: "Added and retired on its first day.",
    inScopeFrom: startDay, retiredOn: null, status: "active", latestPeriodId: "9",
  };
  const oneDayRetired: Entry = {
    ...environment, id: "24", name: "One-day staging", description: "In scope for one day.",
    inScopeFrom: startDay, retiredOn: "2026-12-06", status: "retired", latestPeriodId: "10",
  };
  await page.route(scopePath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    const entries = status === "retired"
      ? (current.status === "retired" ? [current, oneDayRetired] : [oneDayRetired])
      : (current.status === "retired" ? [] : [current]);
    return route.fulfill({ json: { access: operator, entries, nextBefore: null } });
  });
  const period = {
    id: "9", inScopeFrom: startDay, enteredAt: "2026-12-05T09:00:00Z",
    enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"),
    entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null,
    retirementReason: null,
  };
  await page.route("**/api/program/scope/25", (route) => route.fulfill({ json: {
    access: operator, entry: current,
    periods: [current.retiredOn ? {
      ...period, retiredOn: current.retiredOn, retiredAt: "2026-12-05T09:05:00Z",
      retiredByMemberId: operator.memberId, retiredBy: person(operator.memberId, "Priya Shah"),
      retirementReason: "Added in error.",
    } : period],
  } }));
  await page.route("**/api/program/scope/25/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: current.name, description: current.description, revisedAt: current.createdAt,
      revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"),
    }],
    nextBefore: null,
  } }));
  await page.route("**/api/program/scope/25/open-work", (route) => route.fulfill({ json: {
    access: operator, evidenceRequests: [], openEvidenceRequests: 0,
  } }));
  await page.route("**/api/program/scope/25/retirement", (route) => {
    const body = route.request().postDataJSON() as { retiredOn: string };
    current = { ...current, status: "retired", retiredOn: body.retiredOn };
    return route.fulfill({ status: 201, json: { access: operator, entry: current } });
  });

  await page.goto("/?view=program-scope");
  const table = page.getByRole("table", { name: "Scope entries" });
  await table.getByRole("link", { name: current.name }).click();
  const detail = page.getByRole("dialog", { name: current.name });
  await expect(detail).toBeVisible();

  await detail.getByRole("button", { name: `More actions for ${current.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const dialog = page.getByRole("dialog", { name: `Retire ${current.name}?` });
  await dialog.getByLabel(/First day out of scope/).fill(startDay);
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill("Added in error.");
  await dialog.getByRole("button", { name: "Retire entry" }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page).getByText(`${current.name} is retired.`)).toBeVisible();

  await expect(detail).toContainText("Never in scope (retired 5 Dec 2026)");
  await expect(detail).not.toContainText("4 Dec 2026");
  await expect(detail.locator('time[datetime="2026-12-04"]')).toHaveCount(0);
  const periodsList = detail.getByRole("list", { name: "In-scope periods" });
  await expect(periodsList).toContainText("0 days in scope (retired 5 Dec 2026)");
  await expect(periodsList).toContainText("Out of scope from 5 Dec 2026");
  await expect(periodsList).not.toContainText("4 Dec 2026");

  await detail.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(detail).toBeHidden();
  await page.getByRole("combobox", { name: /^Show/ }).click();
  await page.getByRole("option", { name: "Retired", exact: true }).click();
  const sameDayRow = table.getByRole("row").filter({ hasText: current.name });
  await expect(sameDayRow).toContainText("0 days in scope (retired 5 Dec 2026)");
  await expect(sameDayRow).not.toContainText("4 Dec 2026");
  await expect(sameDayRow.locator('time[datetime="2026-12-05"]')).toBeVisible();
  const oneDayRow = table.getByRole("row").filter({ hasText: oneDayRetired.name });
  await expect(oneDayRow).toContainText("5 Dec 2026 – 5 Dec 2026");

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a re-entered entry whose latest period retired on its first day keeps its earlier days and is not called never in scope", async ({ page }) => {
  await mockSession(page);
  const reentered: Entry = {
    ...system, id: "26", name: "Billing service", description: "Invoicing.",
    inScopeFrom: "2026-06-01", retiredOn: "2026-06-01", status: "retired", latestPeriodId: "12",
  };
  await page.route(scopePath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    return route.fulfill({ json: { access: operator, entries: status === "retired" ? [reentered] : [], nextBefore: null } });
  });
  const retiredBy = { retiredByMemberId: operator.memberId, retiredBy: person(operator.memberId, "Priya Shah") };
  const period = {
    enteredAt: "2025-01-01T09:00:00Z", enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"), entryReason: null,
  };
  // Newest first, as the register lists them: the period re-entered and retired on 1 Jun 2026, then the one that held 2025.
  const periods = [
    { ...period, ...retiredBy, id: "12", inScopeFrom: "2026-06-01", retiredOn: "2026-06-01", retiredAt: "2026-06-01T09:05:00Z", retirementReason: "Added again in error." },
    { ...period, ...retiredBy, id: "11", inScopeFrom: "2025-01-01", retiredOn: "2026-01-01", retiredAt: "2025-12-31T09:05:00Z", retirementReason: "Replaced." },
  ];
  await page.route("**/api/program/scope/26", (route) => route.fulfill({ json: { access: operator, entry: reentered, periods } }));
  await page.route("**/api/program/scope/26/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: reentered.name, description: reentered.description, revisedAt: reentered.createdAt,
      revisedByMemberId: operator.memberId, revisedBy: person(operator.memberId, "Priya Shah"),
    }],
    nextBefore: null,
  } }));

  await page.goto("/?view=program-scope");
  await page.getByRole("combobox", { name: /^Show/ }).click();
  await page.getByRole("option", { name: "Retired", exact: true }).click();
  const table = page.getByRole("table", { name: "Scope entries" });
  const row = table.getByRole("row").filter({ hasText: reentered.name });
  await expect(row).toContainText("0 days in scope (retired 1 Jun 2026)");
  await expect(row).not.toContainText("Never in scope");
  await row.getByRole("link", { name: reentered.name }).click();

  const detail = page.getByRole("dialog", { name: reentered.name });
  await expect(detail).toBeVisible();
  await expect(page).toHaveTitle(/^Billing service · /);
  const text = await detail.innerText();
  expect(text.slice(0, text.indexOf("In-scope periods"))).toContain("1 Jan 2025 – 31 Dec 2025");
  const items = detail.getByRole("list", { name: "In-scope periods" }).getByRole("listitem");
  await expect(items).toHaveCount(2);
  await expect(items.nth(0)).toContainText("0 days in scope (retired 1 Jun 2026)");
  await expect(items.nth(1)).toContainText("1 Jan 2025 – 31 Dec 2025");
  await expect(detail).not.toContainText("Never in scope");
});

test("opens a full-width register without a placeholder, links rows to their peek URL, and closes on Back and Escape", async ({ page }) => {
  await mockSession(page);
  await page.route(scopePath, (route) => route.fulfill({ json: {
    access: operator, entries: [environment, system], nextBefore: null,
  } }));
  const period = {
    id: "7", inScopeFrom: environment.inScopeFrom, enteredAt: environment.createdAt,
    enteredByMemberId: environment.createdByMemberId, enteredBy: environment.createdBy,
    entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
  };
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: {
    access: operator, entry: environment, periods: [period],
  } }));
  await page.route("**/api/program/scope/22/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: environment.name, description: environment.description,
      revisedAt: environment.revisedAt, revisedByMemberId: environment.revisedByMemberId, revisedBy: environment.revisedBy,
    }],
    nextBefore: null,
  } }));

  await page.goto("/program-scope");
  const table = page.getByRole("table", { name: "Scope entries" });
  await expect(table).toBeVisible();
  await expect(page.getByRole("heading", { name: "Select a scope entry" })).toHaveCount(0);
  await expect(overlaysOverSettings(page)).toHaveCount(0);
  await expect(table.getByRole("button")).toHaveCount(0);

  const prodLink = table.getByRole("link", { name: environment.name, exact: true });
  const apiLink = table.getByRole("link", { name: system.name, exact: true });
  await expect(prodLink).toHaveAttribute("href", "/settings/program-scope?entry=22");
  await expect(apiLink).toHaveAttribute("href", "/settings/program-scope?entry=20");

  await prodLink.focus();
  await prodLink.press("Enter");
  await expect(page).toHaveURL(/\/settings\/program-scope\?entry=22$/);
  const peek = page.getByRole("dialog", { name: environment.name });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "In-scope periods" })).toBeVisible();
  await expect(peek.getByRole("heading", { name: "History" })).toHaveCount(0);
  await expect(peek.getByRole("button", { name: "Edit", exact: true })).toBeVisible();
  await expect(peek.getByRole("button", { name: `More actions for ${environment.name}` })).toBeVisible();
  await expect(page.locator('a[href="/settings/program-scope?entry=22"]')).toHaveAttribute("aria-current", "true");

  await page.goBack();
  await expect(peek).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(prodLink).toBeVisible();

  await prodLink.focus();
  await prodLink.press("Enter");
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(prodLink).toBeFocused();
});

test("a failed scope search shows none of the earlier rows and Retry reads the search from its first page", async ({ page }) => {
  await mockSession(page);
  const searches: URL[] = [];
  await page.route(scopePath, (route) => {
    const url = new URL(route.request().url());
    if (!url.searchParams.has("search")) {
      return route.fulfill({ json: { access: operator, entries: [environment, system], nextBefore: system.id } });
    }
    searches.push(url);
    return searches.length === 1
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ json: { access: operator, entries: [system], nextBefore: null } });
  });

  await page.goto("/program-scope");
  const table = page.getByRole("table", { name: "Scope entries" });
  await expect(table.getByRole("link", { name: environment.name, exact: true })).toBeVisible();
  const search = page.getByRole("searchbox", { name: "Search scope entries", exact: true });
  await search.fill("payments");
  await search.press("Enter");
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table).toHaveCount(0);

  await retry.click();
  await expect(table.getByRole("link", { name: system.name, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: environment.name, exact: true })).toHaveCount(0);
  expect(searches.map((url) => [url.searchParams.get("search"), url.searchParams.get("before")]))
    .toEqual([["payments", null], ["payments", null]]);
});

test("editing from the peek hides the peek, asks before discarding unsaved input, and refreshes the entry on save", async ({ page }) => {
  await mockSession(page);
  let current: Entry = { ...environment };
  let revisions = [{
    revision: 1, name: current.name, description: current.description,
    revisedAt: current.revisedAt, revisedByMemberId: current.revisedByMemberId, revisedBy: current.revisedBy,
  }];
  const writes: Array<Record<string, unknown>> = [];

  await page.route(scopePath, (route) => route.fulfill({ json: {
    access: operator, entries: [current], nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: {
    access: operator, entry: current,
    periods: [{
      id: "7", inScopeFrom: current.inScopeFrom, enteredAt: current.createdAt,
      enteredByMemberId: current.createdByMemberId, enteredBy: current.createdBy,
      entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
    }],
  } }));
  await page.route("**/api/program/scope/22/revisions", (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as { name: string; description: string; expectedRevision: number };
      writes.push(body);
      current = {
        ...current,
        name: body.name,
        description: body.description,
        revision: current.revision + 1,
        revisedAt: "2026-12-04T15:30:00Z",
        revisedByMemberId: operator.memberId,
        revisedBy: person(operator.memberId, "Priya Shah"),
      };
      revisions = [
        {
          revision: current.revision, name: current.name, description: current.description,
          revisedAt: current.revisedAt, revisedByMemberId: current.revisedByMemberId, revisedBy: current.revisedBy,
        },
        ...revisions,
      ];
      return route.fulfill({ status: 201, json: { access: operator, entry: current } });
    }
    return route.fulfill({ json: { access: operator, revisions, nextBefore: null } });
  });

  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: environment.name, exact: true });
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: "Edit", exact: true }).click();
  const editDrawer = page.getByRole("dialog", { name: `Edit ${environment.name}`, exact: true });
  await expect(editDrawer).toBeVisible();
  await expect(peek).toBeHidden();
  await expect(overlaysOverSettings(page)).toHaveCount(1);

  await editDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(editDrawer).toBeHidden();
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(editDrawer).toBeVisible();
  await editDrawer.getByRole("textbox", { name: /^Name/ }).fill("Draft rename");
  await editDrawer.getByRole("button", { name: "Cancel", exact: true }).click();

  const discardDialog = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Keep editing", exact: true }).click();
  await expect(discardDialog).toBeHidden();
  await expect(editDrawer.getByRole("textbox", { name: /^Name/ })).toHaveValue("Draft rename");

  await editDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(discardDialog).toBeVisible();
  await discardDialog.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(editDrawer).toBeHidden();
  await expect(peek).toBeVisible();
  expect(writes).toHaveLength(0);

  await peek.getByRole("button", { name: "Edit", exact: true }).click();
  await expect(editDrawer).toBeVisible();
  await editDrawer.getByRole("textbox", { name: /^Name/ }).fill("Production EU");
  await editDrawer.getByRole("textbox", { name: /^Description/ }).fill("European customer deployments.");
  await editDrawer.getByRole("button", { name: "Save revision", exact: true }).click();

  await expect(editDrawer).toBeHidden();
  expect(writes).toHaveLength(1);
  const updatedPeek = page.getByRole("dialog", { name: "Production EU" });
  await expect(updatedPeek).toBeVisible();
  await expect(updatedPeek.getByRole("list", { name: "History" }).getByRole("listitem")).toHaveCount(2);
});

test("retire dialog exposes an open-requests heading and Cancel closes without retiring", async ({ page }) => {
  await mockSession(page);
  let retirePosts = 0;
  await page.route(scopePath, (route) => route.fulfill({ json: {
    access: operator, entries: [environment], nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: {
    access: operator, entry: environment,
    periods: [{
      id: "7", inScopeFrom: environment.inScopeFrom, enteredAt: environment.createdAt,
      enteredByMemberId: environment.createdByMemberId, enteredBy: environment.createdBy,
      entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
    }],
  } }));
  await page.route("**/api/program/scope/22/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: environment.name, description: environment.description,
      revisedAt: environment.revisedAt, revisedByMemberId: environment.revisedByMemberId, revisedBy: environment.revisedBy,
    }],
    nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22/open-work", (route) => route.fulfill({ json: {
    access: operator, evidenceRequests: [], openEvidenceRequests: 0,
  } }));
  await page.route("**/api/program/scope/22/retirement", (route) => {
    retirePosts += 1;
    return route.fulfill({ status: 201, json: { access: operator, entry: environment } });
  });

  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: environment.name, exact: true });
  await expect(peek).toBeVisible();

  await peek.getByRole("button", { name: `More actions for ${environment.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();
  const dialog = page.getByRole("dialog", { name: `Retire ${environment.name}?` });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Open evidence requests on assigned controls" })).toBeVisible();
  const cancel = dialog.getByRole("button", { name: "Cancel", exact: true });
  await expect(cancel).toBeFocused();
  await cancel.click();
  await expect(dialog).toBeHidden();
  await expect(peek).toBeVisible();
  expect(retirePosts).toBe(0);
});

test("assigning a scope entry searches past the first page on the server and keeps the choice across filters", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockControlRecord(page);
  await page.route("**/api/controls", (route) => route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));

  const totalEntries = 35;
  const catalog: Entry[] = Array.from({ length: totalEntries }, (_, index) => {
    const id = totalEntries - index;
    const isTarget = id === 1;
    const kinds = ["system", "environment", "entity"] as const;
    return {
      ...environment,
      id: String(id),
      kind: isTarget ? "system" : kinds[index % kinds.length]!,
      name: isTarget ? "Legacy clearinghouse vault" : `Scope entry ${String(id).padStart(2, "0")}`,
      description: isTarget
        ? "Batch settlement vault past the first page."
        : `Registered scope boundary ${id}.`,
    };
  });
  const target = catalog.at(-1)!;
  const scopeRequests: URL[] = [];
  await page.route(scopePath, (route) => {
    const url = new URL(route.request().url());
    scopeRequests.push(url);
    const paged = filterScopeEntries(catalog, route.request().url());
    return route.fulfill({ json: { access: operator, ...paged } });
  });
  const writes: Attach[] = [];
  await page.route(assignmentPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, links: [], nextBefore: null } });
    const body: Attach = route.request().postDataJSON();
    writes.push(body);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        link: {
          ...historical,
          id: "41",
          controlRevision: control.revision,
          scopeEntry: target,
          linkedByMemberId: operator.memberId,
          linkedBy: person(operator.memberId, "Priya Shah"),
        },
      },
    });
  });

  const section = await openControl(page);
  await section.getByRole("button", { name: "Assign scope entry", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Assign scope entry", exact: true });
  const pickerTable = form.getByRole("table", { name: "Scope entries", exact: true });
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(30);
  await expect(pickerTable.getByRole("checkbox", { name: target.name, exact: true })).toHaveCount(0);

  // Column headings describe scope entries rather than generic Record/Result/Date.
  const headers = (await pickerTable.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  const isNarrow = page.viewportSize()!.width < 640;
  expect(headers).toEqual(isNarrow ? ["Scope entry"] : ["Scope entry", "Description", "Added"]);

  // Picking a Type filter sends kind=system to the server, then clearing restores page 1.
  const typeFilter = form.getByRole("combobox", { name: "Type", exact: true });
  await typeFilter.click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  if (await page.getByRole("option").first().isVisible().catch(() => false)) {
    await page.keyboard.press("Escape");
  }
  await expect(page.getByRole("option")).toHaveCount(0);
  await expect.poll(() => scopeRequests.some((url) => url.searchParams.get("kind") === "system")).toBe(true);
  await typeFilter.click();
  await page.getByRole("option", { name: "System", exact: true }).click();
  if (await page.getByRole("option").first().isVisible().catch(() => false)) {
    await page.keyboard.press("Escape");
  }
  await expect(page.getByRole("option")).toHaveCount(0);
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(30);

  const search = form.getByRole("searchbox", { name: "Search scope entries", exact: true });
  await search.fill("clearinghouse");
  await search.press("Enter");
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(1);
  await expect(pickerTable.getByRole("checkbox", { name: target.name, exact: true })).toBeVisible();
  expect(scopeRequests.some((url) => url.searchParams.get("search") === "clearinghouse")).toBe(true);

  await pickerTable.getByRole("checkbox", { name: target.name, exact: true }).check();
  await expect(trayCount(form)).toHaveText("1 of 20 selected");
  await showTrayItems(form);
  await expect(form.getByLabel("Selected items", { exact: true })).toContainText(target.name);

  // Clearing the search returns page 1 while preserving the chosen entry from beyond page 1.
  await search.fill("");
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(30);
  await expect(trayCount(form)).toHaveText("1 of 20 selected");
  await expect(form.locator("#selected-scope-description")).toHaveText(target.description);

  await form.getByRole("button", { name: "Save scope assignment", exact: true }).click();
  await expect(notifications(page).getByText("Scope entry assigned.")).toBeVisible();
  expect(writes).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    expectedRevision: control.revision,
    scopeEntryId: target.id,
  }]);
});

test("corrects a scope entry's first in-scope day with a required reason, retries canonically, and keeps correction history", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  let singleEntry: Entry = { ...environment, inScopeFrom: "2026-12-01" };
  let singlePeriod = {
    id: "7", inScopeFrom: "2026-12-01", enteredAt: environment.createdAt,
    enteredByMemberId: environment.createdByMemberId, enteredBy: environment.createdBy,
    entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
  };
  let singleCorrections: Array<{
    id: string; periodId: string; previousInScopeFrom: string; inScopeFrom: string; reason: string;
    correctedAt: string; correctedByMemberId: string; correctedBy: ReturnType<typeof person>;
  }> = [];

  const multiEntry: Entry = {
    ...system, id: "25", name: "Warehouse", description: "Regional warehouse.",
    status: "active", latestPeriodId: "12", inScopeFrom: "2026-10-01", retiredOn: null,
  };
  const multiFirstPeriod = {
    id: "5", inScopeFrom: "2026-06-01", enteredAt: "2026-06-01T09:00:00Z",
    enteredByMemberId: environment.createdByMemberId, enteredBy: environment.createdBy,
    entryReason: null, retiredOn: "2026-06-01", retiredAt: "2026-06-01T12:00:00Z",
    retiredByMemberId: environment.createdByMemberId, retiredBy: environment.createdBy, retirementReason: "Paused.",
  };
  const multiSecondPeriod = {
    id: "12", inScopeFrom: "2026-10-01", enteredAt: "2026-10-01T09:00:00Z",
    enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"),
    entryReason: "Reopened.", retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
  };

  const singleWrites: CorrectFirstDay[] = [];
  const multiWrites: CorrectFirstDay[] = [];
  let multiDetailReads = 0;

  await page.route(scopePath, (route) => route.fulfill({ json: {
    access: operator, entries: [multiEntry, singleEntry], nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: {
    access: operator, entry: singleEntry, periods: [singlePeriod],
    firstPeriod: singlePeriod, firstDayCorrections: singleCorrections,
  } }));
  await page.route("**/api/program/scope/22/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: singleEntry.name, description: singleEntry.description,
      revisedAt: singleEntry.revisedAt, revisedByMemberId: singleEntry.revisedByMemberId, revisedBy: singleEntry.revisedBy,
    }],
    nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22/first-day", (route) => {
    const body: CorrectFirstDay = route.request().postDataJSON();
    singleWrites.push(body);
    if (singleWrites.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    const previous = singlePeriod.inScopeFrom;
    singleEntry = { ...singleEntry, inScopeFrom: body.inScopeFrom };
    singlePeriod = { ...singlePeriod, inScopeFrom: body.inScopeFrom };
    singleCorrections = [{
      id: "91", periodId: body.periodId, previousInScopeFrom: previous, inScopeFrom: body.inScopeFrom,
      reason: body.reason, correctedAt: "2026-12-08T14:00:00Z",
      correctedByMemberId: body.memberId, correctedBy: person(body.memberId, "Priya Shah"),
    }, ...singleCorrections];
    return route.fulfill({ status: 201, json: { access: operator, entry: singleEntry } });
  });

  await page.route("**/api/program/scope/25", (route) => {
    multiDetailReads += 1;
    return route.fulfill({ json: {
      access: operator, entry: multiEntry, periods: [multiSecondPeriod, multiFirstPeriod],
      firstPeriod: multiFirstPeriod, firstDayCorrections: [],
    } });
  });
  await page.route("**/api/program/scope/25/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: multiEntry.name, description: multiEntry.description,
      revisedAt: multiEntry.revisedAt, revisedByMemberId: multiEntry.revisedByMemberId, revisedBy: multiEntry.revisedBy,
    }],
    nextBefore: null,
  } }));
  await page.route("**/api/program/scope/25/first-day", (route) => {
    const body: CorrectFirstDay = route.request().postDataJSON();
    multiWrites.push(body);
    return route.fulfill({ status: 409, json: { error: "period_changed" } });
  });

  await page.goto("/program-scope?entry=22");
  const peek = page.getByRole("dialog", { name: environment.name, exact: true });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("heading", { name: "First-day corrections" })).toHaveCount(0);

  // Open correction dialog from More actions.
  await peek.getByRole("button", { name: `More actions for ${environment.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Correct first day in scope" });
  await expect(dialog).toBeVisible();
  await expect(peek).toBeHidden();
  await expect(dialog.getByLabel(/First day in scope/)).toHaveValue("1 Dec 2026");
  const dialogScan = await scanAccessibility(page, (axe) =>
    axe.include("form.oc-dialog-form").withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(dialogScan.violations.map(({ id }) => id)).toEqual([]);

  // Unchanged date and blank reason are caught inline before posting, moving focus to the first invalid field.
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  expect(singleWrites).toHaveLength(0);
  await expect(dialog.getByLabel(/First day in scope/)).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.getByRole("textbox", { name: /^Reason/ })).toHaveAttribute("aria-invalid", "true");
  await expect(dialog.getByLabel(/First day in scope/)).toBeFocused();

  // Fixing the date while leaving reason blank moves focus to Reason on submit.
  await dialog.getByLabel(/First day in scope/).fill("2025-01-01");
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  expect(singleWrites).toHaveLength(0);
  await expect(dialog.getByRole("textbox", { name: /^Reason/ })).toBeFocused();

  // Fill trimmed reason; retry after 503 preserves exact requestId.
  const dialogAlert = (target: Locator) =>
    target.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill("  Recorded after FY25 audit period started.  ");
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  await expect(dialogAlert(dialog)).toBeVisible();
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page).filter({ hasText: /1 Jan 2025/ })).toBeVisible();
  expect(singleWrites).toHaveLength(2);
  expect(singleWrites[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    periodId: "7",
    expectedInScopeFrom: "2026-12-01",
    inScopeFrom: "2025-01-01",
    reason: "Recorded after FY25 audit period started.",
  });
  expect(singleWrites[1]).toEqual(singleWrites[0]);

  // Peek updates in place and shows the First-day corrections history block with actor name and reason.
  await expect(peek.locator('time[datetime="2025-01-01"]').first()).toBeVisible();
  const correctionsList = peek.getByRole("list", { name: "First-day corrections", exact: true });
  await expect(correctionsList).toBeVisible();
  await expect(correctionsList.locator('time[datetime="2026-12-01"]')).toHaveCount(1);
  await expect(correctionsList.locator('time[datetime="2025-01-01"]')).toHaveCount(1);
  await expect(correctionsList).toContainText("Corrected by Priya Shah");
  await expect(correctionsList).not.toContainText(operator.memberId);
  await expect(correctionsList).toContainText("Recorded after FY25 audit period started.");
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

  await peek.getByRole("button", { name: "Back to Program scope", exact: true }).click();
  await expect(peek).toBeHidden();
  const updatedRow = page.getByRole("table", { name: "Scope entries", exact: true })
    .getByRole("row")
    .filter({ hasText: environment.name });
  await expect(updatedRow.locator('time[datetime="2025-01-01"]')).toBeVisible();

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);

  // On a multi-period entry, the dialog targets firstPeriod (period 5, retired 2026-06-01), enforces
  // the retirement upper bound inline, and surfaces a 409 period_changed conflict clearly.
  await page.goto("/program-scope?entry=25");
  const multiPeek = page.getByRole("dialog", { name: multiEntry.name, exact: true });
  await expect(multiPeek).toBeVisible();
  await multiPeek.getByRole("button", { name: `More actions for ${multiEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  const multiDialog = page.getByRole("dialog", { name: "Correct first day in scope" });
  await expect(multiDialog).toBeVisible();
  await expect(multiPeek).toBeHidden();
  await expect(multiDialog.getByLabel(/First day in scope/)).toHaveValue("1 Jun 2026");
  await multiDialog.getByLabel(/First day in scope/).fill("2026-06-02");
  await multiDialog.getByRole("textbox", { name: /^Reason/ }).fill("Moved past retirement.");
  await multiDialog.getByRole("button", { name: "Save correction", exact: true }).click();
  expect(multiWrites).toHaveLength(0);
  await expect(multiDialog.getByLabel(/First day in scope/)).toHaveAttribute("aria-invalid", "true");

  await multiDialog.getByLabel(/First day in scope/).fill("2026-01-01");
  await multiDialog.getByRole("textbox", { name: /^Reason/ }).fill("Operating since January.");
  await multiDialog.getByRole("button", { name: "Save correction", exact: true }).click();
  expect(multiWrites).toEqual([{
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    periodId: "5",
    expectedInScopeFrom: "2026-06-01",
    inScopeFrom: "2026-01-01",
    reason: "Operating since January.",
  }]);
  await expect(dialogAlert(multiDialog)).toBeVisible();
  // Closing after a 409 period_changed conflict refreshes the entry detail so reopening uses fresh period data.
  const readsBeforeClose = multiDetailReads;
  await multiDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(multiDialog).toBeHidden();
  await expect.poll(() => multiDetailReads).toBeGreaterThan(readsBeforeClose);
});

test("resets the correction dialog state when Back or Forward changes the selected scope entry", async ({ page }) => {
  await mockSession(page);
  const firstEntry: Entry = { ...environment, inScopeFrom: "2026-12-01" };
  const firstPeriod = {
    id: "7", inScopeFrom: "2026-12-01", enteredAt: firstEntry.createdAt,
    enteredByMemberId: firstEntry.createdByMemberId, enteredBy: firstEntry.createdBy,
    entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
  };
  const secondEntry: Entry = {
    ...system, id: "25", name: "Warehouse", description: "Regional warehouse.",
    status: "active", latestPeriodId: "12", inScopeFrom: "2026-10-01", retiredOn: null,
  };
  const secondPeriod = {
    id: "12", inScopeFrom: "2026-10-01", enteredAt: "2026-10-01T09:00:00Z",
    enteredByMemberId: operator.memberId, enteredBy: person(operator.memberId, "Priya Shah"),
    entryReason: null, retiredOn: null, retiredAt: null, retiredByMemberId: null, retiredBy: null, retirementReason: null,
  };
  let secondDetailReads = 0;

  await page.route(scopePath, (route) => route.fulfill({ json: {
    access: operator, entries: [secondEntry, firstEntry], nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22", (route) => route.fulfill({ json: {
    access: operator, entry: firstEntry, periods: [firstPeriod], firstPeriod, firstDayCorrections: [],
  } }));
  await page.route("**/api/program/scope/22/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: firstEntry.name, description: firstEntry.description,
      revisedAt: firstEntry.revisedAt, revisedByMemberId: firstEntry.revisedByMemberId, revisedBy: firstEntry.revisedBy,
    }],
    nextBefore: null,
  } }));
  await page.route("**/api/program/scope/22/first-day", (route) =>
    route.fulfill({ status: 409, json: { error: "period_changed" } }));
  await page.route("**/api/program/scope/25", (route) => {
    secondDetailReads += 1;
    return route.fulfill({ json: {
      access: operator, entry: secondEntry, periods: [secondPeriod], firstPeriod: secondPeriod, firstDayCorrections: [],
    } });
  });
  await page.route("**/api/program/scope/25/revisions", (route) => route.fulfill({ json: {
    access: operator,
    revisions: [{
      revision: 1, name: secondEntry.name, description: secondEntry.description,
      revisedAt: secondEntry.revisedAt, revisedByMemberId: secondEntry.revisedByMemberId, revisedBy: secondEntry.revisedBy,
    }],
    nextBefore: null,
  } }));

  const dialogAlert = (target: Locator) =>
    target.locator('[role="alert"]:not([data-astryx-modal-live-region])').filter({ hasText: /\S/ });
  const dialog = page.getByRole("dialog", { name: "Correct first day in scope" });

  await page.goto("/program-scope");
  const table = page.getByRole("table", { name: "Scope entries" });
  await table.getByRole("link", { name: firstEntry.name, exact: true }).click();
  const firstPeek = page.getByRole("dialog", { name: firstEntry.name, exact: true });
  await expect(firstPeek).toBeVisible();

  // Open the correction dialog and populate error + stale-conflict state via a 409 response.
  await firstPeek.getByRole("button", { name: `More actions for ${firstEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByLabel(/First day in scope/).fill("2025-01-01");
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill("Earlier start.");
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  await expect(dialogAlert(dialog)).toBeVisible();

  // Leaving via Browser Back and returning via Browser Forward must not reopen the dialog or keep stale error state.
  await page.goBack();
  await expect(page).toHaveURL(/\/program-scope$/);
  await expect(firstPeek).toBeHidden();
  await expect(dialog).toBeHidden();

  await page.goForward();
  await expect(page).toHaveURL(/\/program-scope\?entry=22$/);
  await expect(firstPeek.getByRole("button", { name: `More actions for ${firstEntry.name}` })).toBeVisible();
  await expect(dialog).toBeHidden();

  // Reopen, trigger the 409 state again, leave via Browser Back, and open a different entry.
  await firstPeek.getByRole("button", { name: `More actions for ${firstEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialogAlert(dialog)).toHaveCount(0);
  await dialog.getByLabel(/First day in scope/).fill("2025-01-01");
  await dialog.getByRole("textbox", { name: /^Reason/ }).fill("Earlier start.");
  await dialog.getByRole("button", { name: "Save correction", exact: true }).click();
  await expect(dialogAlert(dialog)).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/program-scope$/);
  await expect(firstPeek).toBeHidden();

  await table.getByRole("link", { name: secondEntry.name, exact: true }).click();
  await expect(page).toHaveURL(/\/program-scope\?entry=25$/);
  const secondPeek = page.getByRole("dialog", { name: secondEntry.name, exact: true });
  await expect(secondPeek.getByRole("button", { name: `More actions for ${secondEntry.name}` })).toBeVisible();
  await expect(dialog).toBeHidden();

  // Opening and cancelling the dialog on the new entry carries no error alert and does not trigger a stale-conflict reload.
  const readsBeforeOpen = secondDetailReads;
  await secondPeek.getByRole("button", { name: `More actions for ${secondEntry.name}` }).click();
  await page.getByRole("menuitem", { name: "Correct first day in scope", exact: true }).click();
  await expect(dialog).toBeVisible();
  await expect(dialogAlert(dialog)).toHaveCount(0);
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(secondDetailReads).toBe(readsBeforeOpen);
});
