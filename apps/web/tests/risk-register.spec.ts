import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Risk as DecodedRisk, RiskException } from "../src/risk-register/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { fieldError } from "./support/fields";
import { expectOneToastOnly, notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

type Risk = Omit<DecodedRisk, "exceptions" | "acceptance" | "ownerAcceptance"> & {
  exceptions?: RiskException[];
  acceptance?: DecodedRisk["acceptance"];
  ownerAcceptance?: DecodedRisk["ownerAcceptance"];
};
type CreateRisk = components["schemas"]["CreateProgramRisk"];
type ReviseRisk = components["schemas"]["ReviseProgramRisk"];
type ScopeEntry = components["schemas"]["ScopeEntry"];
const riskPath = /\/api\/program\/risks(?:\?|$)/;
const scopePath = /\/api\/program\/scope(?:\?|$)/;
const revisionsPath = /\/api\/program\/risks\/(29|32)\/revisions(?:\?|$)/;
const operator = { workspaceId: "risk-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const owner = "risk-owner";
const original: Risk = {
  id: "29", title: "Restore job can miss its window", riskStatement: "A stalled job can delay data recovery.",
  ownerMemberId: "former-operator", ownerActive: false, scopeEntries: [], likelihood: null, impact: null, treatment: null,
  createdAt: "2026-12-01T10:11:12.123456Z", createdByMemberId: "original-recorder",
  revision: 1, revisedAt: "2026-12-01T10:11:12.123456Z", revisedByMemberId: "original-recorder",
};
const publicEntry: ScopeEntry = {
  id: "22", kind: "system", name: "Payments", description: "Processes customer payments.",
  createdAt: original.createdAt, createdByMemberId: operator.memberId,
};
const internalEntry: ScopeEntry = {
  ...publicEntry, id: "20", description: `Processes internal reimbursements.\n${"a".repeat(320)}`,
};
const namingExceptions: RiskException[] = [
  { id: "7", checkId: "check-42", checkTitle: "Branch protection on main", state: "approved", expiresAt: "2027-01-14T00:00:00Z",
    singleOperator: true },
  { id: "9", checkId: "check-57", checkTitle: "Restore drill is reviewed", state: "pending", expiresAt: "2027-02-02T00:00:00Z",
    singleOperator: false },
  { id: "11", checkId: "check-61", checkTitle: "Signed commits are required", state: "rejected", expiresAt: "2027-03-09T00:00:00Z",
    singleOperator: false },
  { id: "12", checkId: "check-70", checkTitle: "Dependency review gate", state: "expired", expiresAt: "2026-11-20T00:00:00Z",
    singleOperator: false },
];

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined = () => operator) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) => {
    const url = new URL(route.request().url());
    expect(url.searchParams.get("role")).toBe("operator");
    expect(url.searchParams.get("memberId")).toBe(getAccess()?.memberId);
    expect(url.searchParams.get("workspaceId")).toBe(getAccess()?.workspaceId);
    return route.fulfill({ json: memberPage(getAccess(), [[owner, "Lena Fischer"]]) });
  });
}

const names: Record<string, string> = { "fixture-operator": "Priya Shah", "risk-owner": "Lena Fischer" };

/** The risk a write returns, naming its people the way the API does. */
function report(input: CreateRisk, entries: ScopeEntry[] = [], overrides: Partial<Risk> = {}): Risk {
  const risk = recorded(input, entries, overrides);
  return {
    ...risk,
    owner: person(risk.ownerMemberId, names[risk.ownerMemberId] ?? "", risk.ownerActive),
    createdBy: person(risk.createdByMemberId, names[risk.createdByMemberId] ?? ""),
    revisedBy: person(risk.revisedByMemberId, names[risk.revisedByMemberId] ?? ""),
  };
}

function recorded(input: CreateRisk, entries: ScopeEntry[], overrides: Partial<Risk>): Risk {
  return {
    id: "32", title: input.title, riskStatement: input.riskStatement, ownerMemberId: input.ownerMemberId,
    ownerActive: true, createdAt: original.createdAt, createdByMemberId: input.memberId,
    revision: 1, revisedAt: original.createdAt, revisedByMemberId: input.memberId,
    likelihood: input.likelihood ?? null, impact: input.impact ?? null, treatment: input.treatment ?? null,
    scopeEntries: entries.map(({ id, kind, name }) => ({ id, kind, name })), ...overrides,
  };
}

async function openForm(page: Page) {
  await page.getByRole("button", { name: "Add risk", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Add risk", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function selectOption(page: Page, form: Locator, field: RegExp, option: string | RegExp) {
  await form.getByRole("combobox", { name: field }).click();
  await page.getByRole("option", typeof option === "string" ? { name: option, exact: true } : { name: option }).click();
}

test("opens a risk in a side peek from the table, closes it, and navigates to the full risk record with tabs", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const assessed: Risk = {
    ...original,
    ownerMemberId: owner,
    ownerActive: true,
    createdByMemberId: operator.memberId,
    revisedByMemberId: operator.memberId,
    owner: person(owner, "Lena Fischer"),
    createdBy: person(operator.memberId, "Priya Shah"),
    revisedBy: person(operator.memberId, "Priya Shah"),
    likelihood: "high",
    impact: "medium",
    treatment: { strategy: "mitigate", rationale: "Run monthly restore drills." },
    scopeEntries: [{ id: publicEntry.id, kind: publicEntry.kind, name: publicEntry.name }],
    exceptions: namingExceptions.slice(0, 1),
  };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [assessed], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(revisionsPath, (route) =>
    route.fulfill({ json: { access: operator, revisions: [assessed], nextBefore: null } }));

  await page.goto("/risk-register");
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(table).toBeVisible();
  const titleLink = table.getByRole("link", { name: assessed.title, exact: true });
  await expect(titleLink).toBeVisible();
  // No raw scope or record ID chips in the register row.
  await expect(table.locator("code")).toHaveCount(0);
  await expect(table).toContainText("Lena Fischer");
  await expect(table).toContainText("High");
  await expect(table).toContainText("Medium");
  await expect(table).toContainText("Mitigate");

  const narrow = (page.viewportSize()?.width ?? 1440) < 640;
  if (narrow) {
    // Below 640 px a heavy record title links straight to its full record page.
    await expect(titleLink).toHaveAttribute("href", "/risk-register?risk=29");
    await titleLink.click();
    await expect(page).toHaveURL("/risk-register?risk=29");
  } else {
    // At 640 px and wider, clicking the row title opens the peek beside the list and pushes URL state.
    await expect(titleLink).toHaveAttribute("href", /\/risk-register\?peek=risk(%3A|:)29$/);
    await titleLink.click();
    await expect(page).toHaveURL(/\/risk-register\?peek=risk(%3A|:)29$/);
    const peek = page.getByRole("dialog", { name: assessed.title, exact: true });
    await expect(peek).toBeVisible();
    await expect(peek).toContainText("Lena Fischer");
    await expect(peek).toContainText(publicEntry.name);
    await expect(peek.locator("code")).toHaveCount(0);
    await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute("href", "/risk-register?risk=29");

    // Closing the peek returns to the register URL without the peek parameter.
    await page.keyboard.press("Escape");
    await expect(peek).toHaveCount(0);
    await expect(page).toHaveURL("/risk-register");

    // Reopen peek and follow Open full record to the risk page.
    await titleLink.click();
    await expect(peek).toBeVisible();
    await peek.getByRole("link", { name: "Open full record", exact: true }).click();
    await expect(page).toHaveURL("/risk-register?risk=29");
  }

  // Full risk record page: breadcrumb back to register, H1 title, Reassess risk primary, tabs.
  await expect(page.getByRole("heading", { name: assessed.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risk register", exact: true }))
    .toHaveAttribute("href", "/risk-register");
  await expect(page.getByRole("button", { name: "Reassess risk", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Treatment controls", exact: true })).toBeVisible();

  // Switch tabs and verify URL keeps the active tab.
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page).toHaveURL("/risk-register?risk=29&tab=details");
  await expect(page.getByRole("region", { name: "Scope entries", exact: true })).toContainText(publicEntry.name);
  await expect(page.locator("code")).toHaveCount(0);

  await page.getByRole("button", { name: /^History/ }).click();
  await expect(page).toHaveURL("/risk-register?risk=29&tab=history");
  await expect(page.getByRole("list", { name: "Risk revisions" })).toContainText("Revision 1");

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("records qualitative risk and treatment in a FormDrawer with RecordPicker scope choices and canonical retry", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const writes: CreateRisk[] = [];
  const catalogCursors: Array<string | null> = [];
  const riskCursors: Array<string | null> = [];
  let receipt: Risk | undefined;
  await page.route("**/api/program/risks/32/revisions", (route) =>
    route.fulfill({ json: { access: operator, revisions: receipt ? [receipt] : [], nextBefore: null } }));
  await page.route(scopePath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    catalogCursors.push(before);
    return route.fulfill({ json: {
      access: operator, entries: before ? [internalEntry] : [publicEntry], nextBefore: before ? null : publicEntry.id,
    } });
  });
  await page.route(riskPath, (route) => {
    if (route.request().method() === "POST") {
      const body: CreateRisk = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      receipt = report(body, [internalEntry, publicEntry]);
      return route.fulfill({ status: 200, json: { access: operator, risk: receipt } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    riskCursors.push(before);
    return route.fulfill({ json: {
      access: operator,
      risks: before ? [{ ...original, id: "17", title: "Older recorded risk" }] : [original],
      nextBefore: before ? null : original.id,
    } });
  });
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "Risk register", exact: true, level: 1 })).toBeVisible();
  const compact = page.viewportSize()!.width < 1024;
  if (compact) await page.getByRole("button", { name: "Open navigation" }).press("Enter");
  const nav = compact ? page.getByRole("dialog", { name: "Navigation" }) : page.getByRole("navigation", { name: "Workspace navigation" });
  await expect(nav.getByRole("link", { name: "Risk register", exact: true })).toHaveAttribute("href", "/risk-register");
  if (compact) {
    await page.keyboard.press("Escape");
    await expect(nav).toBeHidden();
  }
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill(" Payments outage ");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill(" Late failover can interrupt settlements. ");
  await selectOption(page, form, /^Risk owner/, /^Lena Fischer/);
  expect(catalogCursors).toHaveLength(0);

  // Open the shared RecordPicker for scope entries: names and descriptions, no raw IDs.
  await form.getByRole("button", { name: "Choose scope entries", exact: true }).click();
  const pickerRegion = form.getByRole("region", { name: "Choose scope entries" });
  await expect(pickerRegion).toBeVisible();
  await pickerRegion.getByRole("button", { name: "Load more scope entries", exact: true }).click();
  await expect(pickerRegion).not.toContainText("System · 22");
  await expect(pickerRegion).not.toContainText("System · 20");
  await pickerRegion.getByRole("checkbox", { name: "Select all 2 shown" }).check();
  await expect(form.getByRole("region", { name: "Selected items" })).toContainText("2 of 30 selected");

  await selectOption(page, form, /^Likelihood/, "High");
  await selectOption(page, form, /^Impact/, "Medium");
  await selectOption(page, form, /^Treatment strategy/, "Mitigate");
  const submit = form.getByRole("button", { name: "Save risk", exact: true });
  await submit.click();
  await expect(fieldError(form, "Enter a rationale")).toBeVisible();
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toHaveCount(0);
  expect(writes).toHaveLength(0);
  await form.getByRole("textbox", { name: /^Treatment rationale/ }).fill(" Add a failover exercise. ");
  await submit.click();
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText("Could not save the risk.");
  await form.getByRole("textbox", { name: /^Title/ }).fill("Payments outage");
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toHaveCount(0);
  await submit.click();
  await expect(notifications(page).getByText("Risk saved.")).toBeVisible();
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    title: "Payments outage", riskStatement: "Late failover can interrupt settlements.", ownerMemberId: owner,
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-f0-9]{32}$/),
    scopeEntryIds: [internalEntry.id, publicEntry.id], likelihood: "high", impact: "medium",
    treatment: { strategy: "mitigate", rationale: "Add a failover exercise." },
  });
  expect(writes[1]).toEqual(writes[0]);
  expect(catalogCursors.filter((cursor) => cursor !== null)).toEqual([publicEntry.id]);

  const table = page.getByRole("table", { name: "Recorded risks" });
  const saved = table.getByRole("row").filter({ hasText: "Payments outage" });
  await expect(saved).toContainText("Lena Fischer");
  await expect(saved).not.toContainText(owner);
  await expect(saved).toContainText("High");
  await expect(saved).toContainText("Medium");
  await expect(saved).toContainText("Mitigate");
  await expect(table.getByRole("row").filter({ hasText: original.title })).toContainText("No longer an operator");
  await page.getByRole("button", { name: "Load older risks", exact: true }).click();
  await expect(table).toContainText("Older recorded risk");
  expect(riskCursors.filter((cursor) => cursor !== null)).toEqual([original.id]);
  await expect(saved).toBeVisible();
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("lists the check exceptions that name a risk on the Exceptions tab and links each to its check", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const named: Risk = { ...original, exceptions: namingExceptions };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [named, { ...original, id: "28", title: "Backups are never restored" }], nextBefore: null } }));
  await page.goto("/risk-register?risk=29&tab=exceptions");
  const exceptions = page.getByRole("list", { name: "Check exceptions" });
  await expect(exceptions).toBeVisible();
  await expect(exceptions.getByRole("listitem")).toHaveCount(namingExceptions.length);
  const links = exceptions.getByRole("link");
  await expect(links).toHaveCount(namingExceptions.length);
  for (const [index, exception] of namingExceptions.entries()) {
    const href = await links.nth(index).getAttribute("href");
    const target = new URL(href ?? "", "http://localhost");
    expect(target.pathname).toBe("/evidence");
    expect(Object.fromEntries(target.searchParams)).toEqual({ check: exception.checkId });
    await expect(links.nth(index)).toHaveText(exception.checkTitle);
  }
  // A rejected exception never took effect, so its row carries no date.
  const dated = namingExceptions.filter(({ state }) => state !== "rejected");
  const dates = exceptions.locator("time");
  await expect(dates).toHaveCount(dated.length);
  for (const [index, exception] of dated.entries()) {
    await expect(dates.nth(index)).toHaveAttribute("datetime", exception.expiresAt);
  }
  await expect(exceptions).not.toContainText(/\d{4}-\d{2}-\d{2}T/);
  // Only the exception approved without an independent approver carries the mark.
  const marked = exceptions.getByRole("listitem").filter({ hasText: "No independent approver" });
  await expect(marked).toHaveCount(1);
  await expect(marked).toContainText(namingExceptions[0]!.checkTitle);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("tells a check exception that lapsed undecided from one that expired after approval", async ({ page }) => {
  await mockSession(page);
  const ranOut: RiskException = { id: "12", checkId: "check-70", checkTitle: "Dependency review gate", state: "expired", expiresAt: "2026-11-20T00:00:00Z",
    singleOperator: false };
  const never: RiskException = { id: "14", checkId: "check-80", checkTitle: "Release notes are reviewed", state: "lapsed", expiresAt: "2026-11-25T00:00:00Z",
    singleOperator: false };
  const named: Risk = { ...original, exceptions: [never, ranOut] };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [named], nextBefore: null } }));
  await page.goto("/risk-register?risk=29&tab=exceptions");
  const exceptions = page.getByRole("list", { name: "Check exceptions" });
  const expired = exceptions.getByRole("listitem").filter({ hasText: ranOut.checkTitle });
  const lapsed = exceptions.getByRole("listitem").filter({ hasText: never.checkTitle });
  await expect(expired).toContainText("Expired");
  await expect(expired.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(lapsed.locator('[data-status-form="plain"]')).toHaveCount(1);
  await expect(lapsed.locator('[data-status-form="attention"]')).toHaveCount(0);
  await expect(lapsed).not.toContainText("Expire");
  await expect(lapsed).toContainText("Requested until");
  await expect(lapsed.locator("time")).toHaveAttribute("datetime", never.expiresAt);
});

test("requires a returned operator and accepts a risk without assessment, scope entries, or treatment", async ({ page }) => {
  await mockSession(page);
  const writes: CreateRisk[] = [];
  await page.route(riskPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, risks: [], nextBefore: null } });
    const body: CreateRisk = route.request().postDataJSON();
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, risk: report(body) } });
  });
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "No risks yet" })).toBeVisible();
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill("Replication can fall behind");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("A lagging copy can lose recent changes.");
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(fieldError(form, "Choose an active operator")).toBeVisible();
  expect(writes).toHaveLength(0);
  await selectOption(page, form, /^Risk owner/, /^Lena Fischer/);
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk saved.")).toBeVisible();
  await expectOneToastOnly(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopeEntryIds: [], likelihood: null, impact: null, treatment: null });
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Replication can fall behind");
});

test("loses old risks when the next page lacks authority and makes no public or restricted reads", { tag: "@matrix" }, async ({ page }) => {
  let active: WorkspaceAccess | undefined = operator;
  let malformed = true;
  await mockSession(page, () => active);
  let reads = 0;
  await page.route(riskPath, (route) => {
    reads += 1;
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, risks: [original], nextBefore: original.id } });
    }
    return malformed
      ? route.fulfill({ status: 200, contentType: "text/html", body: "<p>Unexpected response</p>" })
      : route.fulfill({ json: { access: { ...operator, memberId: "different-operator" }, risks: [], nextBefore: null } });
  });
  await page.goto("/?view=risk-register");
  for (const unreadable of [true, false]) {
    malformed = unreadable;
    await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(original.title);
    await page.getByRole("button", { name: "Load older risks", exact: true }).click();
    await expect(page.getByRole("heading", { name: "Risk register unavailable", exact: true })).toBeVisible();
    await expect(page.getByText(original.title, { exact: true })).toHaveCount(0);
    if (unreadable) await page.getByRole("button", { name: "Recheck access" }).click();
  }
  const operatorReads = reads;
  active = undefined;
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "Sign in to view the risk register" })).toBeVisible();
  for (const restricted of [{ ...operator, role: "reviewer" }, { ...operator, role: "tester" }, { ...operator, workspaceId: "demo" }] as const) {
    active = restricted;
    await page.goto("/?view=risk-register");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    if (page.viewportSize()!.width < 1024) await page.getByRole("button", { name: "Open navigation" }).press("Enter");
    await expect(page.getByRole("link", { name: "Risk register", exact: true })).toHaveCount(0);
  }
  expect(reads).toBe(operatorReads);
});

test("ignores a held risk receipt after an operator changes", async ({ page }) => {
  let active: WorkspaceAccess = operator;
  await mockSession(page, () => active);
  let release!: () => void;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let finish!: () => void;
  const settled = new Promise<void>((resolve) => { finish = resolve; });
  await page.route(riskPath, async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: {
        access: active, risks: active === operator ? [original] : [{ ...original, id: "31", title: "Other workspace risk" }], nextBefore: null,
      } });
    }
    const body: CreateRisk = route.request().postDataJSON();
    try {
      await held;
      await route.fulfill({ status: 201, json: { access: operator, risk: report(body) } });
    } catch {
      // Scope revalidation can cancel the former operator's fetch.
    } finally {
      finish();
    }
  });
  await page.goto("/?view=risk-register");
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill("Save held in the old workspace");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("A scoped risk creation in progress.");
  await selectOption(page, form, /^Risk owner/, /^Lena Fischer/);
  const started = page.waitForRequest((request) => request.method() === "POST" && riskPath.test(request.url()));
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await started;
  try {
    active = { ...operator, workspaceId: "other-workspace", memberId: "other-operator" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Other workspace risk");
    await expect(page.getByText(original.title, { exact: true })).toHaveCount(0);
  } finally {
    release();
    await settled;
  }
  await expect(form).toHaveCount(0);
  await expect(page.getByText("Save held in the old workspace", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Risk saved.", { exact: true })).toHaveCount(0);
});

test("prefills existing choices in Reassess FormDrawer, reloads a stale risk and pages its preserved revisions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  let memberReads = 0;
  await page.route("**/api/workspace/members?*", (route) => {
    memberReads += 1;
    return route.fulfill({ json: memberPage(operator, [[owner, "Lena Fischer"]]) });
  });
  let catalogReads = 0;
  await page.route(scopePath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: { access: operator, entries: [publicEntry], nextBefore: null } });
  });
  const revisionTwo: Risk = {
    ...original, revision: 2, revisedAt: "2026-12-02T12:00:00Z", revisedByMemberId: "previous-reassessor",
    ownerMemberId: "owner-outside-first-page", ownerActive: true, likelihood: "high", impact: "medium",
    treatment: { strategy: "mitigate", rationale: "Exercise the backup path." },
    scopeEntries: [{ id: internalEntry.id, name: internalEntry.name, kind: internalEntry.kind }],
    exceptions: namingExceptions.slice(0, 1),
  };
  const revisionThree: Risk = {
    ...revisionTwo, revision: 3, title: "Restores can miss the audit window", ownerActive: false,
    revisedAt: "2026-12-03T11:00:00Z", revisedByMemberId: "third-operator",
  };
  const writes: ReviseRisk[] = [];
  const cursors: Array<string | null> = [];
  let revisionFour: Risk | undefined;
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [revisionTwo], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(revisionsPath, (route) => {
    if (route.request().method() === "POST") {
      const body: ReviseRisk = route.request().postDataJSON();
      writes.push(body);
      if (body.expectedRevision === 2) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      revisionFour = report(body, [internalEntry, publicEntry], {
        id: original.id, revision: 4, createdByMemberId: original.createdByMemberId,
        revisedAt: "2026-12-04T12:00:00Z", revisedByMemberId: operator.memberId,
      });
      return route.fulfill({ status: 201, json: { access: operator, risk: revisionFour } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    const revisions = before ? [revisionTwo, original] : revisionFour ? [revisionFour, revisionThree] : [revisionThree, revisionTwo];
    return route.fulfill({ json: { access: operator, revisions, nextBefore: revisionFour && !before ? "3" : null } });
  });

  await page.goto("/risk-register?risk=29");
  await page.getByRole("button", { name: "Reassess risk", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Reassess risk", exact: true });
  const save = form.getByRole("button", { name: "Save risk", exact: true });
  const field = form.getByRole("textbox", { name: /^Title/ });
  await expect(field).toHaveValue(revisionTwo.title);
  // The risk names no owner and the member read does not return them: "Unknown member", never the member ID.
  await expect(chosenPerson(form, "Risk owner")).toHaveText("Unknown member");
  await expect(form.getByRole("region", { name: "Selected items" })).toContainText(internalEntry.name);
  await expect(form.getByRole("combobox", { name: /^Likelihood/ })).toContainText("High");
  await expect(form.getByRole("combobox", { name: /^Impact/ })).toContainText("Medium");
  await expect(form.getByRole("textbox", { name: /^Treatment rationale/ })).toHaveValue("Exercise the backup path.");
  expect(memberReads).toBe(1);
  expect(catalogReads).toBe(0);

  await field.fill("Discard this stale draft");
  await save.click();
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText("The risk revision changed.");
  await expect(save).toBeDisabled();
  expect(cursors).toHaveLength(0);

  // Closing a dirty form drawer asks to discard changes.
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(form).toHaveCount(0);

  await page.getByRole("button", { name: "Reassess risk", exact: true }).click();
  await expect(save).toBeDisabled();
  await form.getByRole("button", { name: "Load latest revision", exact: true }).click();
  await expect(field).toHaveValue(revisionThree.title);
  await expect(chosenPerson(form, "Risk owner")).toHaveCount(0);
  await save.click();
  await expect(fieldError(form, "Choose an active operator")).toBeVisible();
  expect(writes).toHaveLength(1);
  await selectOption(page, form, /^Risk owner/, /^Lena Fischer/);
  await form.getByRole("button", { name: "Choose scope entries", exact: true }).click();
  const pickerRegion = form.getByRole("region", { name: "Choose scope entries" });
  await pickerRegion.getByRole("checkbox", { name: /^Payments/ }).check();
  await save.click();
  await expect(notifications(page).getByText("Risk reassessment saved.")).toBeVisible();
  await expect(page.getByRole("heading", { name: revisionThree.title, level: 1 })).toBeVisible();
  expect(writes.map(({ expectedRevision, ownerMemberId, scopeEntryIds }) => ({ expectedRevision, ownerMemberId, scopeEntryIds }))).toEqual([
    { expectedRevision: 2, ownerMemberId: revisionTwo.ownerMemberId, scopeEntryIds: [internalEntry.id] },
    { expectedRevision: 3, ownerMemberId: owner, scopeEntryIds: [internalEntry.id, publicEntry.id] },
  ]);

  // Open History tab and verify preserved revisions and paging.
  await page.getByRole("button", { name: /^History/ }).click();
  const history = page.getByRole("region", { name: "Risk history" });
  const revisions = history.getByRole("list", { name: "Risk revisions" });
  await expect(revisions.getByRole("listitem").filter({ hasText: /Revision 3/ })).toContainText("Reassessed by Unknown member");
  await history.getByRole("button", { name: "Load older risk revisions", exact: true }).click();
  await expect(revisions.getByRole("listitem")).toHaveCount(4);
  await expect(revisions.getByRole("listitem").filter({ hasText: /Revision 1/ })).toContainText(original.riskStatement);
  const revisionTwoRow = revisions.getByRole("listitem").filter({ hasText: /Revision 2/ });
  await expect(revisionTwoRow).toContainText("Owner Unknown member");
  await expect(revisionTwoRow).not.toContainText(revisionTwo.ownerMemberId);
  expect(cursors.filter((cursor) => cursor !== null)).toEqual(["3"]);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

for (const mode of ["create", "reassess"] as const) {
  test(`confirms the latest revision after an older ${mode} replay using a GET-only retry`, async ({ page }) => {
    await mockSession(page);
    const writes: Array<CreateRisk | ReviseRisk> = [];
    const activeRisk = { ...original, ownerMemberId: owner, ownerActive: true };
    const isCreate = mode === "create";
    let receipt: Risk | undefined;
    let reads = 0;
    await page.route(riskPath, (route) => {
      if (route.request().method() === "GET") {
        return route.fulfill({ json: { access: operator, risks: isCreate ? [] : [activeRisk], nextBefore: null } });
      }
      return submit(route);
    });
    await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
      route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
    await page.route(revisionsPath, (route) => {
      if (route.request().method() === "POST") return submit(route);
      reads += 1;
      expect(new URL(route.request().url()).searchParams.has("before")).toBe(false);
      if (reads === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      const latest = { ...receipt!, revision: isCreate ? 2 : 3, title: "Latest remote risk revision",
        revisedAt: "2026-12-07T12:00:00Z", revisedByMemberId: "different-operator", revisedBy: person("different-operator", "Dana Okafor") };
      return route.fulfill({ json: { access: operator, revisions: [latest, receipt], nextBefore: null } });
    });
    function submit(route: Route) {
      const body: CreateRisk | ReviseRisk = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      receipt = isCreate ? report(body) : report(body, [], {
        id: original.id, createdByMemberId: original.createdByMemberId, revision: 2, revisedAt: "2026-12-06T12:00:00Z",
      });
      return route.fulfill({ status: 200, json: { access: operator, risk: receipt } });
    }

    await page.goto(isCreate ? "/risk-register" : "/risk-register?risk=29");
    await page.getByRole("button", { name: isCreate ? "Add risk" : "Reassess risk", exact: true }).click();
    const form = page.getByRole("dialog", { name: isCreate ? "Add risk" : "Reassess risk", exact: true });
    await form.getByRole("textbox", { name: /^Title/ }).fill("Previously saved snapshot");
    await form.getByRole("textbox", { name: /^Risk statement/ }).fill("Captured before an external reassessment.");
    if (isCreate) await selectOption(page, form, /^Risk owner/, /^Lena Fischer/);
    const save = form.getByRole("button", { name: "Save risk", exact: true });
    await save.click();
    await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText("Could not save the risk.");
    await save.click();
    await expect(page.getByRole("alert").filter({ hasText: `Risk revision ${isCreate ? 1 : 2} was saved` })).toBeVisible();
    await expect(page.getByRole("table", { name: "Recorded risks" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Reassess risk", exact: true })).toHaveCount(0);
    await page.getByRole("button", { name: "Retry" }).click();
    if (isCreate) {
      const current = page.getByRole("table", { name: "Recorded risks" });
      await expect(current).toContainText("Latest remote risk revision");
      await expect(current).not.toContainText("Previously saved snapshot");
    } else {
      await expect(page.getByRole("heading", { name: "Latest remote risk revision", level: 1 })).toBeVisible();
    }
    await expect(page.getByRole("button", { name: isCreate ? "Add risk" : "Reassess risk", exact: true })).toBeFocused();
    expect(writes).toHaveLength(2);
    expect(writes[1]).toEqual(writes[0]);
    expect(reads).toBe(2);
  });
}

test("clears risk content if a history success response returns a different risk", async ({ page }) => {
  await mockSession(page);
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [original], nextBefore: null } }));
  await page.route(revisionsPath, (route) => route.fulfill({ json: {
    access: operator, revisions: [{ ...original, id: "33", title: "Wrong historical risk" }], nextBefore: null,
  } }));
  await page.goto("/risk-register?risk=29&tab=history");
  await expect(page.getByRole("heading", { name: "Risk register unavailable" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toHaveCount(0);
  await expect(page.getByText("Wrong historical risk", { exact: true })).toHaveCount(0);
});
