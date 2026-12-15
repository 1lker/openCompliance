import { expect, test, type Locator, type Page, type Route } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Risk as DecodedRisk, RiskException } from "../src/risk-register/transport";
import { routeChecks } from "./support/checkRoutes";
import { filterScopeEntries, showTrayItems, trayCount } from "./support/engagementPicker";
import { openOverflowFilters, revealFilterCombobox } from "./support/filterBar";
import { person } from "./support/people";
import { refusedSave } from "./support/refusedSave";
import { fieldError } from "./support/fields";
import { expectSelectedTabPanel } from "./support/tabs";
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
const riskDetailPath = /\/api\/program\/risks\/(29|32)(?:\?|$)/;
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
    likelihoodScore: input.likelihoodScore ?? null, impactScore: input.impactScore ?? null,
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

async function selectRiskOwner(page: Page, form: Locator, option: RegExp) {
  const token = chosenPerson(form, "Risk owner");
  if (await token.count()) {
    await form.getByRole("button", { name: "Clear selection" }).first().click();
    await expect(token).toHaveCount(0);
  }
  await selectOption(page, form, /^Risk owner/, option);
}

test("opens a risk in a side peek from the table, closes it, and navigates to the full risk record with tabs", async ({ page }) => {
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
  // No raw scope or record IDs in the register row.
  await expect(table).not.toContainText(assessed.id);
  await expect(table).not.toContainText(publicEntry.id);
  await expect(table).toContainText("Lena Fischer");
  await expect(table).toContainText("High");
  await expect(table).toContainText("Medium");
  await expect(table).toContainText("Mitigate");

  // At 640 px and wider, clicking the row title opens the peek beside the list and pushes URL state.
  await expect(titleLink).toHaveAttribute("href", /\/risk-register\?peek=risk(%3A|:)29$/);
  await titleLink.click();
  await expect(page).toHaveURL(/\/risk-register\?peek=risk(%3A|:)29$/);
  const peek = page.getByRole("dialog", { name: assessed.title, exact: true });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Lena Fischer");
  await expect(peek).toContainText(publicEntry.name);
  await expect(peek).not.toContainText(publicEntry.id);
  await expect(peek).not.toContainText(assessed.ownerMemberId);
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

  // Full risk record page: breadcrumb back to register, H1 title, Reassess risk primary, tabs.
  await expect(page.getByRole("heading", { name: assessed.title, level: 1 })).toBeVisible();
  const backToRegister = page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks", exact: true });
  await expect(backToRegister).toHaveAttribute("href", "/risk-register");
  await expect(page.getByRole("button", { name: "Reassess risk", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Treatment controls", exact: true })).toBeVisible();
  await expectSelectedTabPanel(page, "Risk sections", "Treatment controls");

  // Switch tabs and verify URL keeps the active tab.
  await page.getByRole("tab", { name: "Details", exact: true }).click();
  await expect(page).toHaveURL("/risk-register?risk=29&tab=details");
  await expectSelectedTabPanel(page, "Risk sections", "Details");
  const scopeRegion = page.getByRole("region", { name: "Scope entries", exact: true });
  await expect(scopeRegion).toContainText(publicEntry.name);
  await expect(scopeRegion).not.toContainText(publicEntry.id);

  await page.getByRole("tab", { name: /^History/ }).click();
  await expect(page).toHaveURL("/risk-register?risk=29&tab=history");
  await expect(page.getByRole("list", { name: "Risk revisions" })).toContainText("Revision 1");
  await expectSelectedTabPanel(page, "Risk sections", /^History/);

  // Below 640 px the row title links straight to the full record instead of opening a peek, with no checkboxes.
  await backToRegister.click();
  await expect(page).toHaveURL("/risk-register");
  await expect(table).toBeVisible();
  await page.setViewportSize({ width: 360, height: 800 });
  await expect
    .poll(() => page.evaluate(() => window.matchMedia("(width < 40rem)").matches))
    .toBe(true);
  await expect(table.getByRole("checkbox")).toHaveCount(0);
  await expect(titleLink).toHaveAttribute("href", "/risk-register?risk=29");
  await titleLink.click();
  await expect(page).toHaveURL("/risk-register?risk=29");
  await expect(peek).toHaveCount(0);
  await expect(page.getByRole("heading", { name: assessed.title, level: 1 })).toBeVisible();
});

test("records qualitative risk and treatment in a FormDrawer with RecordPicker scope choices and canonical retry", async ({ page }) => {
  await mockSession(page);
  const writes: CreateRisk[] = [];
  const catalogCursors: Array<string | null> = [];
  const riskCursors: Array<string | null> = [];
  let receipt: Risk | undefined;
  await page.route("**/api/program/risks/32", (route) =>
    route.fulfill({ json: { access: operator, risk: receipt } }));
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
      risks: before ? [{ ...original, id: "17", title: "Older recorded risk" }] : [...(receipt ? [receipt] : []), original],
      nextBefore: before ? null : original.id,
    } });
  });
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "Risks", exact: true, level: 1 })).toBeVisible();
  const nav = page.getByRole("navigation", { name: "Workspace navigation" });
  await expect(nav.getByRole("link", { name: "Risks", exact: true })).toHaveAttribute("href", "/risk-register");
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill(" Payments outage ");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill(" Late failover can interrupt settlements. ");
  await expect(chosenPerson(form, "Risk owner")).toBeVisible();
  await selectRiskOwner(page, form, /^Lena Fischer/);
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

  await selectOption(page, form, /^Likelihood/, "4 Likely");
  await selectOption(page, form, /^Impact/, "3 Moderate");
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
    likelihoodScore: 4, impactScore: 3,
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
  const pages = page.getByRole("navigation", { name: "Risk pages" });
  await pages.getByRole("button", { name: /next/i }).click();
  await expect(table).toContainText("Older recorded risk");
  await expect(saved).toHaveCount(0);
  expect(riskCursors.filter((cursor) => cursor !== null)).toEqual([original.id]);
  await pages.getByRole("button", { name: /previous/i }).click();
  await expect(saved).toBeVisible();
  await expect(table).not.toContainText("Older recorded risk");
});

test("lists the check exceptions that name a risk on the Exceptions tab and links each to its check", async ({ page }) => {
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
  // Both the lapsed lifecycle state ("Not decided in time") and its "Requested until" DueText use the plain form.
  await expect(lapsed.locator('[data-status-form="plain"]')).toHaveCount(2);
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
  await expect(page.getByRole("heading", { name: "No open risks" })).toBeVisible();
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill("Replication can fall behind");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("A lagging copy can lose recent changes.");
  await expect(chosenPerson(form, "Risk owner")).toBeVisible();
  await form.getByRole("button", { name: "Clear selection" }).first().click();
  await expect(chosenPerson(form, "Risk owner")).toHaveCount(0);
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(fieldError(form, "Choose an active operator")).toBeVisible();
  expect(writes).toHaveLength(0);
  await selectRiskOwner(page, form, /^Lena Fischer/);
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk saved.")).toBeVisible();
  await expectOneToastOnly(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopeEntryIds: [], likelihood: null, impact: null, treatment: null });
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Replication can fall behind");
  await expect(page.getByRole("dialog", { name: "Replication can fall behind", exact: true })).toBeVisible();
});

test("asks for ISO 27001 Annex A only while ISO 27001 is active, and still shows codes a risk already has", async ({ page }) => {
  await mockSession(page);
  let isoActive = false;
  const isoPack = (active: boolean) => ({
    origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001", sourceNote: "", licenceNote: "",
    requirementCount: 1, mappedRequirementCount: 0, active,
    activation: active ? { active, recordedByMemberId: operator.memberId, recordedAt: original.createdAt } : null,
    recorded: { recordedByMemberId: operator.memberId, recordedAt: original.createdAt },
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [isoPack(isoActive)] } }));
  let risk: Risk = { ...original, ownerMemberId: owner, ownerActive: true, owner: person(owner, "Lena Fischer") };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [risk], nextBefore: null } }));
  await page.route(riskDetailPath, (route) => route.fulfill({ json: { access: operator, risk } }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  const annexRegion = page.getByRole("region", { name: "ISO 27001 Annex A references", exact: true });

  // ISO 27001 not active: no empty Annex A region and no Annex A field.
  await page.goto("/risk-register?risk=29&tab=details");
  await expect(page.getByRole("heading", { name: risk.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Record details", exact: true })).toBeVisible();
  await expect(annexRegion).toHaveCount(0);
  await page.goto("/?view=risk-register");
  let form = await openForm(page);
  await expect(form.getByRole("textbox", { name: /^Title/ })).toBeVisible();
  await expect(form.getByRole("combobox", { name: /^ISO 27001 Annex A codes/ })).toHaveCount(0);

  // Codes recorded earlier still show while ISO 27001 is not active.
  risk = { ...risk, annexACodes: ["A.5.1"] };
  await page.goto("/risk-register?risk=29&tab=details");
  await expect(annexRegion).toBeVisible();
  await expect(annexRegion).toContainText("A.5.1");

  // ISO 27001 active: the empty region invites a reassessment and Add risk asks for codes.
  isoActive = true;
  risk = { ...risk, annexACodes: [] };
  await page.goto("/risk-register?risk=29&tab=details");
  await expect(annexRegion).toBeVisible();
  await expect(annexRegion).toContainText("No Annex A references linked");
  await page.goto("/?view=risk-register");
  form = await openForm(page);
  await expect(form.getByRole("combobox", { name: /^ISO 27001 Annex A codes/ })).toBeVisible();
});

test("a refused Add risk keeps the drawer with what was typed, and the retry after signing in again saves it", async ({ page }) => {
  await mockSession(page);
  const refusal = await refusedSave(page, operator);
  await page.route(riskPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, risks: [], nextBefore: null } });
    return refusal.answer(route, () => route.fulfill({ status: 201, json: { access: operator, risk: report(route.request().postDataJSON()) } }));
  });
  await page.goto("/risk-register");
  const form = await openForm(page);
  const title = form.getByRole("textbox", { name: /^Title/ });
  const statement = form.getByRole("textbox", { name: /^Risk statement/ });
  await title.fill("Replication can fall behind");
  await statement.fill("A lagging copy can lose recent changes.");
  await selectRiskOwner(page, form, /^Lena Fischer/);

  await refusal.run({
    drawer: form,
    submit: () => form.getByRole("button", { name: "Save risk", exact: true }).click(),
    expectKept: async () => {
      await expect(title).toHaveValue("Replication can fall behind");
      await expect(statement).toHaveValue("A lagging copy can lose recent changes.");
      await expect(chosenPerson(form, "Risk owner")).toContainText("Lena Fischer");
    },
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ title: "Replication can fall behind", ownerMemberId: owner });
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Replication can fall behind");
});

test("closing a refused Add risk without a retry hands the refusal to the register", async ({ page }) => {
  await mockSession(page);
  const refusal = await refusedSave(page, operator);
  await page.route(riskPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, risks: [], nextBefore: null } });
    return refusal.answer(route, () => route.fulfill({ status: 201, json: { access: operator, risk: report(route.request().postDataJSON()) } }));
  });
  await page.goto("/risk-register");
  const form = await openForm(page);
  const title = form.getByRole("textbox", { name: /^Title/ });
  await title.fill("Replication can fall behind");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("A lagging copy can lose recent changes.");
  await selectRiskOwner(page, form, /^Lena Fischer/);

  await refusal.runClose({
    drawer: form,
    submit: () => form.getByRole("button", { name: "Save risk", exact: true }).click(),
    expectKept: () => expect(title).toHaveValue("Replication can fall behind"),
  });
});

test("loses old risks when the next page lacks authority and makes no public or restricted reads", async ({ page }) => {
  let active: WorkspaceAccess | undefined = operator;
  let malformed = true;
  let refused = true;
  await mockSession(page, () => active);
  const older: Risk = { ...original, id: "17", title: "Older recorded risk" };
  let reads = 0;
  await page.route(riskPath, (route) => {
    reads += 1;
    if (!new URL(route.request().url()).searchParams.has("before")) {
      return route.fulfill({ json: { access: operator, risks: [original], nextBefore: original.id } });
    }
    if (!refused) return route.fulfill({ json: { access: operator, risks: [older], nextBefore: null } });
    return malformed
      ? route.fulfill({ status: 200, contentType: "text/html", body: "<p>Unexpected response</p>" })
      : route.fulfill({ json: { access: { ...operator, memberId: "different-operator" }, risks: [], nextBefore: null } });
  });
  const table = page.getByRole("table", { name: "Recorded risks" });
  for (const unreadable of [true, false]) {
    malformed = unreadable;
    refused = true;
    await page.goto("/?view=risk-register");
    await expect(table).toContainText(original.title);
    await page.getByRole("navigation", { name: "Risk pages" }).getByRole("button", { name: /next/i }).click();
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByText(original.title, { exact: true })).toHaveCount(0);
    // Recheck access reads the register again, at the page the URL names, once the server answers that page.
    refused = false;
    await page.getByRole("button", { name: "Recheck access" }).click();
    await expect(table).toContainText(older.title);
    await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);
  }
  const operatorReads = reads;
  active = undefined;
  await page.goto("/?view=risk-register");
  await expect(page.getByRole("heading", { name: "Sign in to view risks" })).toBeVisible();
  for (const restricted of [{ ...operator, role: "reviewer" }, { ...operator, role: "tester" }, { ...operator, workspaceId: "demo" }] as const) {
    active = restricted;
    await page.goto("/?view=risk-register");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    if (page.viewportSize()!.width < 1024) await navigationToggle(page).press("Enter");
    await expect(page.getByRole("link", { name: "Risks", exact: true })).toHaveCount(0);
  }
  expect(reads).toBe(operatorReads);
});

test("pages the register by number, and a reload or Back keeps the page", async ({ page }) => {
  await mockSession(page);
  const older: Risk = { ...original, id: "17", title: "Older recorded risk" };
  const reads: Array<string | null> = [];
  await page.route(riskPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    return route.fulfill({ json: before
      ? { access: operator, risks: [older], nextBefore: null }
      : { access: operator, risks: [original], nextBefore: original.id } });
  });
  await page.goto("/risk-register");
  const table = page.getByRole("table", { name: "Recorded risks" });
  const pages = page.getByRole("navigation", { name: "Risk pages" });
  await expect(table).toContainText(original.title);

  await pages.getByRole("button", { name: /next/i }).click();
  await expect(page).toHaveURL(/page=2/);
  await expect(table).toContainText(older.title);
  await expect(table).not.toContainText(original.title);

  await pages.getByRole("button", { name: /previous/i }).click();
  await expect(table).toContainText(original.title);
  await expect(table).not.toContainText(older.title);

  await pages.getByRole("button", { name: /next/i }).click();
  await expect(table).toContainText(older.title);
  // A reload reads the pages before the second one by their cursors and shows the second page again.
  reads.length = 0;
  await page.reload();
  await expect(table).toContainText(older.title);
  await expect(table).not.toContainText(original.title);
  expect(reads).toEqual([null, original.id]);

  // A risk opened from the page keeps the page under it, and Back returns to the same page.
  await table.getByRole("link", { name: older.title, exact: true }).first().click();
  await expect(page.getByRole("dialog", { name: older.title, exact: true })).toBeVisible();
  await expect(page).toHaveURL(/page=2/);
  await page.goBack();
  await expect(page.getByRole("dialog", { name: older.title, exact: true })).toHaveCount(0);
  await expect(table).toContainText(older.title);
  await expect(page).toHaveURL(/page=2/);
});

test("a risk filter chosen on a later page starts the list again on page 1, and a reload keeps the filter and the page", async ({ page }) => {
  await mockSession(page);
  const older: Risk = { ...original, id: "17", title: "Older recorded risk" };
  const mitigated: Risk = { ...original, id: "40", title: "Restore drills are mitigated" };
  const olderMitigated: Risk = { ...original, id: "12", title: "Vendor review is mitigated" };
  const reads: Array<{ treatment: string | null; before: string | null }> = [];
  await page.route(riskPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const treatment = params.get("treatment");
    const before = params.get("before");
    reads.push({ treatment, before });
    const [newest, oldest] = treatment === "mitigate" ? [mitigated, olderMitigated] : [original, older];
    return route.fulfill({ json: before
      ? { access: operator, risks: [oldest], nextBefore: null }
      : { access: operator, risks: [newest], nextBefore: newest.id } });
  });
  await page.goto("/risk-register?page=2");
  const table = page.getByRole("table", { name: "Recorded risks" });
  const pages = page.getByRole("navigation", { name: "Risk pages" });
  await expect(table).toContainText(older.title);

  await (await revealFilterCombobox(page, /^Treatment\b/)).click();
  await page.getByRole("option", { name: "Mitigate", exact: true }).click();
  await expect(page).toHaveURL(/[?&]treatment=mitigate(?:&|$)/);
  await expect(page).not.toHaveURL(/[?&]page=/);
  await expect(table).toContainText(mitigated.title);
  await expect(table).not.toContainText(older.title);

  await pages.getByRole("button", { name: /next/i }).click();
  await expect(table).toContainText(olderMitigated.title);
  await expect(page).toHaveURL(/[?&]page=2(?:&|$)/);
  await expect(page).toHaveURL(/[?&]treatment=mitigate(?:&|$)/);

  reads.length = 0;
  await page.reload();
  await expect(table).toContainText(olderMitigated.title);
  await expect(table).not.toContainText(mitigated.title);
  await expect(await revealFilterCombobox(page, /^Treatment\b/)).toContainText("Mitigate");
  expect(reads).toEqual([{ treatment: "mitigate", before: null }, { treatment: "mitigate", before: mitigated.id }]);
});

test("closing the last risk on a later page shows the page before it while the list is read again", async ({ page }) => {
  await mockSession(page);
  const lena = person(owner, "Lena Fischer");
  const first: Risk = { ...original, id: "40", title: "Vendor access is never reviewed", ownerMemberId: owner, ownerActive: true, owner: lena, closure: null };
  let last: Risk = { ...original, id: "29", title: "Backups are not restored in drills", ownerMemberId: owner, ownerActive: true, owner: lena, closure: null };
  let held: Promise<void> | undefined;
  let release = () => {};
  await page.route(riskPath, async (route) => {
    const params = new URL(route.request().url()).searchParams;
    await held;
    const open = [first, last].filter((risk) => !risk.closure);
    const answer = params.get("before") === first.id
      ? { risks: open.filter((risk) => risk.id !== first.id), nextBefore: null }
      : { risks: [first], nextBefore: open.length > 1 ? first.id : null };
    return route.fulfill({ json: { access: operator, ...answer, hasMore: false, owners: [lena] } });
  });
  await page.route(riskDetailPath, (route) => route.fulfill({ json: { access: operator, risk: last } }));
  await page.route("**/api/program/risks/29/close", (route) => {
    last = { ...last, closure: { closedAt: "2026-12-02T09:00:00Z", closedByMemberId: operator.memberId, closedBy: person(operator.memberId, "Priya Shah"), reason: "Closing test." } };
    return route.fulfill({ json: { access: operator, risk: last } });
  });
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));

  await page.goto(`/risk-register?page=2&peek=risk:${last.id}`);
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(table.getByRole("link", { name: last.title, exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: last.title, exact: true })).toBeVisible();

  held = new Promise<void>((resolve) => { release = resolve; });
  try {
    await closeRiskFromMenu(page, "Closing test.");
    await expect(notifications(page).getByText("Risk closed.")).toBeVisible();
    // The emptied page is not shown while the list is read again: the page before it stays, never the empty register.
    await expect(table.getByRole("link", { name: first.title, exact: true })).toBeVisible();
    await expect(page.getByRole("heading", { name: "No open risks" })).toHaveCount(0);
  } finally {
    release();
  }
  await expect(page).not.toHaveURL(/[?&]page=/);
  await expect(table.getByRole("link", { name: first.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: last.title, exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No open risks" })).toHaveCount(0);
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
  await expect(chosenPerson(form, "Risk owner")).toBeVisible();
  await selectRiskOwner(page, form, /^Lena Fischer/);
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

test("prefills existing choices in Reassess FormDrawer, reloads a stale risk and pages its preserved revisions", async ({ page }) => {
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
  await page.route("**/api/program/risks/29", (route) =>
    route.fulfill({ json: { access: operator, risk: revisionFour ?? revisionThree } }));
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
    const lifecycleEvents = before ? [{
      id: "88",
      riskRevision: 1,
      kind: "closed",
      reason: "Paused while migration ran.",
      recordedAt: "2026-12-01T14:00:00Z",
      recordedByMemberId: operator.memberId,
      recordedBy: person(operator.memberId, "Priya Shah"),
    }] : [];
    const handovers = before ? [{ revision: 2, reason: "Priya Shah is leaving; Lena Fischer takes over her risks." }] : [];
    return route.fulfill({ json: { access: operator, revisions, lifecycleEvents, handovers, nextBefore: revisionFour && !before ? "3" : null } });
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
  await expect(form.getByRole("combobox", { name: /^Likelihood/ })).toContainText("5 Almost certain");
  await expect(form.getByRole("combobox", { name: /^Impact/ })).toContainText("3 Moderate");
  await expect(form.getByRole("textbox", { name: /^Treatment rationale/ })).toHaveValue("Exercise the backup path.");
  expect(memberReads).toBe(1);
  expect(catalogReads).toBe(0);

  await field.fill("Discard this stale draft");
  await save.click();
  await expect(form.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText("The risk revision changed");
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
  await page.getByRole("tab", { name: /^History/ }).click();
  const history = page.getByRole("main");
  const revisions = history.getByRole("list", { name: "Risk revisions" });
  await expect(revisions.getByRole("listitem").filter({ hasText: /Revision 3/ })).toContainText("Reassessed by Unknown member");
  await history.getByRole("button", { name: "Load older risk revisions", exact: true }).click();
  await expect(revisions.getByRole("listitem")).toHaveCount(5);
  await expect(revisions.getByRole("listitem").filter({ hasText: /Risk closed/ })).toContainText("Paused while migration ran.");
  await expect(revisions.getByRole("listitem").filter({ hasText: /Revision 1/ })).toContainText(original.riskStatement);
  const revisionTwoRow = revisions.getByRole("listitem").filter({ hasText: /Revision 2/ });
  await expect(revisionTwoRow).toContainText("Owner");
  await expect(revisionTwoRow).toContainText("Unknown member");
  await expect(revisionTwoRow).not.toContainText(revisionTwo.ownerMemberId);
  await expect(revisionTwoRow).toContainText("Handed over by");
  await expect(revisionTwoRow).toContainText("Priya Shah is leaving; Lena Fischer takes over her risks.");
  await expect(revisions.getByRole("listitem").filter({ hasText: /Revision 3/ })).not.toContainText("takes over her risks");
  expect(cursors.filter((cursor) => cursor !== null)).toEqual(["3"]);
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
    await page.route(riskDetailPath, (route) => {
      reads += 1;
      if (reads === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
      const latest = { ...receipt!, revision: isCreate ? 2 : 3, title: "Latest remote risk revision",
        revisedAt: "2026-12-07T12:00:00Z", revisedByMemberId: "different-operator", revisedBy: person("different-operator", "Dana Okafor") };
      return route.fulfill({ json: { access: operator, risk: latest } });
    });
    await page.route(revisionsPath, (route) => {
      if (route.request().method() === "POST") return submit(route);
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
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
    if (isCreate) {
      await expect(chosenPerson(form, "Risk owner")).toBeVisible();
      await selectRiskOwner(page, form, /^Lena Fischer/);
    }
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
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toHaveCount(0);
  await expect(page.getByText("Wrong historical risk", { exact: true })).toHaveCount(0);
});

test("dismissing RiskPeek via Back, Escape, or Close leaves clean Browser Back history", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [],
  } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [original], nextBefore: null } }));

  await page.goto("/overview");
  await expect(page).toHaveURL(/\/$/);
  await page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Risks", exact: true }).click();
  await expect(page).toHaveURL("/risk-register");
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(table).toBeVisible();

  const titleLink = table.getByRole("link", { name: original.title, exact: true });
  const peek = page.getByRole("dialog", { name: original.title, exact: true });

  // Browser Back closes an open peek and lands on the register list.
  await titleLink.click();
  await expect(page).toHaveURL(/\/risk-register\?peek=risk(%3A|:)29$/);
  await expect(peek).toBeVisible();
  await page.goBack();
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL("/risk-register");

  // Closing the peek via Escape leaves no dismissed peek entry in Back history.
  await titleLink.click();
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL("/risk-register");
  await page.goBack();
  await expect(page).toHaveURL(/\/$/);

  // Closing the peek via its Close button also leaves clean Back history.
  await page.goForward();
  await expect(page).toHaveURL("/risk-register");
  await titleLink.click();
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: "Close", exact: true }).first().click();
  await expect(peek).toHaveCount(0);
  await expect(page).toHaveURL("/risk-register");
  await page.goBack();
  await expect(page).toHaveURL(/\/$/);

  // A direct deep-link to a peek closes cleanly onto /risk-register without leaving the app.
  await page.goto("/risk-register?peek=risk:29");
  const deepPeek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(deepPeek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(deepPeek).toHaveCount(0);
  await expect(page).toHaveURL("/risk-register");
});

test("deep-linking a risk off page 1 loads via readRisk, handles 404 Risk not found, and recovers from 503 on Retry", async ({ page }) => {
  await mockSession(page);
  const offPageRisk: Risk = {
    ...original,
    id: "99",
    title: "Off-page regional failover risk",
    riskStatement: "Failover runbooks can drift between regions.",
    ownerMemberId: owner,
    ownerActive: true,
    owner: person(owner, "Lena Fischer"),
  };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [original], nextBefore: original.id } }));
  await page.route("**/api/program/risks/99/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));

  // 1. Deep-linking a risk not in page 1 loads via readRisk in both RiskPeek and RiskRecordPage.
  let detailReads = 0;
  await page.route(/\/api\/program\/risks\/99(?:\?|$)/, (route) => {
    detailReads += 1;
    return route.fulfill({ json: { access: operator, risk: offPageRisk } });
  });
  await page.goto("/risk-register?peek=risk:99");
  const peek = page.getByRole("dialog", { name: offPageRisk.title, exact: true });
  await expect(peek).toBeVisible();
  await expect(peek).toContainText("Lena Fischer");
  expect(detailReads).toBeGreaterThanOrEqual(1);

  await page.goto("/risk-register?risk=99");
  await expect(page.getByRole("heading", { name: offPageRisk.title, level: 1 })).toBeVisible();

  // 2. 404 renders Risk not found in both RiskPeek and RiskRecordPage.
  await page.route(/\/api\/program\/risks\/999(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/risk-register?peek=risk:999");
  const missingPeek = page.getByRole("dialog", { name: "Risk", exact: true });
  await expect(missingPeek.getByRole("heading", { name: "Risk not found", exact: true })).toBeVisible();

  await page.goto("/risk-register?risk=999");
  await expect(page.getByRole("heading", { name: "Risk not found", level: 2 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to risks", exact: true })).toHaveAttribute("href", "/risk-register");

  // 3. 503 surfaces the error banner and recovers on Retry in both RiskPeek and RiskRecordPage.
  for (const [mode, url] of [["peek", "/risk-register?peek=risk:98"], ["record", "/risk-register?risk=98"]] as const) {
    const retryRisk: Risk = { ...offPageRisk, id: "98", title: `Recovered ${mode} risk` };
    let fail = true;
    let attempts = 0;
    await page.unroute(/\/api\/program\/risks\/98(?:\?|$)/);
    await page.route(/\/api\/program\/risks\/98(?:\?|$)/, (route) => {
      attempts += 1;
      return fail
        ? route.fulfill({ status: 503, json: { error: "unavailable" } })
        : route.fulfill({ json: { access: operator, risk: retryRisk } });
    });
    await page.route("**/api/program/risks/98/treatment-controls*", (route) =>
      route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));

    await page.goto(url);
    const container = mode === "peek" ? page.getByRole("dialog", { name: "Risk", exact: true }) : page.getByRole("main");
    await expect(container.getByRole("alert").filter({ hasText: "Could not load this risk" }), mode).toBeVisible();
    const retry = container.getByRole("button", { name: "Retry", exact: true });
    await expect(retry, mode).toBeVisible();
    expect(attempts, mode).toBeGreaterThanOrEqual(2);

    fail = false;
    await retry.click();
    if (mode === "peek") {
      await expect(page.getByRole("dialog", { name: retryRisk.title, exact: true })).toBeVisible();
    } else {
      await expect(page.getByRole("heading", { name: retryRisk.title, level: 1 })).toBeVisible();
    }
    expect(attempts, mode).toBeGreaterThanOrEqual(3);
  }

  // 4. RiskRecordPage keeps loaded risk with a refresh notice and load time when refetch fails, and recovers on Retry.
  let failRefresh = false;
  await page.unroute(/\/api\/program\/risks\/99(?:\?|$)/);
  await page.route(/\/api\/program\/risks\/99(?:\?|$)/, (route) =>
    failRefresh
      ? route.fulfill({ status: 500, json: { error: "internal_error" } })
      : route.fulfill({ json: { access: operator, risk: offPageRisk } }),
  );
  await page.goto("/risk-register?risk=99");
  const recordMain = page.getByRole("main");
  await expect(recordMain.getByRole("heading", { name: offPageRisk.title, level: 1 })).toBeVisible();

  failRefresh = true;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/program/risks/99") && res.status() === 500),
    page.evaluate(() => window.dispatchEvent(new Event("visibilitychange"))),
  ]);
  const refreshNotice = recordMain.getByRole("status").filter({ has: page.locator("time") });
  await expect(refreshNotice).toBeVisible();
  await expect(refreshNotice.locator("time")).toHaveCount(1);
  const refreshRetry = refreshNotice.getByRole("button", { name: "Retry", exact: true });
  await expect(refreshRetry).toBeVisible();
  await expect(recordMain.getByRole("heading", { name: offPageRisk.title, level: 1 })).toBeVisible();

  failRefresh = false;
  await Promise.all([
    page.waitForResponse((res) => res.url().includes("/api/program/risks/99") && res.status() === 200),
    refreshRetry.click(),
  ]);
  await expect(refreshNotice).toHaveCount(0);
  await expect(recordMain.getByRole("heading", { name: offPageRisk.title, level: 1 })).toBeVisible();
});

test("restores focus to RiskPeek's Reassess risk button when the reassessment drawer closes", async ({ page }) => {
  await mockSession(page);
  const activeRisk: Risk = {
    ...original,
    ownerMemberId: owner,
    ownerActive: true,
    owner: person(owner, "Lena Fischer"),
  };
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks: [activeRisk], nextBefore: null } }));

  await page.goto("/risk-register?peek=risk:29");
  const peek = page.getByRole("dialog", { name: activeRisk.title, exact: true });
  await expect(peek).toBeVisible();
  const reassess = peek.getByRole("button", { name: "Reassess risk", exact: true });
  await reassess.click();

  const drawer = page.getByRole("dialog", { name: "Reassess risk", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  await expect(peek).toBeVisible();
  await expect(reassess).toBeFocused();
});

test("risk scope picker searches past page 1 on the server and submits both page-1 and searched scope entries", async ({ page }) => {
  await mockSession(page);
  const totalEntries = 35;
  const catalog: ScopeEntry[] = Array.from({ length: totalEntries }, (_, index) => {
    const id = totalEntries - index;
    const isTarget = id === 1;
    const kinds = ["system", "environment", "entity"] as const;
    return {
      ...publicEntry,
      id: String(id),
      kind: isTarget ? "environment" : kinds[index % kinds.length]!,
      name: isTarget ? "Archival cold storage" : `Boundary system ${String(id).padStart(2, "0")}`,
      description: isTarget ? "Offline backup vault past page 1." : `Registered boundary ${id}.`,
    };
  });
  const firstEntry = catalog[0]!;
  const targetEntry = catalog.at(-1)!;
  const scopeRequests: URL[] = [];
  const writes: CreateRisk[] = [];
  let createdRisk: Risk | undefined;

  await page.route("**/api/program/risks/32", (route) =>
    route.fulfill({ json: { access: operator, risk: createdRisk } }));
  await page.route(scopePath, (route) => {
    const url = new URL(route.request().url());
    scopeRequests.push(url);
    const paged = filterScopeEntries(catalog, route.request().url());
    return route.fulfill({ json: { access: operator, ...paged } });
  });
  await page.route(riskPath, (route) => {
    if (route.request().method() === "POST") {
      const body: CreateRisk = route.request().postDataJSON();
      writes.push(body);
      createdRisk = report(body, [targetEntry, firstEntry]);
      return route.fulfill({ status: 201, json: { access: operator, risk: createdRisk } });
    }
    return route.fulfill({ json: { access: operator, risks: [], nextBefore: null } });
  });

  await page.goto("/?view=risk-register");
  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill("Backup restoration delay");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("Cold storage restore exceeds RPO.");
  await expect(chosenPerson(form, "Risk owner")).toBeVisible();
  await selectRiskOwner(page, form, /^Lena Fischer/);

  await form.getByRole("button", { name: "Choose scope entries", exact: true }).click();
  const pickerRegion = form.getByRole("region", { name: "Choose scope entries", exact: true });
  const pickerTable = pickerRegion.getByRole("table", { name: "Scope entries", exact: true });
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(30);
  await expect(pickerTable.getByRole("checkbox", { name: targetEntry.name, exact: true })).toHaveCount(0);

  const headers = (await pickerTable.getByRole("columnheader").allInnerTexts()).map((text) => text.trim());
  expect(headers).toEqual(["Scope entry", "Description", "Added"]);

  await pickerTable.getByRole("checkbox", { name: firstEntry.name, exact: true }).check();
  await expect(trayCount(form)).toHaveText("1 of 30 selected");

  const search = pickerRegion.getByRole("searchbox", { name: "Search scope entries", exact: true });
  await search.fill("cold storage");
  await search.press("Enter");
  await expect(pickerTable.getByRole("checkbox")).toHaveCount(1);
  expect(scopeRequests.some((url) => url.searchParams.get("search") === "cold storage")).toBe(true);

  await pickerTable.getByRole("checkbox", { name: targetEntry.name, exact: true }).check();
  await expect(trayCount(form)).toHaveText("2 of 30 selected");
  await showTrayItems(form);
  const tray = form.getByLabel("Selected items", { exact: true });
  await expect(tray).toContainText(firstEntry.name);
  await expect(tray).toContainText(targetEntry.name);

  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk saved.")).toBeVisible();
  expect(writes).toHaveLength(1);
  expect([...(writes[0]?.scopeEntryIds ?? [])].sort()).toEqual([firstEntry.id, targetEntry.id].sort());
});

test("a member without risk management rights sees no bulk selection or owner reassignment controls", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    workspaceId: "risk-fixture",
    memberId: owner,
    role: "operator",
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  await mockSession(page, () => controlOwner);
  await page.route(riskPath, (route) =>
    route.fulfill({
      json: {
        access: controlOwner,
        risks: [{ ...original, ownerMemberId: owner, ownerActive: true, owner: person(owner, "Lena Fischer") }],
        nextBefore: null,
      },
    }));

  await page.goto("/risk-register");
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(table).toContainText(original.title);
  await expect(table.getByRole("checkbox")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Reassign owner" })).toHaveCount(0);
});

test("Open and Closed tabs read open and closed risks from the server and keep the list in the URL", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const lena = person(owner, "Lena Fischer");
  const openRisk: Risk = { ...original, id: "29", title: "Backups are not restored in drills", ownerMemberId: owner, ownerActive: true, owner: lena, closure: null };
  const closedRisk: Risk = {
    ...original,
    id: "32",
    title: "Legacy VPN stays reachable",
    ownerMemberId: owner,
    ownerActive: true,
    owner: lena,
    closure: { closedAt: "2026-12-02T09:00:00Z", closedByMemberId: operator.memberId, closedBy: person(operator.memberId, "Priya Shah"), reason: "VPN retired." },
  };
  const statuses: (string | null)[] = [];
  await page.route(riskPath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    statuses.push(status);
    const risks = [openRisk, closedRisk].filter((risk) => (status === "closed" ? risk.closure : !risk.closure));
    return route.fulfill({ json: { access: operator, risks, nextBefore: null, hasMore: false, owners: [lena] } });
  });

  await page.goto("/risk-register");
  const lists = page.getByRole("navigation", { name: "Risk lists", exact: true });
  const openTab = lists.getByRole("link", { name: "Open", exact: true });
  const closedTab = lists.getByRole("link", { name: "Closed", exact: true });
  const table = page.getByRole("table", { name: "Recorded risks" });
  await expect(openTab).toHaveAttribute("aria-current", "page");
  await expect(closedTab).toHaveAttribute("href", /[?&]list=closed(?:&|$)/);
  await expect(table.getByRole("link", { name: openRisk.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: closedRisk.title, exact: true })).toHaveCount(0);
  expect(statuses.at(-1)).toBe("open");

  // The Status filter narrows the Open list to one acceptance state; Open and Closed are the tabs, not its options.
  await (await revealFilterCombobox(page, /^Status\b/)).click();
  await expect(page.getByRole("option", { name: "Accepted", exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: "Open", exact: true })).toHaveCount(0);
  await expect(page.getByRole("option", { name: "Closed", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Needs acceptance", exact: true }).click();
  await expect.poll(() => statuses.at(-1)).toBe("needs_acceptance");
  await page.keyboard.press("Escape");

  await closedTab.click();
  await expect(page).toHaveURL(/[?&]list=closed(?:&|$)/);
  await expect(closedTab).toHaveAttribute("aria-current", "page");
  await expect(table.getByRole("link", { name: closedRisk.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: openRisk.title, exact: true })).toHaveCount(0);
  expect(statuses.at(-1)).toBe("closed");
  // A closed risk is in no acceptance state, so the Closed list offers no Status filter.
  await openOverflowFilters(page);
  await expect(page.getByRole("combobox", { name: /^Owner\b/ })).toBeVisible();
  await expect(page.getByRole("combobox", { name: /^Status\b/ })).toHaveCount(0);
  // The row opens the risk without leaving the Closed list.
  await expect(table.getByRole("link", { name: closedRisk.title, exact: true })).toHaveAttribute("href", /[?&]list=closed(?:&|$)/);

  await page.reload();
  await expect(closedTab).toHaveAttribute("aria-current", "page");
  await expect(table.getByRole("link", { name: closedRisk.title, exact: true })).toBeVisible();

  await openTab.click();
  await expect(page).not.toHaveURL(/[?&]list=/);
  await expect(openTab).toHaveAttribute("aria-current", "page");
  await expect(table.getByRole("link", { name: openRisk.title, exact: true })).toBeVisible();
  expect(statuses.at(-1)).toBe("open");
});

test("the Open and Closed tabs show how many risks each list holds under the search and filters", async ({ page }) => {
  await mockSession(page);
  const lena = person(owner, "Lena Fischer");
  const openRisk: Risk = { ...original, id: "29", title: "Backups are not restored in drills", ownerMemberId: owner, ownerActive: true, owner: lena, closure: null };
  const reads: URLSearchParams[] = [];
  await page.route(riskPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    reads.push(params);
    const counts = params.get("q") ? { open: 1, closed: 0 } : { open: 12, closed: 3 };
    return route.fulfill({ json: { access: operator, risks: [openRisk], nextBefore: null, hasMore: false, owners: [lena], counts } });
  });

  await page.goto("/risk-register");
  const lists = page.getByRole("navigation", { name: "Risk lists", exact: true });
  await expect(lists.getByRole("link", { name: "Open 12", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(lists.getByRole("link", { name: "Closed 3", exact: true })).toBeVisible();
  // The row count is the list's total, for screen readers, rather than the rows on this page.
  await expect(page.getByRole("status").filter({ hasText: "12 risks" })).toHaveCount(1);

  await page.getByRole("searchbox", { name: "Search risks" }).fill("backups");
  await expect(lists.getByRole("link", { name: "Open 1", exact: true })).toBeVisible();
  await expect(lists.getByRole("link", { name: "Closed 0", exact: true })).toBeVisible();
  expect(reads.at(-1)?.get("q")).toBe("backups");
});

/**
 * A register holding one risk (29) that Close and Reopen move between the lists: the mock applies each write and
 * answers the Open and Closed lists and the record read from it. `holdDetail` keeps the record read from answering
 * until `releaseDetail`, so a screen that waits for it shows.
 */
async function mockRiskClosure(page: Page, { closed = false }: { closed?: boolean } = {}) {
  await mockSession(page);
  const lena = person(owner, "Lena Fischer");
  const closure = (reason: string) => ({
    closedAt: "2026-12-02T09:00:00Z", closedByMemberId: operator.memberId, closedBy: person(operator.memberId, "Priya Shah"), reason,
  });
  let risk: Risk = {
    ...original, id: "29", title: "Backups are not restored in drills", ownerMemberId: owner, ownerActive: true, owner: lena,
    closure: closed ? closure("VPN retired.") : null,
  };
  let held: Promise<void> | undefined;
  let release = () => {};
  await page.route(riskPath, (route) => {
    const onClosedList = new URL(route.request().url()).searchParams.get("status") === "closed";
    const risks = Boolean(risk.closure) === onClosedList ? [risk] : [];
    return route.fulfill({ json: { access: operator, risks, nextBefore: null, hasMore: false, owners: [lena] } });
  });
  await page.route(riskDetailPath, async (route) => {
    await held;
    return route.fulfill({ json: { access: operator, risk } });
  });
  await page.route("**/api/program/risks/29/close", (route) => {
    risk = { ...risk, closure: closure((route.request().postDataJSON() as { reason: string }).reason) };
    return route.fulfill({ json: { access: operator, risk } });
  });
  await page.route("**/api/program/risks/29/reopen", (route) => {
    risk = { ...risk, closure: null };
    return route.fulfill({ json: { access: operator, risk } });
  });
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  return {
    title: risk.title,
    holdDetail: () => { held = new Promise<void>((resolve) => { release = resolve; }); },
    releaseDetail: () => release(),
  };
}

async function closeRiskFromMenu(page: Page, reason: string) {
  await page.getByRole("button", { name: "More risk actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Close risk", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Close risk", exact: true });
  await dialog.getByRole("textbox", { name: /Closure reason/ }).fill(reason);
  await dialog.getByRole("button", { name: "Close risk", exact: true }).click();
}

for (const surface of ["record page", "peek"] as const) {
  test(`closing a risk from the Open list keeps its ${surface} on screen while the closed risk is read again`, async ({ page }) => {
    const register = await mockRiskClosure(page);
    await page.goto(surface === "peek" ? "/risk-register?peek=risk:29" : "/risk-register?risk=29");
    const shown = surface === "peek"
      ? page.getByRole("dialog", { name: register.title, exact: true })
      : page.getByRole("heading", { name: register.title, level: 1 });
    await expect(shown).toBeVisible();

    register.holdDetail();
    try {
      await closeRiskFromMenu(page, "Closing test.");
      await expect(notifications(page).getByText("Risk closed.")).toBeVisible();
      // The risk has left the Open list, but what the close returned is already on screen: the closed risk shows its
      // Reopen action without waiting for a read, and no loading state replaces it.
      await expect(page.getByRole("button", { name: "Reopen risk", exact: true })).toBeVisible();
      await expect(page.getByRole("status", { name: "Loading risk" })).toHaveCount(0);
      await expect(shown).toBeVisible();
    } finally {
      register.releaseDetail();
    }
    await expect(shown).toBeVisible();
    await expect(page.getByRole("button", { name: "Reopen risk", exact: true })).toBeVisible();
  });
}

test("a risk moves from Open to Closed after Close and back after Reopen", async ({ page }) => {
  const register = await mockRiskClosure(page);
  const lists = page.getByRole("navigation", { name: "Risk lists", exact: true });
  const table = page.getByRole("table", { name: "Recorded risks" });
  const row = table.getByRole("link", { name: register.title, exact: true });

  await page.goto("/risk-register?risk=29");
  await expect(page.getByRole("heading", { name: register.title, level: 1 })).toBeVisible();
  await closeRiskFromMenu(page, "Closing test.");
  await expect(notifications(page).getByText("Risk closed.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Reopen risk", exact: true })).toBeVisible();

  // The record was opened without a list, but a closed risk's breadcrumb goes to the Closed list, where the risk now is.
  const breadcrumb = page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks", exact: true });
  await expect(breadcrumb).toHaveAttribute("href", /[?&]list=closed(?:&|$)/);
  await breadcrumb.click();
  await expect(page).toHaveURL(/[?&]list=closed(?:&|$)/);
  await expect(lists.getByRole("link", { name: "Closed", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(row).toBeVisible();
  await lists.getByRole("link", { name: "Open", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No open risks" })).toBeVisible();
  await expect(row).toHaveCount(0);

  // Reopening it from the Closed list moves it back.
  await lists.getByRole("link", { name: "Closed", exact: true }).click();
  await row.click();
  const peek = page.getByRole("dialog", { name: register.title, exact: true });
  await peek.getByRole("button", { name: "Reopen risk", exact: true }).click();
  const reopenDialog = page.getByRole("dialog", { name: "Reopen risk", exact: true });
  await reopenDialog.getByRole("textbox", { name: /Reason for reopening/ }).fill("Reopening test.");
  await reopenDialog.getByRole("button", { name: "Reopen risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk reopened.")).toBeVisible();
  await expect(peek.getByRole("button", { name: "Reassess risk", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No closed risks" })).toBeVisible();
  await lists.getByRole("link", { name: "Open", exact: true }).click();
  await expect(row).toBeVisible();
});

test("a closed risk opened from another screen returns to the Closed list from its breadcrumb", async ({ page }) => {
  const register = await mockRiskClosure(page, { closed: true });
  await page.goto("/risk-register?risk=29");
  await expect(page.getByRole("heading", { name: register.title, level: 1 })).toBeVisible();
  const breadcrumb = page.getByRole("navigation", { name: "Risk navigation" }).getByRole("link", { name: "Risks", exact: true });
  await expect(breadcrumb).toHaveAttribute("href", /[?&]list=closed(?:&|$)/);
  await breadcrumb.click();
  await expect(page.getByRole("table", { name: "Recorded risks" }).getByRole("link", { name: register.title, exact: true })).toBeVisible();
});

test("reconciles filtered register caches after create and reassessment without injecting non-matching rows", async ({ page }) => {
  await mockSession(page);
  const mitigateRisk: Risk = {
    ...original,
    id: "29",
    title: "Mitigated backup lag",
    ownerMemberId: owner,
    ownerActive: true,
    owner: person(owner, "Lena Fischer"),
    likelihood: "medium",
    impact: "medium",
    treatment: { strategy: "mitigate", rationale: "Monitor replication." },
    closure: null,
  };
  let serverRisks: Risk[] = [mitigateRisk];

  await page.route(riskPath, (route) => {
    if (route.request().method() === "POST") {
      const body: CreateRisk = route.request().postDataJSON();
      const created = report(body, [], { id: "32", closure: null });
      serverRisks = [created, ...serverRisks];
      return route.fulfill({ status: 201, json: { access: operator, risk: created } });
    }
    const url = new URL(route.request().url());
    const statusParam = url.searchParams.get("status");
    const treatmentParam = url.searchParams.get("treatment");
    const filtered = serverRisks.filter((entry) => {
      if (statusParam === "closed" && !entry.closure) return false;
      if (treatmentParam === "mitigate" && entry.treatment?.strategy !== "mitigate") return false;
      return true;
    });
    return route.fulfill({
      json: {
        access: operator,
        risks: filtered,
        nextBefore: null,
        hasMore: false,
        owners: [person(owner, "Lena Fischer"), person(operator.memberId, "Priya Shah")],
      },
    });
  });
  await page.route(riskDetailPath, (route) => {
    const id = /\/api\/program\/risks\/(\d+)/.exec(route.request().url())?.[1];
    const found = serverRisks.find((entry) => entry.id === id);
    return found
      ? route.fulfill({ json: { access: operator, risk: found } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route(revisionsPath, (route) => {
    if (route.request().method() === "POST") {
      const body: ReviseRisk = route.request().postDataJSON();
      const revised = report(body, [], {
        id: "29",
        revision: 2,
        createdByMemberId: original.createdByMemberId,
        revisedAt: "2026-12-03T10:00:00Z",
        revisedByMemberId: operator.memberId,
        closure: null,
      });
      serverRisks = serverRisks.map((entry) => (entry.id === "29" ? revised : entry));
      return route.fulfill({ status: 201, json: { access: operator, risk: revised } });
    }
    return route.fulfill({ json: { access: operator, revisions: serverRisks.filter((r) => r.id === "29"), lifecycleEvents: [], nextBefore: null } });
  });

  await page.goto("/risk-register");
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(mitigateRisk.title);

  // 1. On the Closed list (0 rows), create a new open risk -> must NOT inject into the Closed list.
  const lists = page.getByRole("navigation", { name: "Risk lists", exact: true });
  await lists.getByRole("link", { name: "Closed", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No closed risks" })).toBeVisible();

  const form = await openForm(page);
  await form.getByRole("textbox", { name: /^Title/ }).fill("Newly opened API timeout");
  await form.getByRole("textbox", { name: /^Risk statement/ }).fill("Timeouts cascade across retries.");
  await form.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk saved.")).toBeVisible();
  // The new risk is open, so its peek opens over the Open list rather than the Closed list it was added from.
  const peek = page.getByRole("dialog", { name: "Newly opened API timeout", exact: true });
  await expect(peek).toBeVisible();
  await expect(page).not.toHaveURL(/[?&]list=/);
  await expect(lists.getByRole("link", { name: "Open", exact: true })).toHaveAttribute("aria-current", "page");
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page).not.toHaveURL(/[?&]list=/);

  // The Open list refetches its cached page and shows the newly created risk, while the Closed list stays empty.
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Newly opened API timeout");
  await lists.getByRole("link", { name: "Closed", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No closed risks" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toHaveCount(0);
  await lists.getByRole("link", { name: "Open", exact: true }).click();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText("Newly opened API timeout");

  // 2. Filter by Treatment = Mitigate, reassess the matching risk to Accept -> drops out of filtered list.
  await page.getByRole("combobox", { name: "Treatment" }).click();
  await page.getByRole("option", { name: "Mitigate", exact: true }).click();
  await expect(page.getByRole("table", { name: "Recorded risks" })).toContainText(mitigateRisk.title);
  await page.getByRole("table", { name: "Recorded risks" }).getByRole("link", { name: mitigateRisk.title, exact: true }).click();
  const mitigatePeek = page.getByRole("dialog", { name: mitigateRisk.title, exact: true });
  await mitigatePeek.getByRole("button", { name: "Reassess risk", exact: true }).click();
  const editForm = page.getByRole("dialog", { name: "Reassess risk", exact: true });
  await selectOption(page, editForm, /^Treatment strategy/, "Accept");
  await editForm.getByRole("textbox", { name: /^Treatment rationale/ }).fill("Within risk appetite.");
  await editForm.getByRole("button", { name: "Save risk", exact: true }).click();
  await expect(notifications(page).getByText("Risk reassessment saved.")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("heading", { name: "No risks match" })).toBeVisible();
});

test("sends expectedRevision on treatment item cancel, withdraws on ControlScopeError, and maps 400 reason_required on close", async ({ page }) => {
  await mockSession(page);
  const cancelPayloads: Record<string, unknown>[] = [];
  let cancelMode: "conflict" | "scope_error" = "conflict";
  const activeRisk: Risk = {
    ...original,
    id: "29",
    ownerMemberId: owner,
    ownerActive: true,
    owner: person(owner, "Lena Fischer"),
    closure: null,
  };
  const treatmentItem = {
    id: "55",
    riskId: "29",
    title: "Enable TLS pinning",
    description: null,
    ownerMemberId: owner,
    owner: person(owner, "Lena Fischer"),
    ownerActive: true,
    dueOn: "2028-03-01",
    status: "open",
    overdue: false,
    controlId: "101",
    controlTitle: "TLS encryption in transit",
    revision: 2,
    createdAt: original.createdAt,
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    updatedAt: original.createdAt,
    updatedByMemberId: operator.memberId,
    updatedBy: person(operator.memberId, "Priya Shah"),
    completedAt: null,
    cancelledAt: null,
    cancelledByMemberId: null,
    cancelledBy: null,
  };
  await page.route(riskPath, (route) => route.fulfill({
    json: { access: operator, risks: [activeRisk], nextBefore: null, hasMore: false, owners: [person(owner, "Lena Fischer")] },
  }));
  await page.route("**/api/program/risks/29/treatment-controls*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/program/risks/29/treatment-items*", (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, items: [treatmentItem], nextAfter: null } });
    }
    return route.continue();
  });
  await page.route("**/api/program/risks/29/treatment-items/55/cancel", (route) => {
    cancelPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
    if (cancelMode === "conflict") {
      return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    }
    return route.fulfill({
      status: 200,
      json: { access: { ...operator, workspaceId: "other-workspace" }, item: { ...treatmentItem, revision: 3, cancelledAt: original.createdAt } },
    });
  });
  await page.route("**/api/program/risks/29/close", (route) =>
    route.fulfill({ status: 400, json: { error: "reason_required" } }));
  await page.route("**/api/controls/101/revisions*", (route) =>
    route.fulfill({
      status: 200,
      json: { access: { ...operator, workspaceId: "other-workspace" }, revisions: [], nextBefore: null },
    }));

  await page.goto("/risk-register?risk=29");

  // 1. 400 reason_required on Close risk sets field-level invalid state on the reason textbox.
  await page.getByRole("button", { name: "More risk actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Close risk", exact: true }).click();
  const closeDialog = page.getByRole("dialog", { name: "Close risk", exact: true });
  await closeDialog.getByRole("textbox", { name: /Closure reason/ }).fill("Closing test.");
  await closeDialog.getByRole("button", { name: "Close risk", exact: true }).click();
  await expect(closeDialog.getByRole("textbox", { name: /Closure reason/ })).toHaveAttribute("aria-invalid", "true");
  await closeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  const discardClose = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discardClose).toBeVisible();
  await discardClose.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(closeDialog).toHaveCount(0);

  // 2. Cancelling a treatment item sends expectedRevision and handles 409 revision_changed.
  await page.getByRole("button", { name: "More actions for Enable TLS pinning", exact: true }).click();
  await page.getByRole("menuitem", { name: "Cancel item", exact: true }).click();
  const cancelDialog = page.getByRole("alertdialog", { name: /Cancel Enable TLS pinning/ });
  await cancelDialog.getByRole("button", { name: "Cancel item", exact: true }).click();
  await expect.poll(() => cancelPayloads.length).toBe(1);
  expect(cancelPayloads[0]).toMatchObject({ expectedRevision: 2 });
  await expect(cancelDialog).toContainText(/changed since you opened it/i);

  // 3. ControlScopeError on treatment item cancel withdraws the screen.
  cancelMode = "scope_error";
  await cancelDialog.getByRole("button", { name: "Retry cancellation", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();

  // 4. ControlScopeError in RiskControlPeek also withdraws the screen.
  await page.goto("/risk-register?risk=29&peek=control:101");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
});

test("filter risks by likelihood and impact across reloads", async ({ page }) => {
  await mockSession(page);
  const risks: Risk[] = [
    {
      ...original, likelihood: "medium", impact: "high", likelihoodScore: 3, impactScore: 4,
      residualLikelihood: "low", residualImpact: "low", residualLikelihoodScore: 2, residualImpactScore: 1,
    },
    { ...original, id: "28", title: "Archive retention can lapse", likelihood: "medium", impact: "low" },
    { ...original, id: "27", title: "Backup can fail", impact: "high" },
    { ...original, id: "26", title: "Certificates can expire" },
  ];
  await page.route(riskPath, (route) => route.fulfill({ json: { access: operator, risks, nextBefore: null } }));
  await page.goto("/risk-register");
  const table = page.getByRole("table", { name: "Recorded risks" });
  // The matrix stays closed until asked for.
  const inherentEmpty = page.getByRole("button", { name: "Inherent: Possible likelihood, Negligible impact, 1 risk", exact: true });
  await expect(inherentEmpty).toHaveCount(0);
  await page.getByRole("button", { name: "Risk matrix", exact: true }).click();
  // A risk from before scores existed reads at its band's score: medium 3, low 1.
  await inherentEmpty.click();
  await expect(table.getByRole("link")).toHaveCount(1);
  await expect(table).toContainText("Archive retention can lapse");
  await page.getByRole("radio", { name: "Residual", exact: true }).click();
  const residual = page.getByRole("button", { name: "Residual: Unlikely likelihood, Negligible impact, 1 risk", exact: true });
  await residual.click();
  await expect(page).toHaveURL(/matrix=residual-2-1/);
  await expect(table.getByRole("link")).toHaveCount(1);
  await expect(table).toContainText(original.title);
  await page.getByRole("radio", { name: "Inherent", exact: true }).click();
  const cell = page.getByRole("button", { name: "Inherent: Possible likelihood, Major impact, 1 risk", exact: true });
  await cell.press("Enter");
  await expect(page).toHaveURL(/matrix=inherent-3-4/);
  await expect(table.getByRole("link")).toHaveCount(1);
  // A filtered matrix opens on reload at the filtered assessment.
  await page.reload();
  await expect(cell).toHaveAttribute("aria-pressed", "true");
  await expect(page).toHaveURL(/matrix=inherent-3-4/);
  await expect(table.getByRole("link")).toHaveCount(1);
  await expect(table).toContainText(original.title);
  await page.getByRole("button", { name: "Unassessed 2", exact: true }).click();
  await expect(table).toContainText("Backup can fail");
  await expect(table).toContainText("Certificates can expire");
  await expect(table.getByRole("link")).toHaveCount(2);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/matrix=/);
  await expect(table.getByRole("link")).toHaveCount(4);
});
