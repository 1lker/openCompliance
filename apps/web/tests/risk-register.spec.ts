import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { Risk as DecodedRisk, RiskException } from "../src/risk-register/transport";
import { person } from "./support/people";
import { fieldError } from "./support/fields";
import { expectSelectedTabPanel } from "./support/tabs";
import { notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

type Risk = Omit<DecodedRisk, "exceptions" | "acceptance" | "ownerAcceptance"> & {
  exceptions?: RiskException[];
  acceptance?: DecodedRisk["acceptance"];
  ownerAcceptance?: DecodedRisk["ownerAcceptance"];
};
type CreateRisk = components["schemas"]["CreateProgramRisk"];
type ScopeEntry = components["schemas"]["ScopeEntry"];
const riskPath = /\/api\/program\/risks(?:\?|$)/;
const riskDetailPath = /\/api\/program\/risks\/(29|32)(?:\?|$)/;
const scopePath = /\/api\/program\/scope(?:\?|$)/;
const revisionsPath = /\/api\/program\/risks\/(29|32)\/revisions(?:\?|$)/;
const operator = { workspaceId: "risk-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const owner = "risk-owner";
const original: Risk = {
  scenarios: [],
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
    scenarios: input.scenarios ?? [],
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
  await expect(table).toContainText("5 × 3");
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
  const riskPages: Array<string | null> = [];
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
    // The register opens with the highest rating first, and an ordered list is paged by number.
    const params = new URL(route.request().url()).searchParams;
    expect(params.get("sort")).toBe("rating_desc");
    const older = params.get("page");
    riskPages.push(older);
    return route.fulfill({ json: {
      access: operator,
      risks: older ? [{ ...original, id: "17", title: "Older recorded risk" }] : [...(receipt ? [receipt] : []), original],
      nextBefore: null,
      hasMore: older === null,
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
  await expect(saved).toContainText("4 × 3");
  await expect(saved).toContainText("Mitigate");
  await expect(table.getByRole("row").filter({ hasText: original.title })).toContainText("No longer an operator");
  const pages = page.getByRole("navigation", { name: "Risk pages" });
  await pages.getByRole("button", { name: /next/i }).click();
  await expect(table).toContainText("Older recorded risk");
  await expect(saved).toHaveCount(0);
  expect(riskPages.filter((number) => number !== null)).toEqual(["2"]);
  await pages.getByRole("button", { name: /previous/i }).click();
  await expect(saved).toBeVisible();
  await expect(table).not.toContainText("Older recorded risk");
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
  await page.getByRole("button", { name: /^Risk status:/ }).click();
  await page.getByRole("menuitem", { name: "Close risk", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Close risk", exact: true });
  await dialog.getByRole("textbox", { name: /Closure reason/ }).fill(reason);
  await dialog.getByRole("button", { name: "Close risk", exact: true }).click();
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
