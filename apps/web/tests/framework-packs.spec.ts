import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { mockReadiness, type FrameworkReadiness } from "./support/readiness";
import { notifications } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type ControlTest = components["schemas"]["RequirementControlTest"];
type AuditPeriod = components["schemas"]["AuditPeriod"];
type ControlPeriods = components["schemas"]["ControlPeriods"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const iso: Pack = {
  origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 10, mappedRequirementCount: 0, active: false,
  activation: null, recorded: null,
};
const soc2: Pack = { ...iso, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security", requirementCount: 33 };
const gdpr: Pack = { ...iso, framework: "eu-gdpr", edition: "2016/679", name: "GDPR", requirementCount: 41 };
const custom: Pack = {
  ...iso, origin: "custom", framework: "northwind-vendor-security", edition: "2026", name: "Northwind vendor security standard",
  requirementCount: 12, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-11-24T09:30:00Z" },
  recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-11-24T09:30:00Z" },
};
const control: Control = {
  id: "12", title: "Quarterly access review", objective: "Review production access every quarter.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 1, revisedAt: "2026-12-01T09:00:00Z", revisedByMemberId: operator.memberId,
};
const inventory: Control = { ...control, id: "7", title: "Asset inventory review" };

function packs(isoActive: boolean) {
  return [{ ...iso, active: isoActive }, { ...soc2 }, { ...gdpr }, custom];
}

function requirement(identifier: string, title: string, parent: string | null, state: Requirement["state"]): Requirement {
  return { identifier, title, parent, description: null, state, controls: [], notAdopted: [], policies: [] };
}

function mappedTo(source: Control) {
  return {
    controlId: source.id, title: source.title, ownerMemberId: operator.memberId, applicability: "applicable" as const,
    controlRevision: 1, mappedByMemberId: operator.memberId, mappedAt: recordedAt,
  };
}

function gaps(accessRuleMapped: boolean, alsoMapped: Control[] = []): Gaps {
  const assets = requirement("A.5.9", "Inventory of information and other assets", "A.5", "mapped");
  assets.controls = [mappedTo(inventory)];
  const accessRule = requirement("A.5.15", "Access control", "A.5", accessRuleMapped ? "mapped" : "no_control");
  accessRule.description = "Rules to control physical and logical access to information are established and applied.";
  if (accessRuleMapped) accessRule.controls = [mappedTo(control), ...alsoMapped.map(mappedTo)];
  const requirements = [
    requirement("A", "Annex A reference controls", null, "section"),
    requirement("A.5", "Organizational controls", "A", "section"),
    requirement("A.5.1", "Policies for information security", "A.5", "no_control"),
    requirement("A.5.2", "Information security roles and responsibilities", "A.5", "no_control"),
    assets,
    accessRule,
    requirement("A.5.16", "Identity management", "A.5", "no_control"),
    requirement("A.6", "People controls", "A", "section"),
    requirement("A.6.1", "Screening", "A.6", "no_control"),
    requirement("A.6.3", "Information security awareness and training", "A.6", "no_control"),
    requirement("A.8", "Technological controls", "A", "section"),
    requirement("A.8.5", "Secure authentication", "A.8", "no_control"),
    requirement("A.8.15", "Logging", "A.8", "no_control"),
    requirement("A.8.24", "Use of cryptography", "A.8", "no_control"),
  ];
  const mapped = requirements.filter((item) => item.state === "mapped").length;
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  return {
    access: operator,
    pack: { ...iso, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt }, requirementCount: mapped + noControl },
    counts: { noControl, mapped },
    requirements,
    unmappedCitations: accessRuleMapped ? [] : [{
      controlId: control.id, controlTitle: control.title, edition: "2022", referenceCode: "A.5.15", requirementIdentifier: "A.5.15",
    }],
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
}

const owner = { id: operator.memberId, displayName: "Priya Shah" };

/** A calendar day `days` from today (negative for the past), as the API writes dates. */
function dayFromNow(days: number) {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}

/** ISO/IEC 27001 with A.5.9 met and A.5.15 not met: its control has no evidence, a failed check and a missing document. */
function isoReadiness(): FrameworkReadiness {
  return {
    asOf: recordedAt,
    judgedOn: recordedAt.slice(0, 10),
    figure: { met: 1, applicable: 2, percent: 50, dueSoon: 0, notMet: 1, notApplicable: 0 },
    controls: { met: 1, total: 2, missing: [
      {
        controlId: control.id, title: control.title, owner, freshness: { state: "never_provided", date: null },
        documentsNotCollected: 2, requirements: ["A.5.15"],
      },
    ] },
    checks: { met: 2, total: 3, missing: [{
      controlId: control.id, controlTitle: control.title, checkId: "31", title: "Console users sign in with MFA",
      result: "failed", checkedAt: recordedAt, requirements: ["A.5.15"], notReported: false,
    }] },
    policies: { met: 1, total: 1, missing: [] },
    evidenceDocuments: { met: 1, total: 3, missing: [
      {
        controlId: control.id, controlTitle: control.title, itemId: "4", name: "Access review sign-off", state: "missing",
        evidenceOn: null, dueOn: null, requirements: ["A.5.15"],
      },
      {
        controlId: control.id, controlTitle: control.title, itemId: "5", name: "Leaver report", state: "stale",
        evidenceOn: dayFromNow(-120), dueOn: dayFromNow(-29), requirements: ["A.5.15"],
      },
    ] },
    requirements: [{ identifier: "A.5.15", title: "Access control", state: "not_met" }],
  };
}

/** The ISO gap view with each mapped requirement judged and each mapped control carrying its owner and evidence. */
function judgedGaps(): Gaps {
  const view = gaps(true);
  for (const item of view.requirements) {
    if (item.identifier === "A.5.9") item.readiness = "met";
    if (item.identifier === "A.5.15") item.readiness = "not_met";
    item.controls = item.controls.map((mapped) => ({
      ...mapped, owner,
      evidence: mapped.controlId === control.id
        ? { freshness: { state: "never_provided", date: null }, checks: { passed: 1, failed: 1, insufficientEvidence: 0, notReported: 0 }, documentsNotCollected: 2 }
        : { freshness: { state: "current", date: "2026-11-30" }, checks: { passed: 1, failed: 0, insufficientEvidence: 0, notReported: 0 }, documentsNotCollected: 0 },
    }));
  }
  return view;
}

async function openJudgedIso(page: Page, readiness: () => FrameworkReadiness = isoReadiness) {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: judgedGaps() }));
  return mockReadiness(page, operator, readiness);
}

async function mockPackRoutes(page: Page, state: { isoActive: boolean; mapped: boolean; writes: unknown[]; alsoMapped?: Control[] }) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(state.isoActive), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    state.writes.push(route.request().postDataJSON());
    state.isoActive = true;
    return route.fulfill({ json: { access: operator, pack: { ...iso, active: true } } });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({
    json: gaps(state.mapped, state.alsoMapped),
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    state.writes.push(body);
    if (body.controlId === control.id) state.mapped = true;
    else state.alsoMapped = [...(state.alsoMapped ?? []), inventory];
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: String(4 + state.writes.length), requirementIdentifier: body.requirementIdentifier, controlId: body.controlId, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [control, inventory], nextBefore: null },
  }));
  await mockControlTests(page, () => []);
}

const testControl = (source: Control) => ({ controlId: source.id, controlRevision: source.revision, title: source.title });
const codeScanning: ControlTest = {
  ruleId: "github.code-scanning-enabled", title: "Code scanning enabled", provider: "github",
  controls: [testControl(control)],
};

/**
 * Answers each requirement's tests of mapped controls, or a status the read is refused with, and
 * records which requirements were read.
 */
async function mockControlTests(page: Page, answer: (identifier: string) => ControlTest[] | number,
  pack = "shipped/iso-iec-27001/2022") {
  const reads: string[] = [];
  await page.route(`**/api/framework-packs/${pack}/requirements/*/control-tests`, (route) => {
    const identifier = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2) ?? "");
    reads.push(identifier);
    const answered = answer(identifier);
    return typeof answered === "number"
      ? route.fulfill({ status: answered, json: { error: answered === 401 ? "sign_in_required" : "unavailable" } })
      : route.fulfill({ json: { access: operator, tests: answered } });
  });
  return reads;
}

/** Maps a control to the open requirement from its detail, as a person does. */
async function mapFromDetail(page: Page, source: Control) {
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await drawer.getByRole("checkbox", { name: source.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(drawer).toHaveCount(0);
}

/** What a control's page reads, so a link to the control can be followed to it. */
async function routeControlPage(page: Page, source: Control) {
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(`**/api/controls/${source.id}/revisions*`, (route) =>
    route.fulfill({ json: { access: operator, revisions: [source], nextBefore: null } }));
  await page.route(`**/api/controls/${source.id}/policies*`, (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${source.id}/reviews`, (route) => route.fulfill({ json: {
    access: operator, reviews: [], nextBefore: null,
    schedule: { intervalMonths: 12, dueOn: source.nextReviewOn, state: null, revision: source.revision, intervalMonthsMax: 12 },
  } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

/** Maps the stored control to A.5.15 from the requirement's own detail, which leaves the address as it is. */
async function mapFromRequirement(page: Page) {
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await drawer.getByRole("checkbox", { name: control.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(drawer).toBeHidden();
}

/** ISO/IEC 27001 as of a closed audit period's last day: nothing met, and the failed check not yet passing either. */
function isoReadinessOn(day: string): FrameworkReadiness {
  const readiness = isoReadiness();
  return {
    ...readiness, judgedOn: day,
    figure: { met: 0, applicable: 2, percent: 0, dueSoon: 0, notMet: 2, notApplicable: 0 },
    checks: { ...readiness.checks, met: 0 },
    requirements: [{ identifier: "A.5.9", title: "Inventory of information and other assets", state: "not_met" }, ...readiness.requirements],
  };
}

/**
 * Answers ISO/IEC 27001's readiness today, and as of each closed audit period in `periods` with `evidencePeriods` for
 * it; a period not among them is refused as the server refuses it. Returns the `period` of each read, `null` for today.
 */
async function openIsoWithPeriods(page: Page, periods: AuditPeriod[], evidencePeriods: (period: AuditPeriod) => ControlPeriods[] = () => []) {
  await openJudgedIso(page);
  const reads: (string | null)[] = [];
  await page.route(/\/api\/framework-packs\/shipped\/iso-iec-27001\/2022\/readiness(?:\?|$)/, (route) => {
    const asked = new URL(route.request().url()).searchParams.get("period");
    reads.push(asked);
    if (asked === null) {
      return route.fulfill({ json: { access: operator, pack: iso, readiness: isoReadiness(), period: null, periods, evidencePeriods: [] } });
    }
    const period = periods.find((entry) => entry.engagementId === asked);
    if (!period) return route.fulfill({ status: 404, json: { error: "audit_period_unavailable" } });
    return route.fulfill({
      json: { access: operator, pack: iso, readiness: isoReadinessOn(period.lastDay), period, periods, evidencePeriods: evidencePeriods(period) },
    });
  });
  return reads;
}

async function choosePeriod(page: Page, name: string | RegExp) {
  await page.getByRole("region", { name: "Readiness", exact: true }).getByRole("combobox", { name: "Audit period" }).click();
  await page.getByRole("option", { name }).click();
}

test("activates a shipped pack, lists requirements with no control and maps a control from the requirement", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: false, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);

  await page.goto("/?view=frameworks");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("button", { name: "Import custom pack" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Import custom pack/ })).toHaveCount(1);
  await expect(page.getByText("Custom pack", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await expect(confirm).toBeVisible();
  expect(state.writes).toHaveLength(0);
  await confirm.getByRole("button", { name: "Activate framework" }).click();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  await notifications(page).getByRole("link", { name: "View" }).click();
  await expect(page).toHaveURL(/pack=shipped%2Fiso-iec-27001%2F2022/);
  expect(state.writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, active: true });
  if ((page.viewportSize()?.width ?? 0) < 1024) {
    await page.getByRole("combobox", { name: "ISO/IEC 27001 sections" }).click();
    await page.getByRole("option", { name: "Requirements", exact: true }).click();
  } else {
    await page.getByRole("navigation", { name: "ISO/IEC 27001 sections" }).getByRole("link", { name: "Requirements", exact: true }).click();
  }

  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to frameworks" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Map control", exact: true })).toBeEnabled();
  await expect(page.getByText("No control").first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "Unmapped citations" })).toBeVisible();
  expect(await page.locator("body").innerText()).not.toContain("%");

  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  const detail = page.getByRole("heading", { name: /A\.5\.15 Access control/ });
  if ((page.viewportSize()?.width ?? 0) < 1024) await expect(detail).toBeFocused();
  else await expect(detail).toBeVisible();
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await expect(drawer.getByRole("button", { name: /^Requirement/ })).toContainText("A.5.15 Access control");
  await drawer.getByRole("checkbox", { name: control.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(page.getByLabel("Notifications").getByText(`${control.title} mapped to A.5.15.`)).toBeVisible();
  expect(state.writes[1]).toMatchObject({ requirementIdentifier: "A.5.15", controlId: control.id });
  await expect(page.getByRole("link", { name: control.title })).toBeVisible();

  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
});

test("the framework page shows one readiness figure, its parts as counts, and each part lists exactly what it is missing", { tag: "@narrow" }, async ({ page }) => {
  await openJudgedIso(page);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness).toContainText("50%");
  await expect(readiness).toContainText("1 of 2");
  // A percentage appears once, as the framework's readiness, on the same line as its count.
  const main = await page.getByRole("main").innerText();
  expect(main.match(/%/g)).toHaveLength(1);
  expect(main.split("\n").find((line) => line.includes("%"))).toMatch(/\b50%.*\b1 of 2\b/);
  const parts = readiness.getByRole("link", { name: /: \d+ of \d+$/ });
  await expect(parts).toHaveCount(4);
  for (const name of await parts.allInnerTexts()) expect(name).not.toContain("%");

  const expected: [string, string, number][] = [
    ["Controls with current evidence: 1 of 2", "controls", 1],
    ["Checks passing: 2 of 3", "checks", 1],
    ["Evidence documents collected: 1 of 3", "documents", 2],
    ["Policies in force: 1 of 1", "policies", 0],
  ];
  for (const [name, part, rows] of expected) {
    await readiness.getByRole("link", { name, exact: true }).click();
    await expect(page).toHaveURL(new RegExp(`missing=${part}`));
    const list = page.getByRole("region", { name: /not|without/ });
    await expect(list).toBeVisible();
    await expect(page.getByRole("tree")).toHaveCount(0);
    // Each missing item links to its control; a part with nothing missing lists no item.
    if (rows === 0) await expect(list.getByRole("link")).toHaveCount(0);
    else await expect(list.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) })).toHaveCount(rows);
    // The list never scrolls sideways, however narrow the screen.
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);
    await list.getByRole("button", { name: "Show requirements" }).click();
    await expect(page).not.toHaveURL(/missing=/);
    await expect(page.getByRole("tree")).toBeVisible();
  }

  await readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true }).click();
  const checks = page.getByRole("region", { name: /not passing/ });
  await expect(checks.getByRole("link", { name: control.title })).toHaveAttribute("href", /control=12/);
  await checks.getByRole("link", { name: "A.5.15" }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).not.toHaveURL(/missing=/);
  await expect(page.getByRole("heading", { name: /A\.5\.15 Access control/ })).toBeVisible();

  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
});

test("mapping a control reads the readiness again", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  // The figure's counts match none of the four parts', so only a new read can change the headline.
  const reads = await mockReadiness(page, operator, () => {
    const answer = isoReadiness();
    answer.figure = state.mapped
      ? { ...answer.figure, met: 4, applicable: 7, percent: 57, notMet: 3 }
      : { ...answer.figure, met: 3, applicable: 7, percent: 43, notMet: 4 };
    return answer;
  });
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const headline = page.getByRole("region", { name: "Readiness", exact: true }).getByText(/\d+%/);
  await expect(headline).toContainText("3 of 7");
  await expect.poll(() => reads.length).toBe(1);
  await mapFromRequirement(page);
  await expect.poll(() => reads.length).toBe(2);
  await expect(headline).toContainText("57%");
  await expect(headline).toContainText("4 of 7");
});

test("a requirement lists the tests of its mapped controls apart from its automated tests, read again whenever its mapped controls change", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[], alsoMapped: [] as Control[] };
  await mockPackRoutes(page, state);
  await mockConnectorCoverage(page);
  await routeControlPage(page, control);
  // Code scanning checks both controls, so the server lists it once the second is mapped too.
  const both: ControlTest = { ...codeScanning, controls: [testControl(control), testControl(inventory)] };
  const reads = await mockControlTests(page, (identifier) => identifier === "A.5.15" && state.alsoMapped.length > 0 ? [both] : []);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const automated = page.getByRole("region", { name: "Automated tests" });
  const ofControls = page.getByRole("region", { name: "Tests of mapped controls" });
  await expect(automated).toBeVisible();
  await expect(ofControls).toHaveCount(0);
  expect(reads).toEqual([]);

  const firstAnswer = page.waitForResponse(/\/requirements\/A\.5\.15\/control-tests$/);
  await mapFromDetail(page, control);
  await firstAnswer;
  await expect(page.getByRole("region", { name: "Mapped controls" }).getByRole("link", { name: control.title })).toBeVisible();

  await mapFromDetail(page, inventory);
  const listed = ofControls.getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed.getByRole("link", { name: "GitHub" })).toHaveAttribute("href", "/connectors/coverage?connector=github");
  await expect(listed.getByRole("link", { name: control.title })).toHaveAttribute("href", `/controls?control=${control.id}&revision=1`);
  await expect(listed.getByRole("link", { name: inventory.title })).toHaveAttribute("href", `/controls?control=${inventory.id}&revision=1`);
  await expect(automated.getByText(codeScanning.title, { exact: false })).toHaveCount(0);
  expect([...new Set(reads)]).toEqual(["A.5.15"]);
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);

  await listed.getByRole("link", { name: control.title }).click();
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
});

test("tests of mapped controls answered for another workspace are withdrawn, and the workspace reads its session again", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  // The second read of A.5.15 answers for the workspace another tab switched the session to.
  const scopes = [operator, { ...operator, workspaceId: "southwind" }];
  const reads: string[] = [];
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/control-tests", (route) => {
    const identifier = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2) ?? "");
    reads.push(identifier);
    if (identifier !== "A.5.15") return route.fulfill({ json: { access: operator, tests: [] } });
    return route.fulfill({ json: { access: scopes.shift() ?? operator, tests: [codeScanning] } });
  });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const ofControls = page.getByRole("region", { name: "Tests of mapped controls" });
  const listed = ofControls.getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed).toBeVisible();

  await page.getByRole("treeitem", { name: /A\.5\.9/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.9/);
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  // The answer is not this session's to show or to retry: the workspace reads its session again, and the tests
  // come back from a read in the session it confirms.
  await expect.poll(() => reads.filter((identifier) => identifier === "A.5.15").length).toBeGreaterThanOrEqual(3);
  await expect(listed).toBeVisible();
  await expect(ofControls.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("readiness is read as of a closed audit period's last day, labelled with that date, and Today reads today's again", async ({ page }) => {
  const surveillance: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const reads = await openIsoWithPeriods(page, [surveillance]);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  await expect(readiness.locator(`time[datetime="${recordedAt}"]`)).toBeVisible();

  await choosePeriod(page, /^ISO surveillance audit/);
  await expect(page).toHaveURL(/period=41/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 0 of 3", exact: true })).toBeVisible();
  await expect(readiness).toContainText("0 of 2");
  await expect(readiness.locator(`time[datetime="${surveillance.lastDay}"]`)).toBeVisible();
  await expect(readiness.locator(`time[datetime="${recordedAt}"]`)).toHaveCount(0);
  expect(reads).toContain("41");

  // What the period's figure is missing is read as of the same day.
  await readiness.getByRole("link", { name: "Checks passing: 0 of 3", exact: true }).click();
  await expect(page).toHaveURL(/missing=checks/);
  await expect(page).toHaveURL(/period=41/);
  await expect(page.getByRole("region", { name: "Requirements not met" })).toHaveCount(0);
  await readiness.getByRole("link", { name: /^Requirements not met/ }).click();
  await expect(page.getByRole("region", { name: "Requirements not met" }).getByRole("link", { name: /A\.5\.9/ })).toBeVisible();

  await choosePeriod(page, "Today");
  await expect(page).not.toHaveURL(/period=/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  await expect(readiness.locator(`time[datetime="${surveillance.lastDay}"]`)).toHaveCount(0);
});

test("non-operator role cannot open a US framework pack or read its requirements", async ({ page }) => {
  const reviewer = { workspaceId: "northwind", memberId: "sam-patel", role: "reviewer" } satisfies WorkspaceAccess;
  const reads: string[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/framework-packs/**", (route) => {
    reads.push(route.request().url());
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/frameworks?pack=shipped%2Fnist-sp-800-53%2Fr5-5.2.0&baseline=moderate");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Map control" })).toHaveCount(0);
  expect(reads).toEqual([]);
});
