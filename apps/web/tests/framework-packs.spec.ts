import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { packAttributions } from "../src/framework-packs/packAttributions";
import { formatDate } from "../src/ui/format";
import { scanAccessibility } from "./support/accessibility";
import { NO_AUTOMATED_TEST } from "../src/connector-coverage/counting";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { mockReadiness, TODAY_READING, type FrameworkReadiness } from "./support/readiness";
import { notifications } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type ControlTest = components["schemas"]["RequirementControlTest"];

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

test("activates a shipped pack, lists requirements with no control and maps a control from the requirement", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: false, mapped: false, writes: [] as unknown[], alsoMapped: [] as Control[] };
  await mockPackRoutes(page, state);

  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await expect(confirm).toBeVisible();
  expect(state.writes).toHaveLength(0);
  await confirm.getByRole("button", { name: "Activate framework" }).click();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  const viewLink = notifications(page).getByRole("link", { name: "View" });
  await expect(viewLink).toBeVisible();
  await viewLink.click();
  await expect(page).toHaveURL(/pack=shipped%2Fiso-iec-27001%2F2022/);
  expect(state.writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, active: true });
  await page.getByRole("navigation", { name: "ISO/IEC 27001 sections" }).getByRole("link", { name: "Requirements", exact: true }).click();

  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 1 })).toBeVisible();
  await expect(page.getByText("Official identifiers", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Map control", exact: true })).toBeEnabled();
  await expect(page.getByRole("dialog", { name: "Map control", includeHidden: true })).toHaveCount(0);
  await expect(page.getByText("No control").first()).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Unmapped citations" })).toBeVisible();

  // Short attribution under the title and full licence, source and edition notes in the drawer.
  const attribution = packAttributions[iso.framework]!;
  const attributionLine = page.getByRole("button", { name: "Licence note" }).locator("..");
  for (const part of [attribution.source, attribution.edition, attribution.licence]) {
    await expect(attributionLine).toContainText(part);
  }
  await page.getByRole("button", { name: "Licence note" }).click();
  const notes = page.getByRole("dialog", { name: "Licence note" });
  await expect(notes.getByText(iso.licenceNote, { exact: true })).toBeVisible();
  await expect(notes.getByText(iso.sourceNote, { exact: true })).toBeVisible();
  await expect(notes.getByText(iso.edition, { exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(notes).toBeHidden();

  // Mapping from an unmapped citation pre-selects both requirement and control.
  await page.getByRole("button", { name: `Map ${control.title} to A.5.15` }).click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await expect(drawer.getByRole("button", { name: /^Requirement/ })).toContainText("A.5.15 Access control");
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeChecked();
  await expect(drawer.getByRole("region", { name: "Selected items" })).toContainText(control.title);
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(page.getByRole("dialog", { name: "Map control", includeHidden: true })).toHaveCount(0);
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveTitle(/^A\.5\.15 Access control · ISO\/IEC 27001 · /);
  await expect(page.getByRole("heading", { name: /A\.5\.15 Access control/ })).toBeVisible();
  await expect(page.getByLabel("Notifications").getByText(`${control.title} mapped to A.5.15.`)).toBeVisible();
  expect(state.writes[1]).toMatchObject({ requirementIdentifier: "A.5.15", controlId: control.id });
  await expect(page.getByRole("link", { name: control.title })).toBeVisible();

  await mapFromDetail(page, inventory);
  expect(state.writes[2]).toMatchObject({ requirementIdentifier: "A.5.15", controlId: inventory.id });
  await expect(page.getByRole("link", { name: inventory.title })).toBeVisible();
});

test("the framework page shows one readiness figure, its parts as counts, and each part lists exactly what it is missing", async ({ page }) => {
  await openJudgedIso(page);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness).toContainText("50%");
  await expect(readiness).toContainText("1 of 2");
  await expect(readiness.getByRole("link", { name: /: \d+ of \d+$/ })).toHaveCount(4);
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);

  const expected: [string, string, number][] = [
    ["Controls with current evidence: 1 of 2", "controls", 1],
    ["Checks passing: 2 of 3", "checks", 1],
    ["Evidence documents collected: 1 of 3", "documents", 2],
    ["Policies in force: 1 of 1", "policies", 0],
  ];
  for (const [name, part, rows] of expected) {
    const partLink = readiness.getByRole("link", { name, exact: true });
    await partLink.click();
    await expect(page).toHaveURL(new RegExp(`missing=${part}`));
    await expect(partLink).toHaveAttribute("aria-current", "true");
    await expect(readiness.locator("[aria-current]")).toHaveCount(1);
    const list = page.getByRole("region", { name: /not|without/ });
    await expect(list).toBeVisible();
    await expect(page.getByRole("tree")).toHaveCount(0);
    if (rows === 0) {
      await expect(list.getByRole("link")).toHaveCount(0);
    } else {
      await expect(list.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) })).toHaveCount(rows);
    }
    if (part === "controls") {
      const controlRow = list.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
      await expect(controlRow).toContainText("Never provided");
      await expect(controlRow).toContainText("2 required documents");
    } else if (part === "checks") {
      const checkRow = list.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
      await expect(checkRow.getByText("Failed", { exact: true })).toBeVisible();
      await expect(list.getByRole("link", { name: "Console users sign in with MFA" })).toHaveAttribute("href", /check=31/);
    } else if (part === "documents") {
      const stale = list.getByRole("row").filter({ hasText: "Leaver report" });
      await expect(stale).toContainText("Stale");
      await expect(stale).not.toContainText("No due date");
      await expect(list.getByRole("row").filter({ hasText: "Access review sign-off" })).toContainText("Missing");
    }
    await list.getByRole("button", { name: "Show requirements" }).click();
    await expect(page).not.toHaveURL(/missing=/);
    await expect(page.getByRole("tree")).toBeVisible();
  }

  // Requirements not met marks its link current, names each unmet requirement with its readiness, and opens it.
  const unmetLink = readiness.getByRole("link", { name: "Requirements not met" });
  await unmetLink.click();
  await expect(page).toHaveURL(/missing=requirements/);
  await expect(unmetLink).toHaveAttribute("aria-current", "true");
  await expect(readiness.locator("[aria-current]")).toHaveCount(1);
  const unmetList = page.getByRole("region", { name: "Requirements not met" });
  const unmetRows = unmetList.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(unmetRows).toHaveCount(1);
  await expect(unmetRows.first()).toContainText("Not met");
  await unmetRows.first().getByRole("link", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).not.toHaveURL(/missing=/);

  await readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true }).click();
  const checks = page.getByRole("region", { name: /not passing/ });
  await expect(checks.getByRole("link", { name: control.title })).toHaveAttribute("href", /control=12/);
  await checks.getByRole("link", { name: "A.5.15" }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).not.toHaveURL(/missing=/);

  // Requirement tree and detail show readiness, owner, evidence state, and uncollected document count.
  await expect(page.getByRole("treeitem", { name: /A\.5\.9/ })).toContainText("Met");
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toContainText("Not met");
  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  await expect(detail.getByText("Not met", { exact: true })).toBeVisible();
  const mappedRow = detail.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
  await expect(mappedRow).toContainText("Priya Shah");
  await expect(mappedRow.getByText("Failed", { exact: true })).toBeVisible();
  await expect(mappedRow).toContainText("2 required documents");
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
  await mapFromDetail(page, control);
  await expect.poll(() => reads.length).toBe(2);
  await expect(headline).toContainText("57%");
  await expect(headline).toContainText("4 of 7");
});

/** Answers the ISO readiness read with `status` and `json` instead of a readiness, and returns once the answer has come. */
async function refuseReadiness(page: Page, status: number, json: unknown, search = "") {
  await openJudgedIso(page);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/readiness", (route) => route.fulfill({ status, json }));
  const answered = page.waitForResponse(/\/api\/framework-packs\/shipped\/iso-iec-27001\/2022\/readiness(?:\?|$)/);
  await page.goto(`/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements${search}`);
  await answered;
}

test("framework requirements and readiness handle 404, 409 pack_inactive, initial 500 retry, missing-list loading and fallback, and coalesced refresh retry", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  const reads = { requirements: 0, readiness: 0 };
  let reqMode: "ok" | "404" | "409" | "500" = "404";
  let readinessMode: "ok" | "404" | "409" | "500" | "pending" = "ok";
  let resolvePending!: () => void;
  const pendingReadiness = new Promise<void>((resolve) => { resolvePending = resolve; });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => {
    reads.requirements += 1;
    if (reqMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (reqMode === "409") return route.fulfill({ status: 409, json: { error: "pack_inactive" } });
    if (reqMode === "500") return route.fulfill({ status: 500, json: { error: "unexpected" } });
    return route.fulfill({ json: gaps(state.mapped) });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/readiness", async (route) => {
    reads.readiness += 1;
    if (readinessMode === "pending") {
      await pendingReadiness;
      return route.fulfill({ json: { access: operator, pack: iso, readiness: isoReadiness(), ...TODAY_READING } });
    }
    if (readinessMode === "404") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (readinessMode === "409") return route.fulfill({ status: 409, json: { error: "pack_inactive" } });
    if (readinessMode === "500") return route.fulfill({ status: 500, json: { error: "unexpected" } });
    return route.fulfill({ json: { access: operator, pack: iso, readiness: isoReadiness(), ...TODAY_READING } });
  });

  // /requirements 404 and 409 pack_inactive show unavailable / not-active with no tree or Retry.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&baseline=low");
  await expect(page.getByRole("heading", { name: "Framework unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Baseline/ })).toHaveCount(0);

  reqMode = "409";
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&baseline=low");
  await expect(page.getByRole("heading", { name: "Framework not active", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Baseline/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);

  // /readiness 404 and 409 pack_inactive show unavailable / not-active without a lasting skeleton.
  reqMode = "ok";
  readinessMode = "404";
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: "Framework unavailable", exact: true })).toBeVisible();
  await expect(page.getByLabel("Loading readiness")).toHaveCount(0);

  readinessMode = "409";
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: "Framework not active", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByLabel("Loading readiness")).toHaveCount(0);

  // Initial /readiness 500 shows alert with Retry while keeping the tree; Retry reads readiness again.
  readinessMode = "500";
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  const failure = readiness.getByRole("alert");
  await expect(failure).toBeVisible();
  await expect(page.getByRole("tree")).toBeVisible();
  const before = reads.readiness;
  readinessMode = "ok";
  const retryReadiness = readiness.getByRole("button", { name: "Retry" });
  await expect(retryReadiness).toBeVisible();
  await retryReadiness.click();
  await expect(failure).toHaveCount(0);
  await expect(readiness).toContainText("1 of 2");
  expect(reads.readiness).toBe(before + 1);

  // A missing list address waits in its own place while readiness loads, and falls back to the tree on 500.
  readinessMode = "pending";
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&missing=checks");
  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 1 })).toBeVisible();
  const missingChecks = page.getByRole("region", { name: "Checks not passing" });
  await expect(missingChecks).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("textbox", { name: "Search requirements" })).toHaveCount(0);
  resolvePending();
  await expect(missingChecks.getByRole("link", { name: control.title })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);

  readinessMode = "500";
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&missing=checks");
  await expect(readiness.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(page.getByRole("tree")).toBeVisible();

  // Dual-source failed refresh coalesces under ONE warning banner, keeps last readiness, and Retry refetches both.
  reqMode = "ok";
  readinessMode = "ok";
  reads.requirements = 0;
  reads.readiness = 0;
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await expect(readiness).toContainText("50%");
  reqMode = "500";
  readinessMode = "500";
  await mapFromDetail(page, control);
  await expect.poll(() => [reads.requirements, reads.readiness]).toEqual([2, 2]);
  const retryBoth = page.getByRole("main").getByRole("button", { name: "Retry" });
  await expect(retryBoth).toHaveCount(1);
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
  await expect(readiness).toContainText("50%");
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  reqMode = "ok";
  readinessMode = "ok";
  await retryBoth.click();
  await expect(retryBoth).toHaveCount(0);
  await expect.poll(() => [reads.requirements, reads.readiness]).toEqual([3, 3]);
});

test("malformed readiness responses and missing-list items show framework unavailable instead of a skeleton or broken page", async ({ page }) => {
  const cases: Array<[string, () => unknown, string]> = [
    ["top-level", () => {
      const { controls: _controls, ...malformed } = isoReadiness();
      return malformed;
    }, ""],
    ["controls", () => {
      const r = isoReadiness();
      r.controls.missing = [{ controlId: control.id, title: control.title }] as FrameworkReadiness["controls"]["missing"];
      return r;
    }, "&missing=controls"],
    ["checks", () => {
      const r = isoReadiness();
      r.checks.missing = [{
        ...r.checks.missing[0]!, selfReported: { ruleId: "backups.restore-tested" },
      }] as unknown as FrameworkReadiness["checks"]["missing"];
      return r;
    }, "&missing=checks"],
    ["policies", () => {
      const r = isoReadiness();
      r.policies.missing = [{ title: "Access control policy", required: true, state: "no_policy_linked" }] as FrameworkReadiness["policies"]["missing"];
      return r;
    }, "&missing=policies"],
    ["documents", () => {
      const r = isoReadiness();
      r.evidenceDocuments.missing = [{ itemId: "4", name: "Access review sign-off", state: "missing" }] as FrameworkReadiness["evidenceDocuments"]["missing"];
      return r;
    }, "&missing=documents"],
  ];

  for (const [, build, search] of cases) {
    await refuseReadiness(page, 200, { access: operator, pack: iso, readiness: build(), ...TODAY_READING }, search);
    await expect(page.getByRole("heading", { name: "Framework unavailable" })).toBeVisible();
    await expect(page.getByLabel("Loading readiness")).toHaveCount(0);
  }
});

test("framework requirements answered 401 or 403 prompt sign-in or show view unavailable with no requirement tree", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  let reqStatus: number | null = 401;
  let readinessStatus: number | null = null;
  let controlTestsStatus: number | null = null;
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => {
    if (reqStatus === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (reqStatus === 403) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return route.fulfill({ json: judgedGaps() });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/readiness", (route) => {
    if (readinessStatus === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    if (readinessStatus === 403) return route.fulfill({ status: 403, json: { error: "forbidden" } });
    return route.fulfill({ json: { access: operator, pack: iso, readiness: isoReadiness(), ...TODAY_READING } });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/control-tests", (route) => {
    if (controlTestsStatus === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: { access: operator, tests: [] } });
  });

  // /requirements 401 and 403
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: /^Sign in/i }).first()).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);

  reqStatus = 403;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);

  // /readiness 401 and 403 leave neither requirements nor a readiness skeleton behind.
  reqStatus = null;
  readinessStatus = 401;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: /^Sign in/i }).first()).toBeVisible();
  await expect(page.getByLabel("Loading readiness")).toHaveCount(0);

  readinessStatus = 403;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByLabel("Loading readiness")).toHaveCount(0);

  // /control-tests 401 returns to sign-in with no Tests of mapped controls section.
  readinessStatus = null;
  controlTestsStatus = 401;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests of mapped controls" })).toHaveCount(0);
});

test("readiness and missing lists render policy gap states, unknown fallbacks, self-reported and unreported checks, due-soon, excluded, zero-count, and no-applicable states", async ({ page }) => {
  const draft = {
    policyId: "41", title: "Access control policy draft", state: "draft", currentRevision: 1,
    inForceRevision: null, nextReviewOn: null, reviewDue: false,
  } as unknown as NonNullable<FrameworkReadiness["policies"]["missing"][number]["policy"]>;
  const unknownPolicy = (title: string, state: string) => ({
    title, required: true, state, policy: null, controls: [], requirements: ["A.5.1"],
  });

  // Scenario 1: Policy gap states (including unknown & "toString" fallback) + self-reported & unreported checks.
  const combinedReadiness = isoReadiness();
  combinedReadiness.policies = {
    met: 1, total: 6,
    missing: [
      { title: "Access control policy", required: true, state: "not_in_force", policy: draft,
        controls: [{ controlId: control.id, title: control.title }], requirements: ["A.5.15"] },
      { title: "Information security policy", required: true, state: "control_not_adopted", policy: null,
        controls: [], requirements: ["A.5.1"] },
      { title: "Supplier policy", required: true, state: "no_policy_linked", policy: null,
        controls: [{ controlId: control.id, title: control.title }], requirements: ["A.5.15", "A.5.19"] },
      unknownPolicy("Unknown state policy", "reviewed_elsewhere"),
      unknownPolicy("Prototype key policy", "toString"),
    ] as unknown as FrameworkReadiness["policies"]["missing"],
  };
  combinedReadiness.checks.total += 2;
  combinedReadiness.checks.missing.push(
    {
      controlId: control.id, controlTitle: control.title, checkId: "custom-1", title: "Backup restore tested",
      result: "insufficient_evidence", checkedAt: recordedAt, requirements: ["A.5.15"], notReported: false,
      selfReported: {
        ruleId: "backups.restore-tested", ruleTitle: "Backup restore tested", tokenName: "Backup script",
        coverage: "incomplete", coverageReason: "Two tables were skipped",
      },
    },
    {
      controlId: inventory.id, controlTitle: inventory.title, checkId: "custom-2", title: "Audit log cadence",
      result: "passed", checkedAt: recordedAt, requirements: ["A.5.9"], notReported: true,
      selfReported: {
        ruleId: "audit.log-cadence", ruleTitle: "Audit log cadence", tokenName: "Log script",
        coverage: "complete", coverageReason: null,
      },
    },
  );
  let activeReadiness = combinedReadiness;
  let activeGaps = judgedGaps();
  for (const item of activeGaps.requirements) {
    if (item.identifier === "A.5.9") {
      item.controls = item.controls.map((mapped) => ({
        ...mapped,
        evidence: { freshness: { state: "current", date: "2026-11-30" }, checks: { passed: 0, failed: 0, insufficientEvidence: 0, notReported: 1 }, documentsNotCollected: 0 },
      }));
    }
  }
  const noneFigure = { ...isoReadiness().figure, met: 0, applicable: 0, percent: null, notMet: 0, notApplicable: 2 };
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [{ ...iso, active: true, readiness: noneFigure }, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: activeGaps }));
  await mockReadiness(page, operator, () => activeReadiness);

  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&missing=policies");
  const policiesList = page.getByRole("region", { name: "Policies not in force" });
  const policyRow = (title: string) => policiesList.getByRole("row").filter({ hasText: title });
  await expect(policiesList.getByRole("row").filter({ has: page.getByRole("cell") })).toHaveCount(5);
  await expect(policyRow("Access control policy")).toContainText("Draft");
  await expect(policyRow("Access control policy").getByRole("link", { name: control.title })).toBeVisible();
  await expect(policyRow("Information security policy")).toContainText("Control not adopted");
  await expect(policyRow("Information security policy")).toContainText("Starter control not adopted");
  await expect(policyRow("Information security policy").getByRole("link")).toHaveText(["A.5.1"]);
  await expect(policyRow("Supplier policy")).toContainText("No policy linked");
  await expect(policyRow("Supplier policy").getByRole("link", { name: /^A\.5\./ })).toHaveText(["A.5.15", "A.5.19"]);
  for (const title of ["Unknown state policy", "Prototype key policy"]) {
    await expect(policyRow(title)).toContainText("Not available");
  }

  // Self-reported vs connector check and not-reported passed check in missing checks and on requirement detail.
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await readiness.getByRole("link", { name: /^Checks passing:/ }).click();
  const checks = page.getByRole("region", { name: "Checks not passing" });
  const checkRow = (title: string) => checks.getByRole("row").filter({ has: page.getByRole("link", { name: title }) });
  await expect(checkRow("Backup restore tested")).toContainText("Self-reported");
  await expect(checkRow("Console users sign in with MFA").getByText("Failed", { exact: true })).toBeVisible();
  await expect(checkRow("Console users sign in with MFA")).not.toContainText("Self-reported");
  await expect(checkRow("Console users sign in with MFA").getByText("Not reported", { exact: true })).toHaveCount(0);
  await expect(checkRow("Audit log cadence").getByText("Not reported", { exact: true })).toBeVisible();
  await expect(checkRow("Audit log cadence").getByText("Passed", { exact: true })).toBeVisible();

  await checks.getByRole("link", { name: "A.5.9" }).click();
  const a59Detail = page.getByRole("region", { name: /A\.5\.9 Inventory/ });
  const a59Row = a59Detail.getByRole("row").filter({ has: page.getByRole("link", { name: inventory.title }) });
  await expect(a59Row.getByText(/^Not reported/)).toBeVisible();
  await expect(a59Row.getByText(/^Checks passed/)).toHaveCount(0);

  // Scenario 2: Excluded-only requirement is Not applicable / Not counted, and a part counting nothing says Nothing to count yet.
  const excludedView = judgedGaps();
  for (const item of excludedView.requirements) {
    if (item.identifier !== "A.5.9") continue;
    item.readiness = "not_applicable";
    item.controls = item.controls.map((mapped) => ({ ...mapped, applicability: "excluded" }));
  }
  activeGaps = excludedView;
  activeReadiness = {
    ...isoReadiness(),
    figure: { ...isoReadiness().figure, met: 0, applicable: 1, percent: 0, notMet: 1, notApplicable: 1 },
    checks: { met: 0, total: 0, missing: [] },
  };
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(readiness).toContainText(/\b1 not applicable\b/);
  const excludedItem = page.getByRole("treeitem", { name: /A\.5\.9/ });
  await expect(excludedItem).toContainText("Not applicable");
  await excludedItem.click();
  await expect(a59Row).toContainText("Not counted");
  await readiness.getByRole("link", { name: "Checks passing: 0 of 0", exact: true }).click();
  await expect(page.getByRole("region", { name: "Checks not passing" }).getByRole("heading", { name: "Nothing to count yet" })).toBeVisible();

  // Scenario 3: Due-soon requirement counts as met with due-soon count and hides Requirements not met when notMet === 0.
  const dueSoonView = judgedGaps();
  for (const item of dueSoonView.requirements) if (item.identifier === "A.5.15") item.readiness = "due_soon";
  activeGaps = dueSoonView;
  activeReadiness = {
    ...isoReadiness(),
    figure: { met: 2, applicable: 2, percent: 100, dueSoon: 1, notMet: 0, notApplicable: 0 },
    requirements: [],
  };
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const figure = readiness.getByText(/\d+%/);
  await expect(figure).toContainText("2 of 2");
  await expect(figure).toContainText("1 due soon");
  await expect(readiness.getByRole("link", { name: "Requirements not met" })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toContainText("Met");

  // Scenario 4: percent === null shows No requirement applies with no "%" on framework page or frameworks register.
  activeReadiness = { ...isoReadiness(), figure: noneFigure };
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(readiness).toContainText("No requirement applies");
  expect(await page.getByRole("main").innerText()).not.toContain("%");
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("row").filter({ hasText: iso.name })).toContainText("No requirement applies");
  expect(await page.getByRole("main").innerText()).not.toContain("%");
});

test("mapped control owners, connector coverage, register coverage cells, and custom framework test sections follow pack and control data", async ({ page }) => {
  const view = judgedGaps();
  const thirdControl: Control = { ...control, id: "19", title: "Production change review" };
  for (const item of view.requirements) {
    if (item.identifier !== "A.5.15") continue;
    const [mapped] = item.controls;
    const { owner: _owner, ...unowned } = mapped!;
    item.controls = [
      { ...unowned, evidence: { freshness: { state: "never_provided", date: null }, checks: { passed: 0, failed: 1, insufficientEvidence: 0, notReported: 0 }, documentsNotCollected: 0 } },
      { ...mappedTo(inventory), owner, evidence: { freshness: { state: "current", date: "2026-11-30" }, checks: { passed: 1, failed: 0, insufficientEvidence: 0, notReported: 0 }, documentsNotCollected: 0 } },
      { ...mappedTo(thirdControl), owner: { id: "alex-rivera", displayName: "Alex Rivera", active: false }, evidence: { freshness: { state: "current", date: "2026-11-30" }, checks: { passed: 0, failed: 0, insufficientEvidence: 0, notReported: 0 }, documentsNotCollected: 0 } },
    ];
  }
  const activePartial: Pack = { ...iso, active: true, mappedRequirementCount: 4, requirementCount: 10 };
  const inactiveUnmapped: Pack = { ...soc2, active: false, mappedRequirementCount: 0, requirementCount: 33 };
  const inactivePreserved: Pack = { ...gdpr, active: false, mappedRequirementCount: 3, requirementCount: 41 };
  const activeEmpty: Pack = { ...custom, active: true, mappedRequirementCount: 0, requirementCount: 0 };
  const vendorAccess = requirement("NV-1", "Vendor access reviews", null, "mapped");
  vendorAccess.controls = [mappedTo(control)];

  await openJudgedIso(page);
  await mockConnectorCoverage(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [activePartial, inactiveUnmapped, inactivePreserved, activeEmpty], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: view }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/requirements", (route) => route.fulfill({
    json: {
      access: operator, pack: { ...custom, requirementCount: 1, mappedRequirementCount: 1 }, counts: { noControl: 0, mapped: 1 },
      requirements: [vendorAccess], unmappedCitations: [],
    },
  }));
  const customReads = await mockControlTests(page, () => [codeScanning], "custom/northwind-vendor-security/2026");

  // Mapped control owner states (No owner + singular check count, active owner, Left the workspace).
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  const unownedRow = detail.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
  await expect(unownedRow).toContainText("No owner");
  await expect(unownedRow).toContainText("1 of 1 check");
  expect(await unownedRow.innerText()).not.toContain("1 of 1 checks");
  await expect(detail.getByRole("row").filter({ has: page.getByRole("link", { name: inventory.title }) })).toContainText("Priya Shah");
  const leaverRow = detail.getByRole("row").filter({ has: page.getByRole("link", { name: thirdControl.title }) });
  await expect(leaverRow).toContainText("Alex Rivera");
  await expect(leaverRow).toContainText("Left the workspace");

  // RequirementConnectors names matching connector tests on A.8.5 and reports manual-only on A.6.1.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.5");
  const automated = page.getByRole("region", { name: "Automated tests" });
  await expect(automated.getByRole("link", { name: "Google Workspace" })).toHaveAttribute("href", "/connectors/coverage?connector=google_workspace");
  await expect(automated.getByText("Administrator 2-Step Verification", { exact: false })).toBeVisible();
  await expect(automated.getByText("Not connected", { exact: true })).toBeVisible();

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.6.1");
  await expect(page.getByRole("region", { name: "Automated tests" }).getByText(NO_AUTOMATED_TEST, { exact: false })).toBeVisible();

  // Custom framework lists Tests of mapped controls without an Automated tests section.
  await page.goto("/frameworks?pack=custom%2Fnorthwind-vendor-security%2F2026&requirement=NV-1");
  const listed = page.getByRole("region", { name: "Tests of mapped controls" }).getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed.getByRole("link", { name: control.title })).toHaveAttribute("href", `/controls?control=${control.id}&revision=1`);
  await expect(page.getByRole("region", { name: "Automated tests" })).toHaveCount(0);
  expect([...new Set(customReads)]).toEqual(["NV-1"]);

  // Framework register Coverage column renders active partial, inactive unmapped, preserved mappings, and empty packs.
  await page.goto("/frameworks");
  const table = page.getByRole("region", { name: "All frameworks" }).getByRole("table");
  await expect(table.getByRole("columnheader", { name: "Coverage" })).toBeVisible();
  const headers = await table.getByRole("columnheader").allInnerTexts();
  const coverageCol = headers.findIndex((text) => text.trim() === "Coverage");
  expect(coverageCol).toBeGreaterThan(-1);
  const coverageOf = (name: string) => table.getByRole("row").filter({ hasText: name }).getByRole("cell").nth(coverageCol);
  await expect(coverageOf(activePartial.name)).toContainText("4 of 10 have a control");
  await expect(coverageOf(activePartial.name)).toContainText("6 of 10");
  await expect(coverageOf(inactiveUnmapped.name)).toContainText("Not tracked");
  await expect(coverageOf(inactivePreserved.name)).toContainText("3 of 41 have a control");
  await expect(coverageOf(activeEmpty.name)).toContainText("No requirements");
  const dataRows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(dataRows).toHaveCount(4);
  for (const row of await dataRows.all()) {
    expect((await row.getByRole("cell").nth(coverageCol).innerText()).trim()).not.toBe("");
  }
});

test("lists frameworks as a register with search, a status filter and a result count", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();
  await page.getByRole("radio", { name: "Active", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "1 of 4 frameworks" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Actions for Northwind vendor security standard" })).toBeVisible();
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await page.getByRole("textbox", { name: "Search frameworks" }).fill("gdpr");
  await expect(page.getByRole("status").filter({ hasText: "1 of 4 frameworks" })).toBeVisible();
  await page.getByRole("textbox", { name: "Search frameworks" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No frameworks match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();
});

const levelledEssentialEight: Pack = { ...iso, framework: "au-essential-eight", edition: "2023-11-ism-2026.09.4", name: "Essential Eight (ASD)" };
const levelledGuide: Pack = { ...iso, framework: "tr-big-rehberi", edition: "1.1-2026-03", name: "Bilgi ve İletişim Güvenliği Rehberi" };
const levelCases = [
  { pack: levelledEssentialEight, details: { maturityLevels: ["ML1", "ML3"] }, label: "Maturity levels", value: "ML1, ML3" },
  { pack: levelledGuide, details: { criticalityLevel: "1,2,3" }, label: "Criticality level", value: "1, 2, 3" },
] satisfies { pack: Pack; details: NonNullable<Requirement["details"]>; label: string; value: string }[];

/** Serves `pack` active with a section, a requirement whose source says `details` and one that says nothing. */
async function mockLevelledPack(page: Page, pack: Pack, details: unknown) {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: false, writes: [] });
  await mockConnectorCoverage(page);
  const section = requirement("S", "A section", null, "section");
  const levelled = { ...requirement("R-1", "A levelled requirement", "S", "no_control"), details } as Requirement;
  const plain = requirement("R-2", "A requirement without levels", "S", "no_control");
  const requirements = [section, levelled, plain];
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  const activePack: Pack = { ...pack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt }, requirementCount: noControl };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [...packs(true), activePack], nextBefore: null },
  }));
  await page.route(`**/api/framework-packs/shipped/${pack.framework}/${pack.edition}/requirements`, (route) => route.fulfill({ json: {
    access: operator, pack: activePack,
    counts: { noControl, mapped: 0 }, requirements, unmappedCitations: [],
  } satisfies Gaps }));
  return (identifier: string) => page.goto(`/frameworks?pack=shipped%2F${pack.framework}%2F${pack.edition}&requirement=${identifier}`);
}

for (const { pack, details, label, value } of levelCases) {
  test(`${pack.framework}: a requirement shows the levels its source gives it, and a section or a requirement without any shows none`, async ({ page }) => {
    const open = await mockLevelledPack(page, pack, details);
    const levels = page.getByLabel("Requirement levels");

    await open("R-1");
    await expect(page.getByRole("heading", { name: /R-1 A levelled requirement/ })).toBeVisible();
    await expect(levels).toContainText(label);
    await expect(levels).toContainText(value);

    await open("R-2");
    await expect(page.getByRole("heading", { name: /R-2 A requirement without levels/ })).toBeVisible();
    await expect(levels).toHaveCount(0);

    await open("S");
    await expect(page.getByRole("heading", { name: /S A section/ })).toBeVisible();
    await expect(levels).toHaveCount(0);
  });
}

test("a level of another shape or an empty one shows no levels line, and the requirement still opens", async ({ page }) => {
  const open = await mockLevelledPack(page, levelledGuide, { criticalityLevel: 1, maturityLevels: "ML1" });
  await open("R-1");
  await expect(page.getByRole("heading", { name: /R-1 A levelled requirement/ })).toBeVisible();
  await expect(page.getByLabel("Requirement levels")).toHaveCount(0);

  const blank = await mockLevelledPack(page, levelledEssentialEight, { criticalityLevel: " , ", maturityLevels: ["", 3] });
  await blank("R-1");
  await expect(page.getByRole("heading", { name: /R-1 A levelled requirement/ })).toBeVisible();
  await expect(page.getByLabel("Requirement levels")).toHaveCount(0);
});

const shippedPacksDir = join(fileURLToPath(new URL("..", import.meta.url)), "../api/framework-packs");

type ShippedPack = {
  framework: string; edition: string; name: string; sourceEdition?: string; sourceNote: string; licenceNote: string;
  requirements: (Record<string, unknown> & { identifier: string; title: string; parent?: string; section?: boolean })[];
};

const shippedDetailFields = [
  "appliesFrom", "appliesFromAnnexI", "effectiveMandatoryFrom", "amendedBy", "amendedFrom",
  "role", "entityScope", "riskClass", "kind", "level", "criticalityLevel", "maturityLevels",
  "baselines", "specificationType", "oscalId",
] as const;

/** A shipped pack file as the gap view would serve it right after activation: every requirement at `No control`. */
function shippedGaps(file: string) {
  const shipped = JSON.parse(readFileSync(join(shippedPacksDir, file), "utf8")) as ShippedPack;
  const parents = new Set(shipped.requirements.map((item) => item.parent));
  const requirements = shipped.requirements.map((item): Requirement => {
    const section = item.section ?? parents.has(item.identifier);
    const details: Record<string, unknown> = {};
    for (const field of shippedDetailFields) {
      if (item[field] !== undefined) details[field] = item[field];
    }
    const entry = requirement(item.identifier, item.title, item.parent ?? null, section ? "section" : "no_control");
    if (typeof item.description === "string") entry.description = item.description;
    return {
      ...entry,
      ...(Object.keys(details).length ? { details } : {}),
    };
  });
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  const pack: Pack = {
    origin: "shipped", framework: shipped.framework, edition: shipped.edition, sourceEdition: shipped.sourceEdition, name: shipped.name,
    sourceNote: shipped.sourceNote, licenceNote: shipped.licenceNote, requirementCount: noControl, mappedRequirementCount: 0,
    active: false, activation: null, recorded: null,
  };
  return { pack, requirements, noControl };
}

const newPacks = ["tr-kvkk-6698-2024.json", "tr-big-rehberi-1.1-2026-03.json", "au-essential-eight-2023-11-ism-2026.09.4.json"];

for (const file of newPacks) {
  test(`${file}: activating the shipped pack opens its requirement tree with every requirement at no control, and its licence note`, async ({ page }) => {
    const { pack, requirements, noControl } = shippedGaps(file);
    const state = { active: false };
    const served = () => ({ ...pack, active: state.active,
      activation: state.active ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null });
    await mockSession(page);
    await mockConnectorCoverage(page);
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs: [served()], nextBefore: null } }));
    const path = `**/api/framework-packs/shipped/${pack.framework}/${pack.edition}`;
    await page.route(`${path}/activation`, (route) => {
      state.active = true;
      return route.fulfill({ json: { access: operator, pack: served() } });
    });
    await page.route(`${path}/requirements`, (route) => route.fulfill({ json: {
      access: operator, pack: served(), counts: { noControl, mapped: 0 }, requirements, unmappedCitations: [],
    } satisfies Gaps }));

    await page.goto("/?view=frameworks");
    await page.getByRole("button", { name: `Activate ${pack.name}` }).click();
    await page.getByRole("alertdialog", { name: `Activate ${pack.name}?` }).getByRole("button", { name: "Activate framework" }).click();
    await notifications(page).getByRole("link", { name: "View" }).click();
    await expect(page.getByRole("heading", { name: pack.name, level: 1 })).toBeVisible();

    // The tree lists every entry, and every requirement in it has no control.
    await expect(page.getByRole("treeitem")).toHaveCount(requirements.length);
    await expect(page.getByRole("tree").getByText("No control", { exact: true })).toHaveCount(noControl);

    // Opening a requirement shows its detail, with the levels its source gives it.
    const first = requirements.find((item) => item.state === "no_control")!;
    const named = new RegExp(`^${first.identifier.replace(/[.()]/g, "\\$&")} `);
    await page.getByRole("treeitem", { name: named }).click();
    await expect(page.getByRole("heading", { name: named })).toBeVisible();
    await expect(page.getByLabel("Requirement levels")).toHaveCount(first.details ? 1 : 0);

    // One line under the title says where the pack is adapted from, and its link opens the full notes.
    const attribution = packAttributions[pack.framework]!;
    const line = page.getByRole("button", { name: "Licence note" }).locator("..");
    for (const part of [attribution.source, attribution.edition, attribution.licence]) await expect(line).toContainText(part);
    await page.getByRole("button", { name: "Licence note" }).click();
    const notes = page.getByRole("dialog", { name: "Licence note" });
    await expect(notes.getByText(pack.licenceNote, { exact: true })).toBeVisible();
    await expect(notes.getByText(pack.sourceNote, { exact: true })).toBeVisible();
  });
}

test("every shipped pack has the short attribution its framework page shows under the title", () => {
  const frameworks = readdirSync(shippedPacksDir).filter((name) => name.endsWith(".json"))
    .map((name) => (JSON.parse(readFileSync(join(shippedPacksDir, name), "utf8")) as ShippedPack).framework);
  expect(frameworks.length).toBeGreaterThan(0);
  expect(frameworks.filter((framework) => !Object.hasOwn(packAttributions, framework))).toEqual([]);
  expect(Object.keys(packAttributions).filter((framework) => !frameworks.includes(framework))).toEqual([]);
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

test("mapped controls with no test of their own are read and show no tests of mapped controls", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[], alsoMapped: [] as Control[] };
  await mockPackRoutes(page, state);
  await mockConnectorCoverage(page);
  const reads = await mockControlTests(page, () => []);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const answered = page.waitForResponse(/\/requirements\/A\.5\.15\/control-tests$/);
  await mapFromDetail(page, control);
  await answered;
  // Opening the drawer again takes several rounds through the page, so the empty answer has been drawn by then.
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  await expect(page.getByRole("dialog", { name: "Map control" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests of mapped controls" })).toHaveCount(0);
  expect([...new Set(reads)]).toEqual(["A.5.15"]);
});

test("tests of mapped controls that cannot be read say so with Retry, and a failed refresh keeps what they showed", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  // A test that names no control it checks is not an answer the page can show.
  const unreadable = [{ ...codeScanning, controls: [] }];
  const answers: (ControlTest[] | number)[] = [unreadable, 500, [codeScanning], 500];
  const reads = await mockControlTests(page, (identifier) => identifier === "A.5.15" ? answers.shift() ?? [codeScanning] : []);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const ofControls = page.getByRole("region", { name: "Tests of mapped controls" });
  const listed = ofControls.getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(ofControls.getByRole("alert")).toBeVisible();
  await expect(listed).toHaveCount(0);

  await ofControls.getByRole("button", { name: "Retry" }).click();
  await expect.poll(() => reads.length).toBe(2);
  await expect(ofControls.getByRole("alert")).toBeVisible();
  await expect(listed).toHaveCount(0);

  await ofControls.getByRole("button", { name: "Retry" }).click();
  await expect(listed).toBeVisible();
  await expect(ofControls.getByRole("alert")).toHaveCount(0);

  // Opening another requirement and coming back reads the tests again; that read fails. The tests it keeps
  // showing are still usable, so the failure is a status with their load time, not an alert.
  await page.getByRole("treeitem", { name: /A\.5\.9/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.9/);
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(ofControls.getByRole("status").locator("time")).toBeVisible();
  await expect(ofControls.getByRole("alert")).toHaveCount(0);
  await expect(listed).toBeVisible();

  await ofControls.getByRole("button", { name: "Retry" }).click();
  await expect(ofControls.getByRole("status")).toHaveCount(0);
  await expect(listed).toBeVisible();
});

test("a failed read after an answer with no tests of mapped controls says so with Retry", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  const answers: (ControlTest[] | number)[] = [[], 500, [codeScanning]];
  const reads = await mockControlTests(page, (identifier) => identifier === "A.5.15" ? answers.shift() ?? [codeScanning] : []);
  const firstAnswer = page.waitForResponse(/\/requirements\/A\.5\.15\/control-tests$/);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await firstAnswer;
  const ofControls = page.getByRole("region", { name: "Tests of mapped controls" });
  await expect(ofControls).toHaveCount(0);

  // Opening another requirement and coming back reads the tests again; that read fails.
  await page.getByRole("treeitem", { name: /A\.5\.9/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.9/);
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(ofControls.getByRole("alert")).toBeVisible();
  await expect(ofControls.getByRole("listitem")).toHaveCount(0);
  expect(reads.filter((identifier) => identifier === "A.5.15")).toHaveLength(2);

  await ofControls.getByRole("button", { name: "Retry" }).click();
  await expect(ofControls.getByRole("listitem").filter({ hasText: codeScanning.title })).toBeVisible();
  await expect(ofControls.getByRole("alert")).toHaveCount(0);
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

for (const status of [404, 409] as const) {
  test(`tests of mapped controls answered ${status} hand the framework back to the page, which reads it again`, async ({ page }) => {
    await mockSession(page);
    await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
    await mockConnectorCoverage(page);
    let gapReads = 0;
    await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => {
      gapReads += 1;
      if (gapReads === 1) return route.fulfill({ json: gaps(true) });
      return route.fulfill({ status, json: { error: status === 404 ? "not_found" : "pack_inactive" } });
    });
    await mockControlTests(page, (identifier) => identifier === "A.5.15" ? status : []);
    await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
    await expect.poll(() => gapReads).toBe(2);
    await expect(page.getByRole("region", { name: "Tests of mapped controls" })).toHaveCount(0);
    if (status === 404) {
      await expect(page.getByRole("heading", { name: "Framework unavailable" })).toBeVisible();
    } else {
      // The page keeps the requirements it loaded and offers to read them again.
      await expect(page.getByRole("main").getByRole("button", { name: "Retry" })).toHaveCount(1);
      await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toBeVisible();
    }
  });
}

test("tests of mapped controls handed back on 409 are read again once the page reads the active framework again", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  // The framework is deactivated after the first read, and active again when the page reads it a third time.
  const frameworkAnswers = [200, 409, 200];
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => {
    const status = frameworkAnswers.shift() ?? 200;
    return status === 200 ? route.fulfill({ json: gaps(true) }) : route.fulfill({ status, json: { error: "pack_inactive" } });
  });
  const answers: (ControlTest[] | number)[] = [409];
  const reads = await mockControlTests(page, (identifier) => identifier === "A.5.15" ? answers.shift() ?? [codeScanning] : []);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const ofControls = page.getByRole("region", { name: "Tests of mapped controls" });
  const retry = page.getByRole("main").getByRole("button", { name: "Retry" });
  await expect(retry).toHaveCount(1);
  await expect(ofControls).toHaveCount(0);
  expect(frameworkAnswers).toHaveLength(1);

  await retry.click();
  await expect(ofControls.getByRole("listitem").filter({ hasText: codeScanning.title })).toBeVisible();
  await expect(retry).toHaveCount(0);
  expect(reads.filter((identifier) => identifier === "A.5.15")).toHaveLength(2);
});

test("a session that ended while the tests of mapped controls load goes back to sign-in", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  await mockControlTests(page, (identifier) => identifier === "A.5.15" ? 401 : []);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests of mapped controls" })).toHaveCount(0);
});

test("a custom framework's requirement lists the tests of its mapped controls and has no automated tests of its own", async ({ page }) => {
  await mockSession(page);
  const vendorAccess = requirement("NV-1", "Vendor access reviews", null, "mapped");
  vendorAccess.controls = [mappedTo(control)];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/requirements", (route) => route.fulfill({ json: {
    access: operator, pack: { ...custom, requirementCount: 1, mappedRequirementCount: 1 }, counts: { noControl: 0, mapped: 1 },
    requirements: [vendorAccess], unmappedCitations: [],
  } }));
  const reads = await mockControlTests(page, () => [codeScanning], "custom/northwind-vendor-security/2026");
  await page.goto("/frameworks?pack=custom%2Fnorthwind-vendor-security%2F2026&requirement=NV-1");
  const listed = page.getByRole("region", { name: "Tests of mapped controls" }).getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed.getByRole("link", { name: control.title })).toHaveAttribute("href", `/controls?control=${control.id}&revision=1`);
  await expect(page.getByRole("region", { name: "Automated tests" })).toHaveCount(0);
  expect([...new Set(reads)]).toEqual(["NV-1"]);
});

test("filters to requirements with no control", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(true), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(true) }));
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toBeVisible();
  await expect(page).toHaveTitle(/^ISO\/IEC 27001 · /);
  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.1 / })).toBeVisible();
});

/** An SP 800-53 shaped pack: AC-2 is a requirement with an enhancement under it, AC and AT only group. */
function markedParentGaps(): Gaps {
  const accountManagement = requirement("AC-2", "Account management", "AC", "mapped");
  accountManagement.controls = [mappedTo(control)];
  const requirements = [
    requirement("AC", "Access control", null, "section"),
    accountManagement,
    requirement("AC-2(1)", "Automated account management", "AC-2", "no_control"),
    requirement("AT", "Awareness and training", null, "section"),
    requirement("AT-2", "Literacy training", "AT", "no_control"),
  ];
  return {
    access: operator,
    pack: { ...custom, framework: "nist-sp-800-53", edition: "r5", name: "NIST SP 800-53", requirementCount: 3, mappedRequirementCount: 1 },
    counts: { noControl: 2, mapped: 1 },
    requirements,
    unmappedCitations: [],
  };
}

test("a filtered count leaves out a parent requirement kept only to show its matching children", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [markedParentGaps().pack], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/nist-sp-800-53/r5/requirements", (route) => route.fulfill({ json: markedParentGaps() }));
  await page.goto("/?view=frameworks&pack=custom%2Fnist-sp-800-53%2Fr5");
  const count = page.getByRole("status").filter({ hasText: "requirements" });
  await expect(count).toHaveText("3 requirements");

  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page.getByRole("treeitem", { name: /AC-2\(1\)/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /AT-2/ })).toBeVisible();
  await expect(count).toHaveText("2 of 3 requirements");

  await page.getByRole("radio", { name: "Mapped" }).click();
  await expect(page.getByRole("treeitem", { name: /AC-2\(1\)/ })).toHaveCount(0);
  await expect(count).toHaveText("1 of 3 requirements");

  await page.getByRole("radio", { name: "All", exact: true }).click();
  await page.getByRole("textbox", { name: "Search requirements" }).fill("Automated");
  await expect(page.getByRole("treeitem", { name: /AT-2/ })).toHaveCount(0);
  await expect(count).toHaveText("1 of 3 requirements");
});

test("reports malformed rows by line and imports nothing", async ({ page }) => {
  await mockSession(page);
  const imports: string[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => route.fulfill({ json: {
    access: operator, problems: [{ code: "malformed_row", line: 3, identifier: null }],
    framework: null, edition: null, name: null, requirements: [], unchanged: false,
  } }));
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().url());
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: "Import custom pack" }).click();
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "ops.csv", mimeType: "text/csv", buffer: Buffer.from("identifier,title,parent\nR1,Root,\nR2,\"broken,R1\n"),
  });
  await drawer.getByRole("textbox", { name: /^Framework identifier/ }).fill("northwind-vendor-security");
  await drawer.getByRole("textbox", { name: /^Framework name/ }).fill("Northwind vendor security standard");
  await drawer.getByRole("textbox", { name: /^Edition/ }).fill("2026");
  await drawer.getByRole("textbox", { name: /^Source note/ }).fill("Written by Northwind security");
  await drawer.getByRole("textbox", { name: /^Licence note/ }).fill("Internal use at Northwind");
  await drawer.getByRole("button", { name: "Check file" }).click();
  await expect(drawer.getByText("Line 3")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Import and activate" })).toHaveCount(0);
  expect(imports).toEqual([]);
});

test("a refused pack file names each problem's requirement and field, and imports nothing", async ({ page }) => {
  await mockSession(page);
  const imports: string[] = [];
  const previews: unknown[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => {
    previews.push(route.request().postDataJSON());
    return route.fulfill({ json: {
      access: operator,
      problems: [
        { code: "unknown_field", line: null, identifier: null, field: "baselineSummary" },
        { code: "unknown_field", line: 2, identifier: "AC-2", field: "note" },
        { code: "invalid_title", line: 3, identifier: "AC-2(1)", field: "title" },
      ],
      framework: null, edition: null, name: null, requirements: [], unchanged: false,
    } });
  });
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().url());
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: "Import custom pack" }).click();
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });
  await drawer.getByRole("radio", { name: "Pack file (JSON)" }).check();
  const file = JSON.stringify({ formatVersion: 2, framework: "nist-sp-800-53", requirements: [] });
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "nist-sp-800-53.json", mimeType: "application/json", buffer: Buffer.from(file),
  });
  await drawer.getByRole("button", { name: "Check file" }).click();
  const problems = drawer.getByRole("list", { name: "Problems" }).getByRole("listitem");
  await expect(problems).toHaveCount(3);
  await expect(problems.nth(0)).toContainText("baselineSummary");
  await expect(problems.nth(1)).toContainText("AC-2");
  await expect(problems.nth(1)).toContainText("note");
  await expect(problems.nth(2)).toContainText("AC-2(1)");
  await expect(problems.nth(2)).toContainText("title");
  expect(previews).toEqual([expect.objectContaining({ format: "json", content: file })]);
  await expect(drawer.getByRole("button", { name: "Import and activate" })).toHaveCount(0);
  expect(imports).toEqual([]);
});

test("a refused pack file names a required policy problem as a policy and a requirement problem as a requirement", async ({ page }) => {
  await mockSession(page);
  const imports: string[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => route.fulfill({ json: {
    access: operator,
    problems: [
      { code: "duplicate_field", line: 1, identifier: "data-protection-policy", field: "requiredPolicies.need" },
      { code: "unknown_policy_need", line: 2, identifier: "access-control-policy", field: "requiredPolicies.need" },
      { code: "invalid_field", line: 3, identifier: null, field: "requiredPolicies" },
      { code: "duplicate_field", line: 2, identifier: "ART-5", field: "title" },
      { code: "duplicate_field", line: null, identifier: null, field: "name" },
    ],
    framework: null, edition: null, name: null, requirements: [], unchanged: false,
  } }));
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().url());
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  await page.goto("/frameworks");
  await page.getByRole("button", { name: "Import custom pack" }).click();
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });
  await drawer.getByRole("radio", { name: "Pack file (JSON)" }).check();
  const file = '{"formatVersion":2,"framework":"eu-gdpr","requiredPolicies":[{"policy":"data-protection-policy","need":"required","need":"required_when_proportionate"}],"requirements":[]}';
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "eu-gdpr.json", mimeType: "application/json", buffer: Buffer.from(file),
  });
  await drawer.getByRole("button", { name: "Check file" }).click();
  const problems = drawer.getByRole("list", { name: "Problems" }).getByRole("listitem");
  await expect(problems).toHaveCount(5);
  await expect(problems.nth(0)).toContainText("Policy 1");
  await expect(problems.nth(0)).toContainText("data-protection-policy");
  await expect(problems.nth(0)).toContainText("requiredPolicies.need");
  await expect(problems.nth(0)).not.toContainText("Requirement 1");
  await expect(problems.nth(1)).toContainText("Policy 2");
  await expect(problems.nth(1)).toContainText("access-control-policy");
  await expect(problems.nth(1)).not.toContainText("Requirement 2");
  await expect(problems.nth(2)).toContainText("Policy 3");
  await expect(problems.nth(2)).toContainText("requiredPolicies");
  await expect(problems.nth(2)).not.toContainText("Requirement 3");
  await expect(problems.nth(3)).toContainText("Requirement 2");
  await expect(problems.nth(3)).toContainText("ART-5");
  await expect(problems.nth(3)).toContainText("title");
  await expect(problems.nth(3)).not.toContainText("Policy 2");
  await expect(problems.nth(4)).toContainText("name");
  await expect(problems.nth(4)).not.toContainText("Requirement");
  await expect(problems.nth(4)).not.toContainText("Policy");
  await expect(drawer.getByRole("button", { name: "Import and activate" })).toHaveCount(0);
  expect(imports).toEqual([]);
});

test("shows the unavailable state when the workspace refuses framework packs", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("heading", { name: "Frameworks unavailable" })).toBeVisible();
});

async function deactivatePack(page: Page, name: string) {
  await page.getByRole("button", { name: `Actions for ${name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate" }).click();
  const confirm = page.getByRole("alertdialog", { name: `Deactivate ${name}?` });
  await confirm.getByRole("button", { name: "Deactivate framework" }).click();
}

async function failUndoReactivation(page: Page) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [{ ...iso, active: true }, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/activation", (route) => {
    const body = route.request().postDataJSON() as { active: boolean };
    if (!body.active) return route.fulfill({ json: { access: operator, pack: { ...custom, active: false } } });
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
}

async function failActivation(page: Page, writes: unknown[], failures: number) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    writes.push(route.request().postDataJSON());
    if (writes.length <= failures) return route.fulfill({ status: 500, json: { error: "unexpected" } });
    return route.fulfill({ json: { access: operator, pack: { ...iso, active: true } } });
  });
}

function toastCount(page: Page) {
  return notifications(page).getByRole("button", { name: "Dismiss notification" });
}

test("a failed activation stays in the confirmation, and Try again sends the same request", async ({ page }) => {
  await mockSession(page);
  const writes: unknown[] = [];
  await failActivation(page, writes, 2);
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await confirm.getByRole("button", { name: "Activate framework" }).click();
  await expect(confirm).toContainText("Could not activate ISO/IEC 27001. Nothing was changed.");
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect.poll(() => writes.length).toBe(2);
  await expect(confirm).toContainText("Could not activate ISO/IEC 27001. Nothing was changed.");
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect.poll(() => writes.length).toBe(3);
  expect(writes[2]).toEqual(writes[0]);
  await expect(confirm).toBeHidden();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  await expect(toastCount(page)).toHaveCount(1);
});

test("opening a form closes a lasting error toast, so the form's own buttons are not covered", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await failUndoReactivation(page);
  await page.goto("/?view=frameworks");
  await deactivatePack(page, custom.name);
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(toastCount(page)).toHaveCount(1);
  await page.getByRole("button", { name: "Import custom pack" }).click();
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });
  await expect(drawer).toBeVisible();
  await expect(toastCount(page)).toHaveCount(0);
  for (const name of ["Check file", "Cancel"]) {
    const button = drawer.getByRole("button", { name, exact: true });
    await button.scrollIntoViewIfNeeded();
    const onTop = await button.evaluate((element) => {
      const box = element.getBoundingClientRect();
      return element.contains(document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2));
    });
    expect(onTop).toBe(true);
  }
});

test("an error toast closes with the screen that raised it", async ({ page }) => {
  await mockSession(page);
  await failUndoReactivation(page);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(false) }));
  await page.goto("/?view=frameworks");
  await deactivatePack(page, custom.name);
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toBeVisible();
  await page.getByRole("link", { name: iso.name }).click();
  await expect(page).toHaveURL(/pack=shipped/);
  await expect(toastCount(page)).toHaveCount(0);
});

test("Undo of a deactivation keeps the person on the frameworks list", async ({ page }) => {
  await mockSession(page);
  let active = true;
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, { ...custom, active }], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/activation", (route) => {
    active = (route.request().postDataJSON() as { active: boolean }).active;
    return route.fulfill({ json: { access: operator, pack: { ...custom, active } } });
  });
  await page.goto("/?view=frameworks");
  await deactivatePack(page, custom.name);
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect.poll(() => active).toBe(true);
  await expect(page.getByRole("button", { name: `Actions for ${custom.name}` })).toBeVisible();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
});

type AuditPeriod = components["schemas"]["AuditPeriod"];
type ControlPeriods = components["schemas"]["ControlPeriods"];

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

test("a framework with no closed audit period offers no period to read", async ({ page }) => {
  await openIsoWithPeriods(page, []);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);
});

test("a period that is not a closed audit period of the framework keeps the page and offers today's readiness", async ({ page }) => {
  const reads = await openIsoWithPeriods(page, []);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=99");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  const today = readiness.getByRole("button", { name: "Show today's readiness" });
  await expect(today).toBeVisible();
  await expect(page.getByRole("tree")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Framework unavailable" })).toHaveCount(0);
  // The period asked for is never silently replaced by today's figure.
  expect(reads).toContain("99");
  expect(reads).not.toContain(null);

  await today.click();
  await expect(page).not.toHaveURL(/period=/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
});

test("a period that becomes unavailable withdraws its figure, its evidence by period and the period choice", async ({ page }) => {
  const examination: AuditPeriod = { engagementId: "42", title: "SOC 2 Type 2 examination", startsOn: dayFromNow(-372), lastDay: dayFromNow(-5) };
  const quarters = [{ start: dayFromNow(-99), end: dayFromNow(-10), state: "gap" }] satisfies ControlPeriods["periods"];
  let revoked = false;
  await openJudgedIso(page);
  await page.route(/\/api\/framework-packs\/shipped\/iso-iec-27001\/2022\/readiness(?:\?|$)/, (route) => {
    const asked = new URL(route.request().url()).searchParams.get("period");
    if (asked === null) {
      return route.fulfill({ json: { access: operator, pack: iso, readiness: isoReadiness(), period: null, periods: revoked ? [] : [examination], evidencePeriods: [] } });
    }
    if (revoked) return route.fulfill({ status: 404, json: { error: "audit_period_unavailable" } });
    return route.fulfill({
      json: {
        access: operator, pack: iso, readiness: isoReadinessOn(examination.lastDay), period: examination, periods: [examination],
        evidencePeriods: [{ controlId: control.id, title: control.title, periods: quarters }],
      },
    });
  });
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=42&missing=checks");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(page.getByRole("region", { name: "Evidence by period" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Checks not passing" })).toBeVisible();

  // The engagement is revoked, and the cached reading of it is read again.
  revoked = true;
  await choosePeriod(page, "Today");
  await expect(page).not.toHaveURL(/period=/);
  await page.goBack();
  await expect(page).toHaveURL(/period=42/);
  await expect(readiness.getByRole("button", { name: "Show today's readiness" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Checks not passing" })).toHaveCount(0);
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);
  await expect(readiness.locator(`time[datetime="${examination.lastDay}"]`)).toHaveCount(0);
});

test("a period named today is not taken for today's figure", async ({ page }) => {
  const surveillance: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const reads = await openIsoWithPeriods(page, [surveillance]);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=today");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness.getByRole("button", { name: "Show today's readiness" })).toBeVisible();
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);
  expect(reads).toContain("today");
  expect(reads).not.toContain(null);
});

test("a requirement opened from a closed period's missing list is read today, and the tree says it is judged today", async ({ page }) => {
  const surveillance: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const reads = await openIsoWithPeriods(page, [surveillance]);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=41");
  const requirements = page.getByRole("region", { name: "Requirements", exact: true });
  await expect(requirements.locator(`time[datetime="${surveillance.lastDay}"]`)).toBeVisible();

  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await readiness.getByRole("link", { name: /^Requirements not met/ }).click();
  await page.getByRole("region", { name: "Requirements not met" }).getByRole("link", { name: /A\.5\.9/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.9/);
  await expect(page).not.toHaveURL(/period=/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  expect(reads.at(-1)).toBeNull();
});

test("an operating period shows each control's schedule periods, a quarter with no evidence as not covered", { tag: "@narrow" }, async ({ page }) => {
  const examination: AuditPeriod = { engagementId: "42", title: "SOC 2 Type 2 examination", startsOn: dayFromNow(-372), lastDay: dayFromNow(-5) };
  const pointInTime: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const quarters = [
    { start: dayFromNow(-370), end: dayFromNow(-280), state: "covered" },
    { start: dayFromNow(-279), end: dayFromNow(-190), state: "gap" },
    { start: dayFromNow(-189), end: dayFromNow(-100), state: "covered" },
    { start: dayFromNow(-99), end: dayFromNow(-10), state: "covered" },
    { start: dayFromNow(-9), end: dayFromNow(80), state: "open" },
  ] satisfies ControlPeriods["periods"];
  await openIsoWithPeriods(page, [examination, pointInTime],
    (period) => (period.startsOn ? [{ controlId: control.id, title: control.title, periods: quarters }] : []));
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);

  await choosePeriod(page, /^SOC 2 Type 2 examination/);
  const periods = page.getByRole("region", { name: "Evidence by period" });
  const row = periods.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
  const quarter = (start: string) => row.getByRole("listitem").filter({ has: page.locator(`time[datetime="${start}"]`) });
  await expect(row.getByRole("listitem")).toHaveCount(quarters.length);
  await expect(quarter(quarters[1]!.start).getByText("Not covered", { exact: true })).toBeVisible();
  await expect(quarter(quarters[0]!.start).getByText("Covered", { exact: true })).toBeVisible();
  await expect(quarter(quarters[4]!.start).getByText("Not covered", { exact: true })).toHaveCount(0);
  await expect(quarter(quarters[4]!.start).getByText("Not covered yet", { exact: true })).toBeVisible();
  // The audit period's own first and last days head the region; no schedule period starts or ends on them.
  await expect(periods.locator(`time[datetime="${examination.startsOn}"]`)).toBeVisible();
  await expect(periods.locator(`time[datetime="${examination.lastDay}"]`)).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth)).toBe(true);

  await choosePeriod(page, /^ISO surveillance audit/);
  await expect(page.getByRole("region", { name: "Readiness", exact: true }).locator(`time[datetime="${pointInTime.lastDay}"]`)).toBeVisible();
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);
});

test("a passed check whose custom rule is not reported reads Not reported in readiness and on its requirement", async ({ page }) => {
  const readiness = isoReadiness();
  readiness.checks.total += 1;
  readiness.checks.missing.push({
    controlId: inventory.id, controlTitle: inventory.title, checkId: "custom-1", title: "Backup restore tested",
    result: "passed", checkedAt: recordedAt, requirements: ["A.5.9"], notReported: true,
    selfReported: {
      ruleId: "backups.restore-tested", ruleTitle: "Backup restore tested", tokenName: "Backup script",
      coverage: "complete", coverageReason: null,
    },
  });
  await openJudgedIso(page, () => readiness);
  const view = judgedGaps();
  for (const item of view.requirements) {
    item.controls = item.controls.map((mapped) => ({
      ...mapped,
      evidence: { freshness: { state: "current", date: "2026-11-30" }, checks: { passed: 0, failed: 0, insufficientEvidence: 0, notReported: 1 }, documentsNotCollected: 0 },
    }));
  }
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: view }));

  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&missing=checks");
  const checks = page.getByRole("region", { name: "Checks not passing" });
  const unreported = checks.getByRole("row").filter({ has: page.getByRole("link", { name: "Backup restore tested" }) });
  await expect(unreported.getByText("Not reported", { exact: true })).toBeVisible();
  await expect(unreported.getByText("Passed", { exact: true })).toBeVisible();
  const failed = checks.getByRole("row").filter({ has: page.getByRole("link", { name: "Console users sign in with MFA" }) });
  await expect(failed.getByText("Failed", { exact: true })).toBeVisible();
  await expect(failed.getByText("Not reported", { exact: true })).toHaveCount(0);

  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.9");
  const detail = page.getByRole("region", { name: /A\.5\.9 Inventory/ });
  const mapped = detail.getByRole("row").filter({ has: page.getByRole("link", { name: inventory.title }) });
  // The status carries its count beside the word: "Not reported" with how many of the pinned checks.
  await expect(mapped.getByText(/^Not reported/)).toBeVisible();
  await expect(mapped.getByText(/^Checks passed/)).toHaveCount(0);
});

test("a framework page has one level-1 heading for the framework and a Frameworks breadcrumb linking back to the register", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

  const h1 = page.getByRole("heading", { level: 1 });
  await expect(h1).toHaveCount(1);
  await expect(h1).toHaveText("ISO/IEC 27001");
  await expect(page.getByRole("heading", { name: "Frameworks", exact: true })).toHaveCount(0);

  const crumbs = page.getByRole("navigation", { name: "Framework navigation" });
  const back = crumbs.getByRole("link", { name: "Frameworks", exact: true });
  await expect(back).toHaveAttribute("href", "/frameworks");
  await expect(crumbs).toContainText("ISO/IEC 27001");

  await back.click();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();
});

test("gap view filter and search persist in the URL across reload and clear a filtered-out requirement", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();

  await page.getByRole("textbox", { name: "Search requirements" }).fill("Identity");
  await expect(page).toHaveURL(/q=Identity/);
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /A\.5\.1 / })).toHaveCount(0);

  await page.reload();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/q=Identity/);
  await expect(page.getByRole("radio", { name: "No control" })).toBeChecked();
  await expect(page.getByRole("textbox", { name: "Search requirements" })).toHaveValue("Identity");
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);

  // Opening a matching requirement and then changing the filter drops the stale requirement from the URL and page.
  await page.getByRole("treeitem", { name: /A\.5\.16/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.16/);
  await expect(page.getByRole("region", { name: /A\.5\.16 Identity management/ })).toBeVisible();

  await page.getByRole("radio", { name: "Mapped" }).click();
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.16 Identity management/ })).toHaveCount(0);

  // Clearing the search and opening a mapped requirement, then searching for another clears the stale requirement too.
  await page.getByRole("textbox", { name: "Search requirements" }).fill("");
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await page.getByRole("textbox", { name: "Search requirements" }).fill("Inventory");
  await expect(page).toHaveURL(/q=Inventory/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.15 Access control/ })).toHaveCount(0);
});

test("a requirement detail has its own breadcrumb and title, reload keeps its filters, and headings nest in order", async ({ page }) => {
  await openJudgedIso(page);
  await mockConnectorCoverage(page);
  await mockControlTests(page, (id) => (id === "A.5.15" ? [codeScanning] : []));
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

  await page.getByRole("radio", { name: "Mapped" }).click();
  await page.getByRole("textbox", { name: "Search requirements" }).fill("Access");
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);

  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  const crumbs = detail.getByRole("navigation", { name: "Requirement navigation" });
  const backToReqs = crumbs.getByRole("link", { name: "Requirements", exact: true });
  await expect(backToReqs).toHaveAttribute("href", /state=mapped/);
  await expect(backToReqs).toHaveAttribute("href", /q=Access/);
  await expect(backToReqs).not.toHaveAttribute("href", /requirement=/);
  await expect(crumbs.getByRole("link", { name: "A", exact: true })).toHaveAttribute("href", /requirement=A(&|$)/);
  await expect(crumbs.getByRole("link", { name: "A.5", exact: true })).toHaveAttribute("href", /requirement=A\.5(&|$)/);
  await expect(crumbs).toContainText("A.5.15");

  await expect(detail.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeVisible();
  for (const heading of ["Mapped controls", "Linked policies", "Automated tests", "Tests of mapped controls"]) {
    await expect(detail.getByRole("heading", { level: 3, name: heading, exact: true })).toBeVisible();
  }

  // Every visible heading in main starts at H1, has one H1, and never skips a level.
  const levels = await page.getByRole("main").locator("h1, h2, h3, h4, h5, h6").evaluateAll((els) =>
    els.filter((el) => el.checkVisibility()).map((el) => Number(el.tagName.slice(1))),
  );
  expect(levels[0]).toBe(1);
  expect(levels.filter((level) => level === 1)).toHaveLength(1);
  for (let i = 1; i < levels.length; i += 1) {
    expect(levels[i]!).toBeLessThanOrEqual(levels[i - 1]! + 1);
  }

  // Reloading keeps the requirement open with its filter and search params intact.
  await page.reload();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);
  await expect(detail.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeVisible();
  await expect(page.getByRole("radio", { name: "Mapped" })).toBeChecked();
  await expect(page.getByRole("textbox", { name: "Search requirements" })).toHaveValue("Access");

  // Following the requirement breadcrumb back to Requirements clears requirement while keeping filters.
  await detail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);
});

test("Map control loads paged controls into the record picker without Load more and asks before discarding unsaved choices", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: false, writes: [] });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (!before) return route.fulfill({ json: { access: operator, controls: [control], nextBefore: control.id } });
    return route.fulfill({ json: { access: operator, controls: [inventory], nextBefore: null } });
  });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");

  const openMap = async () => {
    await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
    const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
    await expect(drawer.getByRole("region", { name: "Choose controls" }).getByRole("table")).toBeVisible();
    return drawer;
  };

  await expectUntouchedClosesAtOnce(page, openMap);

  const drawer = await openMap();
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("button", { name: /Load more/i })).toHaveCount(0);

  const search = drawer.getByRole("searchbox", { name: "Search controls" });
  await search.fill("inventory");
  await search.press("Enter");
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toHaveCount(0);
  await search.fill("");
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();

  await expectChangedAsksFirst(
    page,
    openMap,
    async (openDrawer) => {
      await openDrawer.getByRole("checkbox", { name: inventory.title, exact: true }).check();
      await expect(openDrawer.getByRole("region", { name: "Selected items" })).toContainText(inventory.title);
    },
    async (openDrawer) => {
      await expect(openDrawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeChecked();
    },
  );
});

test("Import custom pack asks before discarding when file format changes", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/frameworks");

  const openImport = async () => {
    await page.getByRole("button", { name: "Import custom pack", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Import custom pack", exact: true });
    await expect(drawer).toBeVisible();
    return drawer;
  };

  await expectUntouchedClosesAtOnce(page, openImport);
  await expectChangedAsksFirst(
    page,
    openImport,
    async (drawer) => { await drawer.getByRole("radio", { name: "Pack file (JSON)" }).check(); },
    async (drawer) => { await expect(drawer.getByRole("radio", { name: "Pack file (JSON)" })).toBeChecked(); },
  );
});

test("the frameworks register places What each connector would test in its section heading row and puts Deactivate behind MoreMenu confirmation", async ({ page }) => {
  await mockSession(page);
  let active = true;
  let failNext = true;
  const writes: unknown[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, { ...custom, active }], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/activation", (route) => {
    const body = route.request().postDataJSON() as { active: boolean };
    writes.push(body);
    if (failNext) {
      failNext = false;
      return route.fulfill({ status: 500, json: { error: "unexpected" } });
    }
    active = body.active;
    return route.fulfill({ json: { access: operator, pack: { ...custom, active } } });
  });
  await page.goto("/frameworks");

  const region = page.getByRole("region", { name: "All frameworks" });
  const headingRow = region.locator(".oc-region-title-row");
  await expect(headingRow.getByRole("heading", { level: 2, name: "All frameworks" })).toBeVisible();
  await expect(headingRow.getByRole("link", { name: "What each connector would test" })).toHaveAttribute("href", "/connectors/coverage");

  // Deactivate is not exposed as a standalone row button; it sits in MoreMenu behind confirmation.
  await expect(region.getByRole("button", { name: /Deactivate/ })).toHaveCount(0);
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Deactivate ${custom.name}?` });
  await expect(confirm).toBeVisible();
  expect(writes).toHaveLength(0);

  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(0);

  // Failed deactivation stays in the dialog with Try again, then succeeds on retry.
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  await confirm.getByRole("button", { name: "Deactivate framework" }).click();
  await expect(confirm.getByRole("button", { name: "Try again" })).toBeVisible();
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  await expect(region.getByRole("button", { name: `Activate ${custom.name}` })).toBeVisible();
  await expect(notifications(page).getByRole("button", { name: "Undo" })).toBeVisible();
});

test("every framework register row fills its Coverage cell for active, inactive, preserved-mapping and empty packs", async ({ page }) => {
  await mockSession(page);
  const activePartial: Pack = { ...iso, active: true, mappedRequirementCount: 4, requirementCount: 10 };
  const inactiveUnmapped: Pack = { ...soc2, active: false, mappedRequirementCount: 0, requirementCount: 33 };
  const inactivePreserved: Pack = { ...gdpr, active: false, mappedRequirementCount: 3, requirementCount: 41 };
  const activeEmpty: Pack = { ...custom, active: true, mappedRequirementCount: 0, requirementCount: 0 };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [activePartial, inactiveUnmapped, inactivePreserved, activeEmpty], nextBefore: null },
  }));
  await page.goto("/frameworks");

  const table = page.getByRole("region", { name: "All frameworks" }).getByRole("table");
  await expect(table.getByRole("columnheader", { name: "Coverage" })).toBeVisible();
  const headers = await table.getByRole("columnheader").allInnerTexts();
  const coverageCol = headers.findIndex((text) => text.trim() === "Coverage");
  expect(coverageCol).toBeGreaterThan(-1);

  const coverageOf = (name: string) => table.getByRole("row").filter({ hasText: name }).getByRole("cell").nth(coverageCol);
  await expect(coverageOf(activePartial.name)).toContainText("4 of 10 have a control");
  await expect(coverageOf(activePartial.name)).toContainText("6 of 10");
  await expect(coverageOf(inactiveUnmapped.name)).toContainText("Not tracked");
  await expect(coverageOf(inactivePreserved.name)).toContainText("3 of 41 have a control");
  await expect(coverageOf(activeEmpty.name)).toContainText("No requirements");

  const dataRows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  await expect(dataRows).toHaveCount(4);
  for (const row of await dataRows.all()) {
    expect((await row.getByRole("cell").nth(coverageCol).innerText()).trim()).not.toBe("");
  }
});

test("gap view clears a stale requirement on mismatched URL load, reload, and after mapping under No control", async ({ page }) => {
  await mockSession(page);
  let accessMapped = true;
  let identityMapped = false;
  const writes: unknown[] = [];

  const packView = (): Gaps => {
    const accessRule = requirement("A.5.15", "Access control", "A.5", accessMapped ? "mapped" : "no_control");
    if (accessMapped) accessRule.controls = [mappedTo(control)];
    const identity = requirement("A.5.16", "Identity management", "A.5", identityMapped ? "mapped" : "no_control");
    if (identityMapped) identity.controls = [mappedTo(inventory)];
    const requirements = [
      requirement("A", "Annex A reference controls", null, "section"),
      requirement("A.5", "Organizational controls", "A", "section"),
      accessRule,
      identity,
    ];
    const mapped = requirements.filter((item) => item.state === "mapped").length;
    const noControl = requirements.filter((item) => item.state === "no_control").length;
    return {
      access: operator,
      pack: { ...iso, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt }, requirementCount: mapped + noControl },
      counts: { noControl, mapped },
      requirements,
      unmappedCitations: [],
    };
  };

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(true), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: packView() }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    writes.push(body);
    if (body.requirementIdentifier === "A.5.16") identityMapped = true;
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: "41", requirementIdentifier: body.requirementIdentifier, controlId: body.controlId, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [control, inventory], nextBefore: null },
  }));
  await mockControlTests(page, () => []);

  // Direct URL whose requirement does not match the active state filter clears the stale requirement.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15&state=no_control");
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.15 Access control/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);

  // Direct URL whose requirement does not match the active search query clears the stale requirement too.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15&q=Identity");
  await expect(page).toHaveURL(/q=Identity/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.15 Access control/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();

  // Reloading a previously open requirement whose state changed so it no longer matches the URL filter clears it.
  accessMapped = false;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15&state=no_control");
  await expect(page.getByRole("region", { name: /A\.5\.15 Access control/ })).toBeVisible();
  accessMapped = true;
  await page.reload();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.15 Access control/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();

  // Mapping the only unmapped requirement while No control is active clears it instead of leaving it beside No requirements match.
  await page.getByRole("treeitem", { name: /A\.5\.16/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.16/);
  const detail = page.getByRole("region", { name: /A\.5\.16 Identity management/ });
  await expect(detail).toBeVisible();
  await detail.getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await drawer.getByRole("checkbox", { name: inventory.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "A.5.16", controlId: inventory.id })]);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("region", { name: /A\.5\.16 Identity management/ })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();
});

test("Map control keeps page-1 rows on page-2 failure, blocks an unloaded pre-selected control, suppresses false all-mapped copy, and resumes on Retry", async ({ page }) => {
  await mockSession(page);
  let mapped = false;
  const writes: unknown[] = [];
  const cursors: (string | null)[] = [];
  let failPage2 = true;

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(true), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => {
    const view = gaps(mapped);
    view.unmappedCitations = mapped ? [] : [{
      controlId: inventory.id, controlTitle: inventory.title, edition: "2022", referenceCode: "A.5.15", requirementIdentifier: "A.5.15",
    }];
    return route.fulfill({ json: view });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    writes.push(body);
    mapped = true;
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: "51", requirementIdentifier: body.requirementIdentifier, controlId: body.controlId, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    if (!before) return route.fulfill({ json: { access: operator, controls: [control], nextBefore: control.id } });
    if (failPage2) {
      failPage2 = false;
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({ json: { access: operator, controls: [inventory], nextBefore: null } });
  });
  await mockControlTests(page, () => []);

  // Part 1: Pre-selected control on page 2 fails to load; page 1 stays visible/selectable, submission is blocked with a reason, Retry resumes from the failed cursor.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await page.getByRole("button", { name: `Map ${inventory.title} to A.5.15` }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  const alert = drawer.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeEnabled();
  await expect(drawer.getByRole("button", { name: "Map control", exact: true })).toBeDisabled();
  await expect(drawer.getByRole("status").filter({ hasText: /retry|choose/i })).toBeVisible();

  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeChecked();
  await expect(alert).toHaveCount(0);
  expect(cursors).toEqual([null, control.id, control.id]);
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("region", { name: "Selected items" })).toContainText(inventory.title);
  await expect(drawer.getByRole("button", { name: "Map control", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Map control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "A.5.15", controlId: inventory.id })]);
  await expect(notifications(page)).toContainText(`${inventory.title} mapped to A.5.15.`);

  // Part 2: When page 1 controls are all mapped and page 2 fails, do not falsely say all controls are already mapped; Retry loads page 2.
  cursors.length = 0;
  failPage2 = true;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  await expect(alert).toBeVisible();
  await expect(drawer).not.toContainText(/All controls are already mapped/i);
  await expect(drawer.getByRole("button", { name: "Map control", exact: true })).toBeDisabled();
  await drawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeVisible();
  await expect(alert).toHaveCount(0);
  expect(cursors).toEqual([null, control.id, control.id]);
  await drawer.getByRole("checkbox", { name: inventory.title, exact: true }).check();
  await expect(drawer.getByRole("button", { name: "Map control", exact: true })).toBeEnabled();
});

test("Map control hides Select all in its single-select record picker while keeping single selection working", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: false, writes: [] });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await expect(drawer.getByRole("checkbox", { name: control.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: /^Select all/i })).toHaveCount(0);

  await drawer.getByRole("checkbox", { name: control.title, exact: true }).check();
  await expect(drawer.getByRole("region", { name: "Selected items" })).toContainText("1 of 1 selected");
  await expect(drawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeDisabled();
});

async function mockDoraNonSectionParent(page: Page, options?: { parentMapped?: boolean; childCitation?: boolean }) {
  await mockSession(page);
  await mockConnectorCoverage(page);
  await mockControlTests(page, () => []);

  const { pack, requirements: baseRequirements } = shippedGaps("eu-dora-2022-2554-l2-2024-2025.json");
  const parent = baseRequirements.find((item) => item.identifier === "DORA-ART-6")!;
  const child = baseRequirements.find((item) => item.identifier === "DORA-ART-6(4)")!;
  expect(parent.state).toBe("no_control");
  expect(child.parent).toBe("DORA-ART-6");

  // Map every other non-section requirement so No control focuses on DORA-ART-6 and its child DORA-ART-6(4).
  const mappedIds = new Set(
    baseRequirements
      .filter((item) => item.state === "no_control" && item.identifier !== "DORA-ART-6(4)" && (options?.parentMapped || item.identifier !== "DORA-ART-6"))
      .map((item) => item.identifier),
  );
  const writes: unknown[] = [];

  const packView = (): Gaps => {
    const requirements = baseRequirements.map((item): Requirement => {
      if (item.state === "section" || !mappedIds.has(item.identifier)) return { ...item, controls: [] };
      const mappedControl = item.identifier === "DORA-ART-6(4)" ? inventory : control;
      return { ...item, state: "mapped", controls: [mappedTo(mappedControl)] };
    });
    const mapped = requirements.filter((item) => item.state === "mapped").length;
    const noControl = requirements.filter((item) => item.state === "no_control").length;
    return {
      access: operator,
      pack: {
        ...pack,
        active: true,
        activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
        requirementCount: mapped + noControl,
        mappedRequirementCount: mapped,
      },
      counts: { noControl, mapped },
      requirements,
      unmappedCitations: options?.childCitation && !mappedIds.has("DORA-ART-6(4)") ? [{
        controlId: inventory.id, controlTitle: inventory.title, edition: pack.edition, referenceCode: "DORA-ART-6(4)", requirementIdentifier: "DORA-ART-6(4)",
      }] : [],
    };
  };

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [packView().pack], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/eu-dora/2022-2554-l2-2024-2025/requirements", (route) => route.fulfill({ json: packView() }));
  await page.route("**/api/framework-packs/shipped/eu-dora/2022-2554-l2-2024-2025/mappings", (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    writes.push(body);
    mappedIds.add(body.requirementIdentifier);
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: String(60 + writes.length), requirementIdentifier: body.requirementIdentifier, controlId: body.controlId, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [control, inventory], nextBefore: null },
  }));

  return {
    parent,
    child,
    parentLabel: `${parent.identifier} ${parent.title}`,
    childLabel: `${child.identifier} ${child.title}`,
    mappedIds,
    writes,
  };
}

test("gap view keeps a visible non-section parent requirement open from tree and breadcrumb under search and No control, and clears it when neither parent nor child matches", async ({ page }) => {
  const { parentLabel, childLabel, mappedIds, writes } = await mockDoraNonSectionParent(page);
  const parentTreeItem = page.getByRole("treeitem", { name: /^DORA-ART-6 / });
  const childTreeItem = page.getByRole("treeitem", { name: /^DORA-ART-6\(4\) / });
  const parentDetail = page.getByRole("region", { name: parentLabel, exact: true });
  const childDetail = page.getByRole("region", { name: childLabel, exact: true });

  // Under search where child DORA-ART-6(4) matches and parent DORA-ART-6 does not, opening DORA-ART-6 from the filtered tree keeps it open.
  await page.goto("/frameworks?pack=shipped%2Feu-dora%2F2022-2554-l2-2024-2025");
  await page.getByRole("textbox", { name: "Search requirements" }).fill("oversight");
  await expect(page).toHaveURL(/q=oversight/);
  await expect(parentTreeItem).toBeVisible();
  await expect(childTreeItem).toBeVisible();
  await parentTreeItem.getByText(parentLabel, { exact: true }).click();
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(page).toHaveURL(/q=oversight/);
  await expect(parentDetail).toBeVisible();
  await expect(parentDetail.getByRole("button", { name: "Map control" })).toBeEnabled();

  await page.reload();
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(page).toHaveURL(/q=oversight/);
  await expect(parentDetail).toBeVisible();

  // Opening DORA-ART-6 from child DORA-ART-6(4)'s breadcrumb under the same search keeps it open too.
  await parentDetail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  await expect(page).toHaveURL(/q=oversight/);
  await expect(page).not.toHaveURL(/requirement=/);
  await childTreeItem.click();
  await expect(childDetail).toBeVisible();
  await childDetail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "DORA-ART-6", exact: true }).click();
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(page).toHaveURL(/q=oversight/);
  await expect(parentDetail).toBeVisible();

  // When a search matches neither parent nor child, DORA-ART-6 is cleared from the URL and detail.
  await page.goto("/frameworks?pack=shipped%2Feu-dora%2F2022-2554-l2-2024-2025&requirement=DORA-ART-6&q=fees");
  await expect(page).toHaveURL(/q=fees/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentDetail).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /^DORA-ART-43 / })).toBeVisible();

  // Under No control, mapping DORA-ART-6 while child DORA-ART-6(4) stays unmapped keeps DORA-ART-6 visible and open.
  await page.goto("/frameworks?pack=shipped%2Feu-dora%2F2022-2554-l2-2024-2025&state=no_control");
  await expect(parentTreeItem).toBeVisible();
  await expect(childTreeItem).toBeVisible();
  await parentTreeItem.getByText(parentLabel, { exact: true }).click();
  await expect(parentDetail).toBeVisible();
  await parentDetail.getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await drawer.getByRole("checkbox", { name: control.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "DORA-ART-6", controlId: control.id })]);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();
  await expect(parentDetail).toContainText(control.title);

  // Mapped parent DORA-ART-6 can still be opened from the filtered tree under No control while child DORA-ART-6(4) stays unmapped.
  await parentDetail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentTreeItem).toBeVisible();
  await expect(childTreeItem).toBeVisible();
  await parentTreeItem.getByText(parentLabel, { exact: true }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  // Mapped parent DORA-ART-6 also opens from child DORA-ART-6(4)'s breadcrumb under No control.
  await parentDetail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  await childTreeItem.click();
  await expect(childDetail).toBeVisible();
  await childDetail.getByRole("navigation", { name: "Requirement navigation" }).getByRole("link", { name: "DORA-ART-6", exact: true }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  // Reloading keeps DORA-ART-6 open while its child is unmapped, and clears it once neither parent nor child matches No control.
  await page.reload();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  mappedIds.add("DORA-ART-6(4)");
  await page.reload();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentDetail).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
});

test("gap view keeps an open non-section parent requirement across filter updates while a child matches, and clears it once neither matches", async ({ page }) => {
  const { parentLabel, writes } = await mockDoraNonSectionParent(page, { parentMapped: true, childCitation: true });
  const parentTreeItem = page.getByRole("treeitem", { name: /^DORA-ART-6 / });
  const parentDetail = page.getByRole("region", { name: parentLabel, exact: true });

  await page.goto("/frameworks?pack=shipped%2Feu-dora%2F2022-2554-l2-2024-2025&requirement=DORA-ART-6");
  await expect(parentDetail).toBeVisible();

  // Searching for child copy keeps DORA-ART-6 open; searching for an unrelated requirement clears it.
  await page.getByRole("textbox", { name: "Search requirements" }).fill("oversight");
  await expect(page).toHaveURL(/q=oversight/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  await page.getByRole("textbox", { name: "Search requirements" }).fill("fees");
  await expect(page).toHaveURL(/q=fees/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentDetail).toHaveCount(0);

  // Switching to No control while mapped DORA-ART-6 is open keeps it open for its unmapped child, then mapping that child clears it.
  await page.getByRole("textbox", { name: "Search requirements" }).fill("");
  await parentTreeItem.getByText(parentLabel, { exact: true }).click();
  await expect(parentDetail).toBeVisible();
  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  await page.getByRole("button", { name: `Map ${inventory.title} to DORA-ART-6(4)` }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await drawer.getByRole("button", { name: "Map control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "DORA-ART-6(4)", controlId: inventory.id })]);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentDetail).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
});

const escapePattern = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

const ALL_FACET_LABELS = ["Baseline", "Level", "Role", "Risk class", "Specification type", "Applies from"] as const;
type FacetLabel = (typeof ALL_FACET_LABELS)[number];

const usPacks: readonly { file: string; facets: readonly FacetLabel[] }[] = [
  { file: "nist-csf-2.0.json", facets: [] },
  { file: "nist-sp-800-53-r5-5.2.0.json", facets: ["Baseline"] },
  { file: "nist-sp-800-171-r3.json", facets: [] },
  { file: "cmmc-2.0-32cfr170.json", facets: ["Level"] },
  { file: "fedramp-cr26-v33.json", facets: ["Role", "Risk class", "Applies from"] },
  { file: "nist-ai-rmf-1.0.json", facets: [] },
  { file: "hipaa-security-rule-45cfr164c-2020.json", facets: ["Specification type"] },
  { file: "ccpa-cpra-2026.json", facets: ["Role", "Applies from"] },
  { file: "nydfs-500-23nycrr500-2023.json", facets: ["Role", "Applies from"] },
  { file: "ftc-safeguards-16cfr314-2024.json", facets: ["Applies from"] },
];

function requirementsRegion(page: Page) {
  return page.getByRole("region", { name: "Requirements", exact: true });
}

async function chooseFacet(page: Page, label: FacetLabel, optionName: string | RegExp) {
  await requirementsRegion(page).getByRole("combobox", { name: new RegExp(`^${escapePattern(label)}`) }).click();
  await page.getByRole("option", { name: optionName, exact: typeof optionName === "string" }).click();
}

async function expectFacetPickers(page: Page, expected: readonly FacetLabel[]) {
  const region = requirementsRegion(page);
  for (const label of ALL_FACET_LABELS) {
    await expect(region.getByRole("combobox", { name: new RegExp(`^${escapePattern(label)}`) }), label)
      .toHaveCount(expected.includes(label) ? 1 : 0);
  }
}

function mappableDescendants(requirements: readonly Requirement[], identifier: string): Requirement[] {
  return requirements
    .filter((item) => item.parent === identifier)
    .flatMap((item) => [...(item.state !== "section" ? [item] : []), ...mappableDescendants(requirements, item.identifier)]);
}

/** Identifiers the gap tree renders: every mappable requirement and its ancestor sections/parents. */
function visibleTreeIds(requirements: readonly Requirement[]): Set<string> {
  const byId = new Map(requirements.map((item) => [item.identifier, item]));
  const keep = new Set<string>();
  for (const item of requirements) {
    if (item.state === "section") continue;
    let current: Requirement | undefined = item;
    while (current && !keep.has(current.identifier)) {
      keep.add(current.identifier);
      current = current.parent ? byId.get(current.parent) : undefined;
    }
  }
  return keep;
}

for (const { file, facets } of usPacks) {
  test(`${file}: activates the US pack, counts every mappable requirement including parents, exposes only its metadata pickers, and shows its licence attribution`, async ({ page }) => {
    const { pack, requirements, noControl } = shippedGaps(file);
    if (requirements.length > 500) test.setTimeout(60_000);
    const parentIds = new Set(requirements.map((item) => item.parent).filter(Boolean));
    const mappableParents = requirements.filter((item) => item.state === "no_control" && parentIds.has(item.identifier));
    const visibleIds = visibleTreeIds(requirements);
    const omittedSections = requirements.filter((item) => !visibleIds.has(item.identifier));
    const writes: unknown[] = [];
    const state = { active: false };
    const served = (): Pack => ({
      ...pack,
      active: state.active,
      activation: state.active ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null,
    });

    await mockSession(page);
    await mockConnectorCoverage(page);
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [served()], nextBefore: null },
    }));
    const path = `**/api/framework-packs/shipped/${pack.framework}/${pack.edition}`;
    await page.route(`${path}/activation`, (route) => {
      writes.push(route.request().postDataJSON());
      state.active = true;
      return route.fulfill({ json: { access: operator, pack: served() } });
    });
    await page.route(`${path}/requirements`, (route) => route.fulfill({
      json: { access: operator, pack: served(), counts: { noControl, mapped: 0 }, requirements, unmappedCitations: [] } satisfies Gaps,
    }));

    await page.goto("/frameworks");
    await page.getByRole("button", { name: `Activate ${pack.name}`, exact: true }).click();
    const confirm = page.getByRole("alertdialog", { name: `Activate ${pack.name}?` });
    await expect(confirm).toBeVisible();
    expect(writes).toHaveLength(0);
    await confirm.getByRole("button", { name: "Activate framework" }).click();
    await expect.poll(() => writes.length).toBe(1);
    expect(writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, active: true });

    await notifications(page).getByRole("link", { name: "View" }).click();
    await expect(page).toHaveURL(new RegExp(`pack=shipped%2F${escapePattern(pack.framework)}%2F${escapePattern(pack.edition)}(&|$)`));
    await expect(page.getByRole("heading", { name: pack.name, level: 1 })).toBeVisible();
    await expect(page.getByText("Official identifiers", { exact: true })).toHaveCount(1);
    await expect(page.getByLabel("Framework summary")).toContainText(String(noControl));

    await expectFacetPickers(page, facets);

    // Every mappable requirement and its ancestor chain appears in the tree; non-operative sections without mappable children are omitted and never counted.
    await expect(page.getByRole("treeitem")).toHaveCount(visibleIds.size);
    for (const omitted of omittedSections) {
      expect(omitted.state, omitted.identifier).toBe("section");
      await expect(page.getByRole("treeitem", { name: new RegExp(`^${escapePattern(omitted.identifier)} `) })).toHaveCount(0);
    }
    await page.getByRole("radio", { name: "No control" }).click();
    await expect(page.getByRole("status").filter({ hasText: /requirements$/ })).toHaveText(`${noControl} requirements`);

    const target = mappableParents[0] ?? requirements.find((item) => item.state === "no_control")!;
    const targetLabel = `${target.identifier} ${target.title}`;
    const targetItem = page.getByRole("treeitem", { name: new RegExp(`^${escapePattern(targetLabel)}`) });
    if (mappableParents.length > 0) {
      const below = mappableDescendants(requirements, target.identifier).length;
      expect(below).toBeGreaterThan(0);
      await expect(targetItem.getByText("No control", { exact: true })).toHaveCount(1 + below);
    }
    await targetItem.getByText(targetLabel, { exact: true }).click();
    await expect(page.getByRole("region", { name: targetLabel, exact: true }).getByRole("button", { name: "Map control" })).toBeEnabled();

    // Short attribution under the title and full licence, source and edition notes in the drawer.
    const attribution = packAttributions[pack.framework]!;
    expect(attribution, pack.framework).toBeDefined();
    const line = page.getByRole("button", { name: "Licence note" }).locator("..");
    for (const part of [attribution.source, attribution.edition, attribution.licence]) {
      await expect(line).toContainText(part);
    }
    await page.getByRole("button", { name: "Licence note" }).click();
    const notes = page.getByRole("dialog", { name: "Licence note" });
    await expect(notes.getByText(pack.licenceNote, { exact: true })).toBeVisible();
    await expect(notes.getByText(pack.sourceNote, { exact: true })).toBeVisible();
    await expect(notes.getByText(pack.sourceEdition ?? pack.edition, { exact: true })).toBeVisible();
  });
}

function usPackFixture(
  framework: string,
  edition: string,
  name: string,
  requirements: Requirement[],
): Gaps {
  const mapped = requirements.filter((item) => item.state === "mapped").length;
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  return {
    access: operator,
    pack: {
      ...iso,
      framework,
      edition,
      name,
      active: true,
      activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
      requirementCount: mapped + noControl,
      mappedRequirementCount: mapped,
    },
    counts: { noControl, mapped },
    requirements,
    unmappedCitations: [],
  };
}

async function mockUsGapPack(
  page: Page,
  framework: string,
  edition: string,
  view: () => Gaps,
  onMap?: (body: { requirementIdentifier: string; controlId: string }) => void,
) {
  await mockSession(page);
  await mockConnectorCoverage(page);
  await mockControlTests(page, () => [], `shipped/${framework}/${edition}`);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [view().pack], nextBefore: null } }),
  );
  await page.route(`**/api/framework-packs/shipped/${framework}/${edition}/requirements`, (route) =>
    route.fulfill({ json: view() }),
  );
  await page.route(`**/api/framework-packs/shipped/${framework}/${edition}/mappings`, (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    onMap?.(body);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        mapping: {
          id: "81",
          requirementIdentifier: body.requirementIdentifier,
          controlId: body.controlId,
          controlRevision: 1,
          mappedByMemberId: operator.memberId,
          mappedAt: recordedAt,
        },
      },
    });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control, inventory], nextBefore: null } }),
  );
}

test("SP 800-53 baseline picker filters Low, Moderate, High and Privacy, preserves ancestor context, persists in URL, clears stale detail, renders Baselines, and passes accessibility", { tag: "@narrow" }, async ({ page }) => {
  let enhancementMapped = false;
  const writes: { requirementIdentifier: string; controlId: string }[] = [];
  const buildView = (): Gaps => {
    const ac2: Requirement = {
      ...requirement("AC-2", "Account Management", "AC", "mapped"),
      controls: [mappedTo(control)],
      details: { kind: "control", baselines: ["low", "moderate", "high"] },
    };
    const ac2Enh: Requirement = {
      ...requirement("AC-2(1)", "Automated System Account Management", "AC-2", enhancementMapped ? "mapped" : "no_control"),
      controls: enhancementMapped ? [mappedTo(inventory)] : [],
      details: { kind: "enhancement", baselines: ["moderate", "high"] },
    };
    const pt1: Requirement = {
      ...requirement("PT-1", "Policy and Procedures", "PT", "no_control"),
      details: { kind: "control", baselines: ["privacy"] },
    };
    const ac10: Requirement = {
      ...requirement("AC-10", "Concurrent Session Control", "AC", "no_control"),
      details: { kind: "control", baselines: [] },
    };
    return usPackFixture("nist-sp-800-53", "r5-5.2.0", "NIST SP 800-53 Rev. 5", [
      requirement("AC", "Access Control", null, "section"),
      ac2,
      ac2Enh,
      ac10,
      requirement("PT", "PII Processing and Transparency", null, "section"),
      pt1,
    ]);
  };

  await mockUsGapPack(page, "nist-sp-800-53", "r5-5.2.0", buildView, (body) => {
    writes.push(body);
    if (body.requirementIdentifier === "AC-2(1)") enhancementMapped = true;
  });

  // Unknown baseline param in URL is ignored cleanly.
  await page.goto("/frameworks?pack=shipped%2Fnist-sp-800-53%2Fr5-5.2.0&baseline=unknown");
  await expectFacetPickers(page, ["Baseline"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText("4 requirements");

  // Low baseline matches only AC-2.
  await chooseFacet(page, "Baseline", "Low");
  await expect(page).toHaveURL(/baseline=low(&|$)/);
  await expect(count).toHaveText("1 of 4 requirements");
  await expect(page.getByRole("treeitem", { name: /^AC-2 Account Management/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /^AC-2\(1\)/ })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /^PT-1 / })).toHaveCount(0);

  // Moderate + No control keeps mapped parent AC-2 in the tree as ancestor of AC-2(1), while counting only AC-2(1).
  await chooseFacet(page, "Baseline", "Moderate");
  await expect(page).toHaveURL(/baseline=moderate(&|$)/);
  await expect(count).toHaveText("2 of 4 requirements");
  await page.getByRole("radio", { name: "No control" }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/baseline=moderate/);
  await expect(count).toHaveText("1 of 4 requirements");
  await expect(page.getByRole("treeitem", { name: /^AC-2 Account Management/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /^AC-2\(1\)/ })).toBeVisible();

  // Opening AC-2(1) renders formatted Baselines in Requirement levels and preserves baseline in breadcrumbs across reload.
  await page.getByRole("treeitem", { name: /^AC-2\(1\)/ }).click();
  await expect(page).toHaveURL(/requirement=AC-2%281%29|requirement=AC-2\(1\)/);
  const detail = page.getByRole("region", { name: /AC-2\(1\) Automated System Account Management/ });
  const levels = detail.getByLabel("Requirement levels");
  await expect(levels).toContainText("Baselines");
  await expect(levels).toContainText("Moderate, High");
  const crumbs = detail.getByRole("navigation", { name: "Requirement navigation" });
  await expect(crumbs.getByRole("link", { name: "Requirements", exact: true })).toHaveAttribute("href", /baseline=moderate/);
  await expect(crumbs.getByRole("link", { name: "AC-2", exact: true })).toHaveAttribute("href", /baseline=moderate/);

  await page.reload();
  await expect(page).toHaveURL(/baseline=moderate/);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(detail).toBeVisible();
  await expect(count).toHaveText("1 of 4 requirements");

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations).toEqual([]);

  // Switching to Privacy clears stale AC-2(1) from URL and shows PT-1.
  await chooseFacet(page, "Baseline", "Privacy");
  await expect(page).toHaveURL(/baseline=privacy/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(detail).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /^PT-1 / })).toBeVisible();
  await expect(count).toHaveText("1 of 4 requirements");

  // Search yielding 0 matches offers Clear filters, which resets state, q and baseline.
  await page.getByRole("textbox", { name: "Search requirements" }).fill("no-match");
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).not.toHaveURL(/baseline=|state=|q=/);
  await expect(count).toHaveText("4 requirements");

  // Requirement with empty baselines renders no Requirement levels section.
  await page.getByRole("treeitem", { name: /^AC-10 / }).click();
  await expect(page.getByRole("region", { name: /AC-10 Concurrent Session Control/ }).getByLabel("Requirement levels")).toHaveCount(0);

  // Mapping AC-2(1) under baseline=moderate & state=no_control sends the mapping and clears the now-filtered-out detail.
  await chooseFacet(page, "Baseline", "Moderate");
  await page.getByRole("radio", { name: "No control" }).click();
  await page.getByRole("treeitem", { name: /^AC-2\(1\)/ }).click();
  await detail.getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await drawer.getByRole("checkbox", { name: inventory.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "AC-2(1)", controlId: inventory.id })]);
  await expect(page).toHaveURL(/baseline=moderate/);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
});

test("CMMC level picker filters L1, L2 and L3, persists across reload, clears filters, and renders Level in detail", async ({ page }) => {
  const view = usPackFixture("cmmc", "2.0-32cfr170", "CMMC 2.0", [
    requirement("AC", "Access Control", null, "section"),
    { ...requirement("AC.L1-b.1.i", "Authorized Access Control", "AC", "no_control"), details: { level: "L1" } },
    { ...requirement("AC.L2-3.1.3", "Control CUI Flow", "AC", "no_control"), details: { level: "L2" } },
    { ...requirement("AC.L3-3.1.2e", "Restrict Access to Systems", "AC", "no_control"), details: { level: "L3" } },
  ]);
  await mockUsGapPack(page, "cmmc", "2.0-32cfr170", () => view);

  await page.goto("/frameworks?pack=shipped%2Fcmmc%2F2.0-32cfr170");
  await expectFacetPickers(page, ["Level"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText("3 requirements");

  for (const [level, id] of [["L1", "AC.L1-b.1.i"], ["L2", "AC.L2-3.1.3"], ["L3", "AC.L3-3.1.2e"]] as const) {
    await chooseFacet(page, "Level", level);
    await expect(page).toHaveURL(new RegExp(`level=${level}(&|$)`));
    await expect(count).toHaveText("1 of 3 requirements");
    await page.getByRole("treeitem", { name: new RegExp(`^${escapePattern(id)} `) }).click();
    const levels = page.getByLabel("Requirement levels");
    await expect(levels).toContainText("Level");
    await expect(levels).toContainText(level);
  }

  await page.reload();
  await expect(page).toHaveURL(/level=L3/);
  await expect(count).toHaveText("1 of 3 requirements");

  await page.getByRole("textbox", { name: "Search requirements" }).fill("no-match");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).not.toHaveURL(/level=|q=/);
  await expect(count).toHaveText("3 requirements");
});

test("FedRAMP role, risk class and applies-from pickers combine without splitting verbatim risk classes, persist across reload, format dates, and pass accessibility", async ({ page }) => {
  const view = usPackFixture("fedramp", "cr26-v33", "FedRAMP", [
    requirement("KSI", "Key Security Indicators", null, "section"),
    {
      ...requirement("KSI-CED-RAT", "Continuous assessment readiness", "KSI", "no_control"),
      details: { role: "Providers", riskClass: "20x/Rev5 (B,C,D)", appliesFrom: "2026-01-05" },
    },
    {
      ...requirement("KSI-IAM-MFA", "Phishing-resistant MFA", "KSI", "no_control"),
      details: { role: "Providers", riskClass: "20x MUST: B,C,D; MAY: A", appliesFrom: "2027-01-01" },
    },
    {
      ...requirement("FRR-AGY-01", "Agency authorization review", "KSI", "no_control"),
      details: { role: "Agencies", riskClass: "Program-wide (no CSO class)", appliesFrom: "2026-01-05" },
    },
  ]);
  await mockUsGapPack(page, "fedramp", "cr26-v33", () => view);

  await page.goto("/frameworks?pack=shipped%2Ffedramp%2Fcr26-v33");
  await expectFacetPickers(page, ["Role", "Risk class", "Applies from"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText("3 requirements");

  await chooseFacet(page, "Role", "Providers");
  await expect(page).toHaveURL(/role=Providers/);
  await expect(count).toHaveText("2 of 3 requirements");

  await chooseFacet(page, "Risk class", "20x MUST: B,C,D; MAY: A");
  await expect(count).toHaveText("1 of 3 requirements");
  await expect(page.getByRole("treeitem", { name: /^KSI-IAM-MFA / })).toBeVisible();

  await chooseFacet(page, "Risk class", "20x/Rev5 (B,C,D)");
  await expect(page).toHaveURL(/riskClass=20x%2FRev5/);
  await expect(count).toHaveText("1 of 3 requirements");

  await chooseFacet(page, "Applies from", formatDate("2026-01-05"));
  await expect(page).toHaveURL(/appliesFrom=2026-01-05/);
  await expect(count).toHaveText("1 of 3 requirements");

  await page.getByRole("treeitem", { name: /^KSI-CED-RAT / }).click();
  const detail = page.getByRole("region", { name: /KSI-CED-RAT Continuous assessment readiness/ });
  const levels = detail.getByLabel("Requirement levels");
  await expect(levels).toContainText("Role");
  await expect(levels).toContainText("Providers");
  await expect(levels).toContainText("Risk class");
  await expect(levels).toContainText("20x/Rev5 (B,C,D)");
  await expect(levels).toContainText("Applies from");
  await expect(levels.locator('time[datetime="2026-01-05"]')).toBeVisible();
  await expect(levels).not.toContainText("2026-01-05");

  await page.reload();
  await expect(page).toHaveURL(/role=Providers/);
  await expect(page).toHaveURL(/riskClass=20x%2FRev5/);
  await expect(page).toHaveURL(/appliesFrom=2026-01-05/);
  await expect(detail).toBeVisible();

  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations).toEqual([]);

  // Switching Role to Agencies drops the stale provider requirement and yields 0 matches under the provider riskClass.
  await chooseFacet(page, "Role", "Agencies");
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("heading", { name: "No requirements match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).not.toHaveURL(/role=|riskClass=|appliesFrom=/);
  await expect(count).toHaveText("3 requirements");
});

test("HIPAA specification type picker filters Required and Addressable while keeping mappable parent standards mappable", async ({ page }) => {
  let parentMapped = false;
  const writes: { requirementIdentifier: string; controlId: string }[] = [];
  const buildView = (): Gaps => {
    const standard: Requirement = {
      ...requirement("164.308(a)(1)(i)", "Security management process", "164.308", parentMapped ? "mapped" : "no_control"),
      controls: parentMapped ? [mappedTo(control)] : [],
      details: { kind: "standard" },
    };
    return usPackFixture("hipaa-security-rule", "45cfr164c-2020", "HIPAA Security Rule", [
      requirement("164.308", "Administrative safeguards", null, "section"),
      standard,
      {
        ...requirement("164.308(a)(1)(ii)(A)", "Risk analysis", "164.308(a)(1)(i)", "no_control"),
        details: { kind: "implementation_specification", specificationType: "required" },
      },
      {
        ...requirement("164.308(a)(3)(ii)(A)", "Authorization and/or supervision", "164.308(a)(1)(i)", "no_control"),
        details: { kind: "implementation_specification", specificationType: "addressable" },
      },
    ]);
  };
  await mockUsGapPack(page, "hipaa-security-rule", "45cfr164c-2020", buildView, (body) => {
    writes.push(body);
    if (body.requirementIdentifier === "164.308(a)(1)(i)") parentMapped = true;
  });

  await page.goto("/frameworks?pack=shipped%2Fhipaa-security-rule%2F45cfr164c-2020");
  await expectFacetPickers(page, ["Specification type"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText("3 requirements");

  // Filtering to Required keeps parent standard 164.308(a)(1)(i) as ancestor while counting only the 1 matching spec.
  await chooseFacet(page, "Specification type", "Required");
  await expect(page).toHaveURL(/specificationType=required/);
  await expect(count).toHaveText("1 of 3 requirements");
  await expect(page.getByRole("treeitem", { name: /^164\.308\(a\)\(1\)\(i\) / })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /^164\.308\(a\)\(1\)\(ii\)\(A\) / })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /^164\.308\(a\)\(3\)\(ii\)\(A\) / })).toHaveCount(0);

  await page.getByRole("treeitem", { name: /^164\.308\(a\)\(1\)\(ii\)\(A\) / }).click();
  await expect(page.getByLabel("Requirement levels")).toContainText("Specification type");
  await expect(page.getByLabel("Requirement levels")).toContainText("Required");

  // Switching to Addressable persists across reload and updates detail.
  await chooseFacet(page, "Specification type", "Addressable");
  await expect(page).toHaveURL(/specificationType=addressable/);
  await expect(page).not.toHaveURL(/requirement=/);
  await page.reload();
  await expect(page).toHaveURL(/specificationType=addressable/);
  await page.getByRole("treeitem", { name: /^164\.308\(a\)\(3\)\(ii\)\(A\) / }).click();
  await expect(page.getByLabel("Requirement levels")).toContainText("Addressable");

  // The mappable parent standard itself can be opened and mapped directly (and non-level kind does not render Requirement levels).
  const parentLabel = "164.308(a)(1)(i) Security management process";
  await page.getByRole("treeitem", { name: /^164\.308\(a\)\(1\)\(i\) / }).getByText(parentLabel, { exact: true }).click();
  const parentDetail = page.getByRole("region", { name: parentLabel, exact: true });
  await expect(parentDetail.getByLabel("Requirement levels")).toHaveCount(0);
  await parentDetail.getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  await drawer.getByRole("checkbox", { name: control.title, exact: true }).check();
  await drawer.getByRole("button", { name: "Map control", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([expect.objectContaining({ requirementIdentifier: "164.308(a)(1)(i)", controlId: control.id })]);
});

test("CCPA and NYDFS format snake_case roles and effective dates in pickers and requirement detail", async ({ page }) => {
  const ccpaView = usPackFixture("ccpa-cpra", "2026", "CCPA and CPRA", [
    requirement("STATUTE", "Statutory provisions", null, "section"),
    {
      ...requirement("CCR-7220", "ADMT risk assessment notice", "STATUTE", "no_control"),
      details: { role: "admt_significant_decision_business", appliesFrom: "2027-01-01" },
    },
    {
      ...requirement("CIV-1798.136", "Opt-out preference signal support", "STATUTE", "no_control"),
      details: { role: "browser_developer", appliesFrom: "2026-01-01" },
    },
  ]);
  await mockUsGapPack(page, "ccpa-cpra", "2026", () => ccpaView);

  await page.goto("/frameworks?pack=shipped%2Fccpa-cpra%2F2026");
  await expectFacetPickers(page, ["Role", "Applies from"]);
  await chooseFacet(page, "Role", "ADMT significant decision business");
  await expect(page).toHaveURL(/role=admt_significant_decision_business/);
  await page.getByRole("treeitem", { name: /^CCR-7220 / }).click();
  const ccpaLevels = page.getByLabel("Requirement levels");
  await expect(ccpaLevels).toContainText("ADMT significant decision business");
  await expect(ccpaLevels.locator('time[datetime="2027-01-01"]')).toBeVisible();
  await expect(ccpaLevels).not.toContainText("admt_significant_decision_business");

  const nydfsView = usPackFixture("nydfs-500", "23nycrr500-2023", "NYDFS Part 500", [
    requirement("500.2", "Cybersecurity program", null, "section"),
    {
      ...requirement("500.2(c)", "Independent audit for Class A companies", "500.2", "no_control"),
      details: { role: "class_a_company", appliesFrom: "2024-04-29" },
    },
  ]);
  await mockUsGapPack(page, "nydfs-500", "23nycrr500-2023", () => nydfsView);

  await page.goto("/frameworks?pack=shipped%2Fnydfs-500%2F23nycrr500-2023");
  await expectFacetPickers(page, ["Role", "Applies from"]);
  await chooseFacet(page, "Role", "Class A company");
  await expect(page).toHaveURL(/role=class_a_company/);
  await page.getByRole("treeitem", { name: /^500\.2\(c\) / }).click();
  const nydfsLevels = page.getByLabel("Requirement levels");
  await expect(nydfsLevels).toContainText("Class A company");
  await expect(nydfsLevels.locator('time[datetime="2024-04-29"]')).toBeVisible();
  await expect(nydfsLevels).not.toContainText("class_a_company");
});

test("malformed or blank US metadata values produce no picker options or requirement levels and still open the requirement", async ({ page }) => {
  const malformed = {
    ...requirement("AC-99", "Malformed metadata requirement", "AC", "no_control"),
    details: {
      baselines: ["", 42],
      level: "   ",
      role: 123,
      riskClass: "",
      specificationType: "  ",
      appliesFrom: "2026-13-45",
      kind: "control",
      oscalId: "ac-99",
    },
  } as unknown as Requirement;
  const view = usPackFixture("nist-sp-800-53", "r5-5.2.0", "NIST SP 800-53 Rev. 5", [
    requirement("AC", "Access Control", null, "section"),
    malformed,
  ]);
  await mockUsGapPack(page, "nist-sp-800-53", "r5-5.2.0", () => view);

  await page.goto("/frameworks?pack=shipped%2Fnist-sp-800-53%2Fr5-5.2.0&requirement=AC-99");
  await expectFacetPickers(page, []);
  await expect(page.getByRole("heading", { name: /AC-99 Malformed metadata requirement/ })).toBeVisible();
  await expect(page.getByLabel("Requirement levels")).toHaveCount(0);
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

for (const [status, error, heading] of [
  [401, "sign_in_required", /^Sign in/i],
  [403, "role_not_allowed", /^View unavailable$/],
  [404, "not_found", /^Framework unavailable$/],
  [409, "pack_inactive", /^Framework not active$/],
] as const) {
  test(`US framework pack requirements answered ${status} shows the right state with no tree or metadata pickers`, async ({ page }) => {
    await mockSession(page);
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
      route.fulfill({
        json: {
          access: operator,
          packs: [usPackFixture("nist-sp-800-53", "r5-5.2.0", "NIST SP 800-53 Rev. 5", []).pack],
          nextBefore: null,
        },
      }),
    );
    await page.route("**/api/framework-packs/shipped/nist-sp-800-53/r5-5.2.0/requirements", (route) =>
      route.fulfill({ status, json: { error } }),
    );
    await page.goto("/frameworks?pack=shipped%2Fnist-sp-800-53%2Fr5-5.2.0&baseline=low");
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await expect(page.getByRole("tree")).toHaveCount(0);
    await expect(page.getByRole("combobox", { name: /^Baseline/ })).toHaveCount(0);
    if (status === 409) {
      await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
    }
  });
}

test("US pack activation handles 409 retry with the same requestId and closes on 401/403 scope refusals", async ({ page }) => {
  const { pack } = shippedGaps("cmmc-2.0-32cfr170.json");
  await mockSession(page);
  const writes: { requestId?: string; active?: boolean }[] = [];
  let failOnce = true;
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [pack], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/cmmc/2.0-32cfr170/activation", (route) => {
    const body = route.request().postDataJSON() as { requestId?: string; active?: boolean };
    writes.push(body);
    if (failOnce) {
      failOnce = false;
      return route.fulfill({ status: 409, json: { error: "conflict" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        pack: { ...pack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt } },
      },
    });
  });

  await page.goto("/frameworks");
  await page.getByRole("button", { name: `Activate ${pack.name}`, exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Activate ${pack.name}?` });
  await confirm.getByRole("button", { name: "Activate framework" }).click();
  await expect(confirm.getByRole("button", { name: "Try again" })).toBeVisible();
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[0]?.requestId).toBeTruthy();
  expect(writes[1]?.requestId).toBe(writes[0]?.requestId);

  // A 403 refusal closes the confirmation and hands access denial to the workspace shell.
  await page.route("**/api/framework-packs/shipped/cmmc/2.0-32cfr170/activation", (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }),
  );
  await page.goto("/frameworks");
  await page.getByRole("button", { name: `Activate ${pack.name}`, exact: true }).click();
  await page.getByRole("alertdialog", { name: `Activate ${pack.name}?` }).getByRole("button", { name: "Activate framework" }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();

  // A 401 refusal closes the confirmation and prompts sign-in.
  await page.route("**/api/framework-packs/shipped/cmmc/2.0-32cfr170/activation", (route) =>
    route.fulfill({ status: 401, json: { error: "sign_in_required" } }),
  );
  await page.goto("/frameworks");
  await page.getByRole("button", { name: `Activate ${pack.name}`, exact: true }).click();
  await page.getByRole("alertdialog", { name: `Activate ${pack.name}?` }).getByRole("button", { name: "Activate framework" }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(page.getByRole("heading", { name: /^Sign in/i }).first()).toBeVisible();
});

test("EU AI Act and CRA split snake_case role and risk-class CSV lists into individual token options and match by token membership", async ({ page }) => {
  const aiAct = shippedGaps("eu-ai-act-2024-1689-2026-07-27.json");
  const aiActView: Gaps = {
    access: operator,
    pack: { ...aiAct.pack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt } },
    counts: { noControl: aiAct.noControl, mapped: 0 },
    requirements: aiAct.requirements,
    unmappedCitations: [],
  };
  await mockUsGapPack(page, aiAct.pack.framework, aiAct.pack.edition, () => aiActView);

  await page.goto(`/frameworks?pack=shipped%2F${encodeURIComponent(aiAct.pack.framework)}%2F${encodeURIComponent(aiAct.pack.edition)}`);
  await expectFacetPickers(page, ["Role", "Risk class", "Applies from"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText(`${aiAct.noControl} requirements`);

  // Role picker lists only individual tokens (no combined CSV options like "Provider, Deployer").
  const roleCombo = requirementsRegion(page).getByRole("combobox", { name: /^Role/ });
  await roleCombo.click();
  await expect(page.getByRole("option")).toHaveCount(7);
  await expect(page.getByRole("option", { name: "Provider, Deployer", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Deployer", exact: true }).click();
  await expect(page).toHaveURL(/role=deployer(&|$)/);
  // 24 deployer-only + 23 multi-role requirements containing deployer = 47 matches.
  await expect(count).toHaveText(`47 of ${aiAct.noControl} requirements`);
  await expect(page.getByRole("treeitem", { name: /^ART-4\(1\) AI literacy/ })).toBeVisible();

  await page.getByRole("treeitem", { name: /^ART-4\(1\) AI literacy/ }).click();
  const aiDetail = page.getByRole("region", { name: /ART-4\(1\) AI literacy/ });
  await expect(aiDetail.getByLabel("Requirement levels")).toContainText("Provider, Deployer");

  await page.reload();
  await expect(page).toHaveURL(/role=deployer(&|$)/);
  await expect(count).toHaveText(`47 of ${aiAct.noControl} requirements`);
  await expect(aiDetail).toBeVisible();

  // Provider matches all 117 requirements containing provider (91 provider-only + 26 multi-role).
  await chooseFacet(page, "Role", "Provider");
  await expect(page).toHaveURL(/role=provider(&|$)/);
  await expect(count).toHaveText(`117 of ${aiAct.noControl} requirements`);
  await expect(page.getByRole("treeitem", { name: /^ART-4\(1\) AI literacy/ })).toBeVisible();

  // Cyber Resilience Act splits both role and riskClass CSV lists and exposes standalone Authorized representative.
  const cra = shippedGaps("eu-cra-2024-2847.json");
  const craView: Gaps = {
    access: operator,
    pack: { ...cra.pack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt } },
    counts: { noControl: cra.noControl, mapped: 0 },
    requirements: cra.requirements,
    unmappedCitations: [],
  };
  await mockUsGapPack(page, cra.pack.framework, cra.pack.edition, () => craView);

  await page.goto(`/frameworks?pack=shipped%2F${encodeURIComponent(cra.pack.framework)}%2F${encodeURIComponent(cra.pack.edition)}`);
  await expectFacetPickers(page, ["Role", "Risk class", "Applies from"]);
  await expect(count).toHaveText(`${cra.noControl} requirements`);

  await requirementsRegion(page).getByRole("combobox", { name: /^Role/ }).click();
  await expect(page.getByRole("option")).toHaveCount(6);
  await expect(page.getByRole("option", { name: "Manufacturer, Importer, Distributor", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Authorized representative", exact: true }).click();
  await expect(page).toHaveURL(/role=authorized_representative(&|$)/);
  await expect(count).toHaveText(`1 of ${cra.noControl} requirements`);

  await chooseFacet(page, "Role", "Manufacturer");
  await expect(count).toHaveText(`99 of ${cra.noControl} requirements`);
  await expect(page.getByRole("treeitem", { name: /^ART-6 / })).toBeVisible();

  // Clear Role and verify Risk class splits composite lists ("important_class_i,important_class_ii", etc.).
  await page.getByRole("textbox", { name: "Search requirements" }).fill("no-match");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(count).toHaveText(`${cra.noControl} requirements`);

  await requirementsRegion(page).getByRole("combobox", { name: /^Risk class/ }).click();
  await expect(page.getByRole("option")).toHaveCount(5);
  await expect(page.getByRole("option", { name: "Important class I, Important class II", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Important class I", exact: true }).click();
  await expect(page).toHaveURL(/riskClass=important_class_i(&|$)/);
  await expect(count).toHaveText(`7 of ${cra.noControl} requirements`);
  await expect(page.getByRole("treeitem", { name: /^ART-7\(1\) / })).toBeVisible();

  await chooseFacet(page, "Risk class", "Important class II");
  await expect(count).toHaveText(`6 of ${cra.noControl} requirements`);

  await chooseFacet(page, "Risk class", "Critical");
  await expect(count).toHaveText(`5 of ${cra.noControl} requirements`);
});
