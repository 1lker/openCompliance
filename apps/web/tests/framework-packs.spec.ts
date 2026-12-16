import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { packAttributions } from "../src/framework-packs/packAttributions";
import { formatDate } from "../src/ui/format";
import { NO_AUTOMATED_TEST } from "../src/connector-coverage/counting";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import {
  activeFramework, availableFrameworks, expectFrameworkCounts, previewFramework,
} from "./support/frameworkCatalogue";
import { expectChangedAsksFirst, expectUntouchedClosesAtOnce } from "./support/discard";
import { closeOverflowFilters, openOverflowFilters, revealFilterCombobox } from "./support/filterBar";
import { mockReadiness, TODAY_READING, type FrameworkReadiness } from "./support/readiness";
import { refusedSave } from "./support/refusedSave";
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
const pci: Pack = { ...iso, framework: "pci-dss", edition: "4.0.1", name: "PCI DSS", requirementCount: 33 };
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
  return [{ ...iso, active: isoActive }, { ...pci }, { ...gdpr }, custom];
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
  await previewFramework(page, "Security", iso.name);
  await page.getByRole("dialog", { name: "ISO/IEC 27001", exact: true }).getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await expect(confirm).toBeVisible();
  expect(state.writes).toHaveLength(0);
  await confirm.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  const viewLink = notifications(page).getByRole("link", { name: "View" });
  await expect(viewLink).toBeVisible();
  await viewLink.click();
  await expect(page).toHaveURL(/pack=shipped%2Fiso-iec-27001%2F2022/);
  expect(state.writes[0]).toMatchObject({ workspaceId: operator.workspaceId, memberId: operator.memberId, active: true });
  await page.getByRole("navigation", { name: "ISO/IEC 27001 sections" }).getByRole("link", { name: "Requirements", exact: true }).click();

  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 1 })).toBeVisible();
  // The current tab names the list: no "Requirements" heading under the framework's h1, while the list stays a named
  // region with a named tree.
  await expect(page.getByRole("heading", { name: "Requirements", exact: true })).toHaveCount(0);
  await expect(requirementsRegion(page).getByRole("tree", { name: "Requirements", exact: true })).toBeVisible();
  await expect(page.getByText("Official identifiers", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Map control", exact: true })).toBeEnabled();
  await expect(page.getByRole("dialog", { name: "Map control", includeHidden: true })).toHaveCount(0);
  await expect(page.getByRole("tree", { name: "Requirements", exact: true }).getByText("No control").first()).toBeVisible();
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
  await page.getByRole("region", { name: "Unmapped citations" }).getByRole("button", { name: `Actions for ${control.title}` }).click();
  await page.getByRole("menuitem", { name: "Map to A.5.15", exact: true }).click();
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
  await expect(checks.getByRole("link", { name: control.title })).toHaveAttribute("href", /\/controls\/12(?:\?|$)/);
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
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness).toContainText("43%");
  await expect(readiness).toContainText("3 of 7");
  await expect.poll(() => reads.length).toBe(1);
  await mapFromDetail(page, control);
  await expect.poll(() => reads.length).toBe(2);
  await expect(readiness).toContainText("57%");
  await expect(readiness).toContainText("4 of 7");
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
  await expect(page.getByRole("heading", { name: "Framework not found", exact: true })).toBeVisible();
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
  await expect(page.getByRole("heading", { name: "Framework not found", exact: true })).toBeVisible();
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
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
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

  // /requirements 401 and 403 leave no tree and no metadata picker.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&baseline=low");
  await expect(page.getByRole("heading", { name: /^Sign in/i }).first()).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Baseline/ })).toHaveCount(0);

  reqStatus = 403;
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&baseline=low");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("tree")).toHaveCount(0);
  await expect(page.getByRole("combobox", { name: /^Baseline/ })).toHaveCount(0);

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
  await expect(readiness.getByText(/\b1 not applicable\b/)).toBeVisible();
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
  await expect(readiness).toContainText("100%");
  await expect(readiness).toContainText("2 of 2");
  await expect(readiness).toContainText("1 due soon");
  await expect(readiness.getByRole("link", { name: "Requirements not met" })).toHaveCount(0);
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toContainText("Met");

  // Scenario 4: percent === null shows No requirement applies with no "%" on framework page or frameworks register.
  activeReadiness = { ...isoReadiness(), figure: noneFigure };
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(readiness).toContainText("No requirement applies");
  expect(await page.getByRole("main").innerText()).not.toContain("%");
  await page.goto("/?view=frameworks");
  await expect(activeFramework(page, iso.name)).toContainText("No requirement applies");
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
  const inactiveUnmapped: Pack = { ...pci, active: false, mappedRequirementCount: 0, requirementCount: 33 };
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

  // RequirementConnectors collapses unconnected connector tests on A.8.5 into one summary line and reports manual-only on A.6.1.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.5");
  const automated = page.getByRole("region", { name: "Automated tests" });
  await expect(automated).toContainText("1 test available from 1 unconnected connector");
  await expect(automated.getByRole("link", { name: "View in Connector coverage" })).toHaveAttribute("href", "/connectors/coverage?connector=google_workspace");

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.6.1");
  await expect(page.getByRole("region", { name: "Automated tests" }).getByText(NO_AUTOMATED_TEST, { exact: false })).toBeVisible();

  // Custom framework lists Tests of mapped controls without an Automated tests section.
  await page.goto("/frameworks?pack=custom%2Fnorthwind-vendor-security%2F2026&requirement=NV-1");
  const listed = page.getByRole("region", { name: "Tests of mapped controls" }).getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed.getByRole("link", { name: control.title })).toHaveAttribute("href", `/controls/${control.id}?revision=1`);
  await expect(page.getByRole("region", { name: "Automated tests" })).toHaveCount(0);
  expect([...new Set(customReads)]).toEqual(["NV-1"]);

  // Each active framework's card names how many requirements have a control, or how many there are while none applies;
  // each framework to add says the same on its row; the peek of an active framework adds how many have none.
  await page.goto("/frameworks");
  const partialCard = activeFramework(page, activePartial.name);
  await expectFrameworkCounts(partialCard, { "Have a control": "4 of 10" });
  await expect(partialCard.getByRole("link", { name: "Map controls" })).toHaveAttribute("href", /state=no_control/);
  await expectFrameworkCounts(activeFramework(page, activeEmpty.name), { Requirements: "0" });
  await expect(page.getByRole("list", { name: "Active frameworks", exact: true }).getByRole("group")).toHaveCount(2);
  const available = availableFrameworks(page);
  await expect(available.getByRole("group", { name: "Security frameworks" })).toContainText(`${inactiveUnmapped.requirementCount} requirements`);
  await expect(available.getByRole("group", { name: "Privacy frameworks" })).toContainText("3 of 41 have a control");
  await expect(available.getByRole("button", { name: /^Add / })).toHaveCount(2);
  await partialCard.getByRole("link", { name: activePartial.name, exact: true }).click();
  const peek = page.getByRole("dialog", { name: activePartial.name, exact: true });
  await expect(peek).toContainText("4 of 10 have a control");
  await expect(peek).toContainText("6 of 10");
});

test("an active framework's row opens its peek on a click or Enter, with the day it was activated and the full page a click away", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/frameworks");
  const link = activeFramework(page, custom.name).getByRole("link", { name: custom.name, exact: true });
  await link.click();
  const peek = page.getByRole("dialog", { name: custom.name, exact: true });
  await expect(peek).toBeVisible();
  await expect(page).toHaveURL(/peek=pack%3Acustom%2Fnorthwind-vendor-security%2F2026/);
  await expect(peek.getByText("Active since")).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open full page" })).toHaveAttribute("href", /pack=custom%2Fnorthwind-vendor-security%2F2026/);
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  await expect(link).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full page" }).click();
  await expect(page).toHaveURL(/pack=custom%2Fnorthwind-vendor-security%2F2026/);
});

test("on a phone an active framework's row opens its page, and one that is not active still opens its preview", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/frameworks");
  await previewFramework(page, "Security", iso.name);
  await expect(page.getByRole("dialog", { name: iso.name, exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await activeFramework(page, custom.name).getByRole("link", { name: custom.name, exact: true }).click();
  await expect(page).toHaveURL(/[?&]pack=custom%2Fnorthwind-vendor-security%2F2026/);
});

test("the catalogue lists each framework once under its first category, and a search keeps its matches and persists on reload", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();
  const active = page.getByRole("region", { name: "Active", exact: true });
  const available = availableFrameworks(page);
  const adds = available.getByRole("button", { name: /^Add / });
  await expect(active.getByRole("link", { name: custom.name })).toBeVisible();
  await expect(adds).toHaveText(["Add", "Add", "Add"]);
  await expect(available.getByRole("group", { name: "Security frameworks" }).getByRole("button", { name: /^Add / }))
    .toHaveText(["Add", "Add"]);
  await expect(available.getByRole("group", { name: "Privacy frameworks" }).getByRole("link", { name: "GDPR" })).toBeVisible();

  await page.getByRole("textbox", { name: "Search frameworks" }).fill("gdpr");
  await expect(page.getByRole("status").filter({ hasText: "1 of 4 frameworks" })).toBeVisible();
  await expect(adds).toHaveCount(1);
  await expect(page).toHaveURL(/q=gdpr/);
  await page.reload();
  await expect(page.getByRole("textbox", { name: "Search frameworks" })).toHaveValue("gdpr");
  await expect(adds).toHaveCount(1);
  await page.getByRole("textbox", { name: "Search frameworks" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No frameworks match" })).toBeVisible();
  await expect(active.getByRole("link", { name: custom.name })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();

  // A workspace that answers 404 for the register shows it unavailable.
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
});

test("SOC 2 is one framework: Security is always in scope, other categories are added and removed inside it, and its figure sums them", { tag: "@tablet" }, async ({ page }) => {
  await mockSession(page);
  const security: Pack = { ...iso, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security (Common Criteria)", requirementCount: 33 };
  const availability: Pack = { ...security, framework: "aicpa-soc2-availability", name: "SOC 2 Availability", requirementCount: 3 };
  const privacy: Pack = { ...security, framework: "aicpa-soc2-privacy", name: "SOC 2 Privacy", requirementCount: 26 };
  const list = [security, availability, privacy, gdpr];
  const writes: string[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs: list, nextBefore: null } }));
  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-[a-z-]+\/2017\/activation$/, (route) => {
    const framework = new URL(route.request().url()).pathname.split("/")[4];
    const { active } = route.request().postDataJSON() as { active: boolean };
    writes.push(`${framework}:${active}`);
    const index = list.findIndex((pack) => pack.framework === framework);
    const figure = framework === "aicpa-soc2-security"
      ? { met: 3, applicable: 33, percent: 9, dueSoon: 0, notMet: 30, notApplicable: 0 }
      : { met: 1, applicable: 3, percent: 33, dueSoon: 0, notMet: 2, notApplicable: 0 };
    list[index] = { ...(list[index] as Pack), active, readiness: active ? figure : null,
      activation: active ? { active, recordedByMemberId: operator.memberId, recordedAt } : null };
    return route.fulfill({ json: { access: operator, pack: list[index] } });
  });
  await page.goto("/?view=frameworks");

  // The catalogue lists SOC 2 once, not one entry per category.
  const available = availableFrameworks(page);
  await expect(available.getByRole("button", { name: "Add SOC 2" })).toHaveCount(1);
  await expect(available.getByRole("link", { name: /SOC 2 (Availability|Privacy|Security)/ })).toHaveCount(0);
  await available.getByRole("button", { name: "Add SOC 2" }).click();
  const dialog = page.getByRole("dialog", { name: "Activate SOC 2?" });
  await expect(dialog.getByRole("checkbox", { name: "Security" })).toBeChecked();
  await expect(dialog.getByRole("checkbox", { name: "Security" })).toBeDisabled();
  await dialog.getByRole("checkbox", { name: "Availability" }).check();
  await dialog.getByRole("button", { name: "Activate SOC 2" }).click();
  await expect(dialog).toHaveCount(0);
  expect(writes).toEqual(["aicpa-soc2-security:true", "aicpa-soc2-availability:true"]);

  // One active entry with one figure summed over its categories, and Privacy offered inside it.
  const card = activeFramework(page, "SOC 2");
  await expect(card).toContainText("11%");
  await expect(card).toContainText("4 of 36");
  await expect(card.getByRole("link", { name: "Availability" })).toBeVisible();
  // The rows fit the list at every width: nothing scrolls sideways.
  const rows = page.getByRole("list", { name: "Active frameworks" });
  expect(await rows.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeLessThanOrEqual(0);
  await expect(available.getByRole("button", { name: "Add SOC 2" })).toHaveCount(0);
  await card.getByRole("button", { name: "Add Privacy to SOC 2" }).click();
  await page.getByRole("alertdialog", { name: "Activate SOC 2 · Privacy?" }).getByRole("button", { name: "Activate SOC 2 · Privacy" }).click();
  await expect.poll(() => writes.at(-1)).toBe("aicpa-soc2-privacy:true");

  // Removing a category leaves SOC 2 active; deactivating SOC 2 deactivates every category.
  await card.getByRole("button", { name: "Actions for SOC 2" }).click();
  await page.getByRole("menuitem", { name: "Remove Availability" }).click();
  await page.getByRole("alertdialog", { name: "Deactivate SOC 2 · Availability?" }).getByRole("button", { name: "Deactivate framework" }).click();
  await expect.poll(() => writes.at(-1)).toBe("aicpa-soc2-availability:false");
  await card.getByRole("button", { name: "Actions for SOC 2" }).click();
  await page.getByRole("menuitem", { name: "Deactivate SOC 2" }).click();
  await page.getByRole("alertdialog", { name: "Deactivate SOC 2?" }).getByRole("button", { name: "Deactivate framework" }).click();
  await expect(activeFramework(page, "SOC 2")).toHaveCount(0);
  expect(writes.slice(-2).sort()).toEqual(["aicpa-soc2-privacy:false", "aicpa-soc2-security:false"]);
});

test("a SOC 2 with only a category on opens that category, offers Security, and the catalogue finds SOC 2 by its criteria and edition", async ({ page }) => {
  await mockSession(page);
  const security: Pack = { ...iso, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security (Common Criteria)", requirementCount: 33 };
  const privacy: Pack = {
    ...security, framework: "aicpa-soc2-privacy", name: "SOC 2 Privacy", requirementCount: 26, active: true,
    activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs: [security, privacy, gdpr], nextBefore: null } }));
  await page.goto("/?view=frameworks");
  const card = activeFramework(page, "SOC 2");
  await expect(card.getByRole("link", { name: "SOC 2", exact: true })).toHaveAttribute("href", /aicpa-soc2-privacy/);
  await expect(card.getByRole("button", { name: "Add Security to SOC 2" })).toBeVisible();

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs: [security, { ...privacy, active: false, activation: null }, gdpr], nextBefore: null } }));
  await page.goto("/?view=frameworks");
  const search = page.getByRole("textbox", { name: "Search frameworks" });
  for (const term of ["Common Criteria", "2017"]) {
    await search.fill(term);
    await expect(availableFrameworks(page).getByRole("button", { name: "Add SOC 2" })).toBeVisible();
  }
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

test("a requirement shows the levels its source gives it, and a section, a requirement without any or a malformed one shows none", async ({ page }) => {
  for (const { pack, details, label, value } of levelCases) {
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
  }

  // A level of another shape, or an empty one, shows no levels line, and the requirement still opens.
  const openMismatched = await mockLevelledPack(page, levelledGuide, { criticalityLevel: 1, maturityLevels: "ML1" });
  await openMismatched("R-1");
  await expect(page.getByRole("heading", { name: /R-1 A levelled requirement/ })).toBeVisible();
  await expect(page.getByLabel("Requirement levels")).toHaveCount(0);

  const openBlank = await mockLevelledPack(page, levelledEssentialEight, { criticalityLevel: " , ", maturityLevels: ["", 3] });
  await openBlank("R-1");
  await expect(page.getByRole("heading", { name: /R-1 A levelled requirement/ })).toBeVisible();
  await expect(page.getByLabel("Requirement levels")).toHaveCount(0);
});

const shippedPacksDir = join(fileURLToPath(new URL("..", import.meta.url)), "../api/framework-packs");

type ShippedPack = { framework: string };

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
  // An answer with no tests of the mapped control shows no section. Opening the drawer again takes several
  // rounds through the page, so the empty answer has been drawn by then.
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const reopened = page.getByRole("dialog", { name: "Map control" });
  await expect(reopened).toBeVisible();
  await expect(ofControls).toHaveCount(0);
  await reopened.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(reopened).toHaveCount(0);

  await mapFromDetail(page, inventory);
  const listed = ofControls.getByRole("listitem").filter({ hasText: codeScanning.title });
  await expect(listed.getByRole("link", { name: "GitHub" })).toHaveAttribute("href", "/connectors/coverage?connector=github");
  await expect(listed.getByRole("link", { name: control.title })).toHaveAttribute("href", `/controls/${control.id}?revision=1`);
  await expect(listed.getByRole("link", { name: inventory.title })).toHaveAttribute("href", `/controls/${inventory.id}?revision=1`);
  await expect(automated.getByText(codeScanning.title, { exact: false })).toHaveCount(0);
  expect([...new Set(reads)]).toEqual(["A.5.15"]);

  await listed.getByRole("link", { name: control.title }).click();
  const controlPeek = page.getByRole("dialog", { name: control.title, exact: true });
  await expect(controlPeek).toBeVisible();
  await controlPeek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
});

test("a requirement lists what the publishers' crosswalks link it to in other frameworks, for information only", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  await mockConnectorCoverage(page);
  const reads: string[] = [];
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements/*/crosswalks", (route) => {
    const identifier = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-2) ?? "");
    reads.push(identifier);
    if (identifier !== "A.5.15") return route.fulfill({ json: { access: operator, linked: [], sources: [] } });
    return route.fulfill({ json: { access: operator, sources: [
      { publisher: "NIST", title: "SP 800-53 Rev. 5 to ISO/IEC 27001:2022 mapping", sourceUrl: "https://csrc.nist.gov/example",
        licence: "U.S. Government work.", note: "Not a statement of equivalence." },
      { publisher: "ENISA", title: "NIS2 mapping table", sourceUrl: "https://www.enisa.europa.eu/example",
        licence: "© ENISA.", note: "Advisory." },
    ], linked: [
      // An inactive framework the API lists first still comes after the active ones.
      { framework: "eu-nis2", edition: "2022-2555-2024-2690", name: "NIS2", identifier: "CIR-11.1", title: "Access control policy",
        active: false, controls: [], sources: [1] },
      { framework: "nist-sp-800-53", edition: "r5-5.2.0", name: "NIST SP 800-53 Rev. 5", identifier: "AC-2", title: "Account Management",
        active: true, controls: [{ controlId: inventory.id, title: inventory.title }], sources: [0] },
      { framework: "nist-sp-800-53", edition: "r5-5.2.0", name: "NIST SP 800-53 Rev. 5", identifier: "AC-3", title: "Access Enforcement",
        active: true, controls: [], sources: [0] },
    ] } });
  });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  const region = page.getByRole("region", { name: "Linked in other frameworks" });
  await expect(region).toBeVisible();
  await expect(region).toContainText("never counts as met");
  const rows = region.getByRole("list", { name: "Linked requirements" }).getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).getByRole("link", { name: "AC-2 Account Management" }))
    .toHaveAttribute("href", /pack=shipped%2Fnist-sp-800-53%2Fr5-5\.2\.0&requirement=AC-2/);
  await expect(rows.nth(0).getByRole("link", { name: inventory.title })).toHaveAttribute("href", `/controls/${inventory.id}`);
  await expect(rows.nth(0)).toContainText("No control mapped");
  await expect(rows.nth(1)).toContainText("Not active in this workspace");
  // The inactive framework's requirements stay folded and are not links.
  await expect(rows.nth(1).getByText("CIR-11.1 Access control policy")).toBeHidden();
  await rows.nth(1).getByRole("button", { name: "Show 1 requirement" }).click();
  await expect(rows.nth(1).getByText("CIR-11.1 Access control policy")).toBeVisible();
  await expect(rows.nth(1).getByRole("link")).toHaveCount(0);
  await expect(region.getByRole("link", { name: "Source: NIS2 mapping table" })).toHaveAttribute("href", "https://www.enisa.europa.eu/example");
  await expect(region).toContainText("ENISA, NIS2 mapping table. Advisory. © ENISA.");
  // The link never maps a control here.
  await expect(page.getByRole("region", { name: "Mapped controls" }).getByText("No control mapped")).toBeVisible();

  // A requirement no crosswalk names shows no section.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.16");
  await expect(page.getByRole("heading", { name: /A\.5\.16/ })).toBeVisible();
  await expect.poll(() => reads.includes("A.5.16")).toBe(true);
  await expect(region).toHaveCount(0);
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

test("tests of mapped controls answered 404 or 409 hand the framework back to the page, which reads it again", async ({ page }) => {
  for (const status of [404, 409] as const) {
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
      await expect(page.getByRole("heading", { name: "Framework not found" })).toBeVisible();
    } else {
      // The page keeps the requirements it loaded and offers to read them again.
      await expect(page.getByRole("main").getByRole("button", { name: "Retry" })).toHaveCount(1);
      await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toBeVisible();
    }
  }
});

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

  await chooseRequirementStatus(page, "No control");
  await expect(page.getByRole("treeitem", { name: /AC-2\(1\)/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /AT-2/ })).toBeVisible();
  await expect(count).toHaveText("2 of 3 requirements");

  await chooseRequirementStatus(page, "Mapped");
  await expect(page.getByRole("treeitem", { name: /AC-2\(1\)/ })).toHaveCount(0);
  await expect(count).toHaveText("1 of 3 requirements");

  await chooseRequirementStatus(page, null);
  await page.getByRole("textbox", { name: "Search requirements" }).fill("Automated");
  await expect(page.getByRole("treeitem", { name: /AT-2/ })).toHaveCount(0);
  await expect(count).toHaveText("1 of 3 requirements");
});

test("a custom pack's longest requirement code wraps instead of running off the screen", { tag: "@narrow" }, async ({ page }) => {
  const code = "NORTHWIND_VENDOR_SECURITY_PRIVILEGED_ACCESS_REVIEW_QUARTERLY_001";
  const longCodes: Gaps = {
    access: operator,
    pack: { ...custom, requirementCount: 1, mappedRequirementCount: 0 },
    counts: { noControl: 1, mapped: 0 },
    requirements: [
      requirement("NW", "Vendor security", null, "section"),
      requirement(code, "Quarterly privileged access review", "NW", "no_control"),
    ],
    unmappedCitations: [],
  };
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [longCodes.pack], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/requirements", (route) => route.fulfill({ json: longCodes }));
  await page.goto(`/frameworks?pack=custom%2Fnorthwind-vendor-security%2F2026&requirement=${code}`);

  const heading = page.getByRole("heading", { level: 2, name: new RegExp(`^${code}`) });
  await expect(heading).toBeVisible();
  const right = await heading.getByText(code, { exact: true }).evaluate((element) => element.getBoundingClientRect().right);
  expect(right).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a refused pack file names each problem by line, requirement, policy and field, and imports nothing", async ({ page }) => {
  await mockSession(page);
  const imports: string[] = [];
  const previews: unknown[] = [];
  let problems: unknown[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => {
    previews.push(route.request().postDataJSON());
    return route.fulfill({ json: {
      access: operator, problems, framework: null, edition: null, name: null, requirements: [], unchanged: false,
    } });
  });
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().url());
    return route.fulfill({ status: 500, json: { error: "unexpected" } });
  });
  const openImport = async () => {
    await page.goto("/frameworks");
    await page.getByRole("button", { name: "Import custom pack" }).click();
    return page.getByRole("dialog", { name: "Import custom pack" });
  };

  // A malformed CSV row is named by its line.
  problems = [{ code: "malformed_row", line: 3, identifier: null }];
  const csv = await openImport();
  await csv.locator('input[type="file"]').setInputFiles({
    name: "ops.csv", mimeType: "text/csv", buffer: Buffer.from("identifier,title,parent\nR1,Root,\nR2,\"broken,R1\n"),
  });
  await csv.getByRole("textbox", { name: /^Framework identifier/ }).fill("northwind-vendor-security");
  await csv.getByRole("textbox", { name: /^Framework name/ }).fill("Northwind vendor security standard");
  await csv.getByRole("textbox", { name: /^Edition/ }).fill("2026");
  await csv.getByRole("textbox", { name: /^Source note/ }).fill("Written by Northwind security");
  await csv.getByRole("textbox", { name: /^Licence note/ }).fill("Internal use at Northwind");
  await csv.getByRole("button", { name: "Check file" }).click();
  await expect(csv.getByText("Line 3")).toBeVisible();
  await expect(csv.getByRole("button", { name: "Import and activate" })).toHaveCount(0);

  // A refused JSON file names each problem's requirement and field.
  problems = [
    { code: "unknown_field", line: null, identifier: null, field: "baselineSummary" },
    { code: "unknown_field", line: 2, identifier: "AC-2", field: "note" },
    { code: "invalid_title", line: 3, identifier: "AC-2(1)", field: "title" },
  ];
  const json = await openImport();
  await json.getByRole("radio", { name: "Pack file (JSON)" }).check();
  const file = JSON.stringify({ formatVersion: 2, framework: "nist-sp-800-53", requirements: [] });
  await json.locator('input[type="file"]').setInputFiles({
    name: "nist-sp-800-53.json", mimeType: "application/json", buffer: Buffer.from(file),
  });
  await json.getByRole("button", { name: "Check file" }).click();
  const listed = json.getByRole("list", { name: "Problems" }).getByRole("listitem");
  await expect(listed).toHaveCount(3);
  await expect(listed.nth(0)).toContainText("baselineSummary");
  await expect(listed.nth(1)).toContainText("AC-2");
  await expect(listed.nth(1)).toContainText("note");
  await expect(listed.nth(2)).toContainText("AC-2(1)");
  await expect(listed.nth(2)).toContainText("title");
  expect(previews[1]).toMatchObject({ format: "json", content: file });
  await expect(json.getByRole("button", { name: "Import and activate" })).toHaveCount(0);

  // A required policy problem reads as a policy, a requirement problem as a requirement.
  problems = [
    { code: "duplicate_field", line: 1, identifier: "data-protection-policy", field: "requiredPolicies.need" },
    { code: "unknown_policy_need", line: 2, identifier: "access-control-policy", field: "requiredPolicies.need" },
    { code: "invalid_field", line: 3, identifier: null, field: "requiredPolicies" },
    { code: "duplicate_field", line: 2, identifier: "ART-5", field: "title" },
    { code: "duplicate_field", line: null, identifier: null, field: "name" },
  ];
  const policies = await openImport();
  await policies.getByRole("radio", { name: "Pack file (JSON)" }).check();
  await policies.locator('input[type="file"]').setInputFiles({
    name: "eu-gdpr.json", mimeType: "application/json",
    buffer: Buffer.from('{"formatVersion":2,"framework":"eu-gdpr","requiredPolicies":[{"policy":"data-protection-policy","need":"required","need":"required_when_proportionate"}],"requirements":[]}'),
  });
  await policies.getByRole("button", { name: "Check file" }).click();
  const refused = policies.getByRole("list", { name: "Problems" }).getByRole("listitem");
  await expect(refused).toHaveCount(5);
  await expect(refused.nth(0)).toContainText("Policy 1");
  await expect(refused.nth(0)).toContainText("data-protection-policy");
  await expect(refused.nth(0)).toContainText("requiredPolicies.need");
  await expect(refused.nth(0)).not.toContainText("Requirement 1");
  await expect(refused.nth(1)).toContainText("Policy 2");
  await expect(refused.nth(1)).toContainText("access-control-policy");
  await expect(refused.nth(1)).not.toContainText("Requirement 2");
  await expect(refused.nth(2)).toContainText("Policy 3");
  await expect(refused.nth(2)).toContainText("requiredPolicies");
  await expect(refused.nth(2)).not.toContainText("Requirement 3");
  await expect(refused.nth(3)).toContainText("Requirement 2");
  await expect(refused.nth(3)).toContainText("ART-5");
  await expect(refused.nth(3)).toContainText("title");
  await expect(refused.nth(3)).not.toContainText("Policy 2");
  await expect(refused.nth(4)).toContainText("name");
  await expect(refused.nth(4)).not.toContainText("Requirement");
  await expect(refused.nth(4)).not.toContainText("Policy");
  await expect(policies.getByRole("button", { name: "Import and activate" })).toHaveCount(0);
  expect(imports).toEqual([]);
});

test("a publisher's own file is sent unchanged as base64, a refusal names the part, and a readable file imports as a custom pack", { tag: ["@matrix"] }, async ({ page }) => {
  await mockSession(page);
  const previews: Record<string, unknown>[] = [];
  const imports: Record<string, unknown>[] = [];
  let problems: unknown[] = [{ code: "unreadable_publisher_file", line: null, identifier: null, field: "version_and_license.yml" }];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(false), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/imports/preview", (route) => {
    previews.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ json: problems.length > 0
      ? { access: operator, problems, framework: null, edition: null, name: null, requirements: [], unchanged: false }
      : {
        access: operator, problems: [], framework: "vda-isa", edition: "2027.1-en", name: "VDA ISA", unchanged: false,
        requirements: [{ identifier: "1", title: "Example chapter", parent: null }, { identifier: "1.1.1", title: "Example control", parent: "1" }],
      } });
  });
  await page.route("**/api/framework-packs/imports", (route) => {
    imports.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: { access: operator, pack: { ...custom, framework: "vda-isa", edition: "2027.1-en", name: "VDA ISA" } } });
  });
  await page.goto("/frameworks");
  await expect(page.getByRole("region", { name: "All frameworks", exact: true })).toBeVisible();
  const open = page.getByRole("button", { name: "Import custom pack", exact: true });
  if (await open.isVisible()) {
    await open.click();
  } else {
    await page.getByRole("button", { name: "More framework actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Import custom pack", exact: true }).click();
  }
  const drawer = page.getByRole("dialog", { name: "Import custom pack" });

  // A C5 archive goes as base64 bytes, and a part the API cannot read is named.
  await drawer.getByRole("radio", { name: "BSI C5 archive" }).check();
  await expect(drawer.getByText(/C5_machine_readable\.zip/)).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /^Framework identifier/ })).toHaveCount(0);
  const archive = Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0xff, 0x10]);
  await drawer.locator('input[type="file"]').setInputFiles({ name: "C5_machine_readable.zip", mimeType: "application/zip", buffer: archive });
  await drawer.getByRole("button", { name: "Check file" }).click();
  const listed = drawer.getByRole("list", { name: "Problems" }).getByRole("listitem");
  await expect(listed).toHaveCount(1);
  await expect(listed.first()).toContainText("not the publisher's file");
  await expect(listed.first()).toContainText("Part version_and_license.yml");
  expect(previews[0]).toMatchObject({ format: "publisher", publisher: "bsi_c5", content: archive.toString("base64") });

  const iso = drawer.getByRole("radio", { name: "ISO/IEC 42001 EPUB" });
  await iso.check();
  await expect(iso).toBeChecked();
  await expect.poll(() => drawer.evaluate((node) => node.scrollWidth - node.clientWidth)).toBeLessThanOrEqual(1);
  await expect(drawer.getByText(/licensed English ISO/)).toBeVisible();
  const epub = Buffer.from([0x50, 0x4b, 0x00, 0xff]);
  const input = drawer.locator('input[type="file"]');
  await expect(input).toHaveAttribute("accept", /\.epub/);
  await input.setInputFiles({ name: "sample.epub", mimeType: "application/epub+zip", buffer: epub });
  problems = [{ code: "unreadable_publisher_file", line: null, identifier: null, field: "EPUB container" }];
  await drawer.getByRole("button", { name: "Check file" }).click();
  await expect(listed.first()).toContainText("Part EPUB container");
  expect(previews[1]).toMatchObject({ format: "publisher", publisher: "iso_iec_42001", content: epub.toString("base64") });

  // A readable ISA workbook previews and imports as is.
  problems = [];
  await drawer.getByRole("radio", { name: "VDA ISA workbook" }).check();
  const workbook = Buffer.from("PK workbook bytes");
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "isa2027-en.xlsx", mimeType: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", buffer: workbook,
  });
  await drawer.getByRole("button", { name: "Check file" }).click();
  await expect(drawer.getByText("2 requirements ready to import as VDA ISA (2027.1-en).")).toBeVisible();
  await drawer.getByRole("button", { name: "Import and activate" }).click();
  await expect.poll(() => imports.length).toBe(1);
  expect(imports[0]).toMatchObject({ format: "publisher", publisher: "vda_isa", content: workbook.toString("base64") });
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

function toastCount(page: Page) {
  return notifications(page).getByRole("button", { name: "Dismiss notification" });
}

test("a failed activation stays in the confirmation, Try again sends the same request after a 409 or 500, and a 401 or 403 closes it", async ({ page }) => {
  await mockSession(page);
  const writes: { requestId?: string; active?: boolean }[] = [];
  const answers = [409, 500];
  let refuse: number | null = null;
  const errors: Record<number, string> = { 401: "sign_in_required", 403: "role_not_allowed", 409: "conflict", 500: "unexpected" };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    writes.push(route.request().postDataJSON() as { requestId?: string; active?: boolean });
    const status = refuse ?? answers.shift();
    if (status) return route.fulfill({ status, json: { error: errors[status] } });
    return route.fulfill({ json: { access: operator, pack: { ...iso, active: true } } });
  });
  await page.goto("/?view=frameworks");
  await previewFramework(page, "Security", iso.name);
  await page.getByRole("dialog", { name: "ISO/IEC 27001", exact: true }).getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" });
  await confirm.getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  await expect(confirm).toContainText("Could not activate ISO/IEC 27001. Nothing was changed.");
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect.poll(() => writes.length).toBe(2);
  await expect(confirm).toContainText("Could not activate ISO/IEC 27001. Nothing was changed.");
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect.poll(() => writes.length).toBe(3);
  expect(writes[0]?.requestId).toBeTruthy();
  expect(writes[1]?.requestId).toBe(writes[0]?.requestId);
  expect(writes[2]).toEqual(writes[0]);
  await expect(confirm).toBeHidden();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  await expect(toastCount(page)).toHaveCount(1);

  // A 403 closes the confirmation and hands the refusal to the workspace; a 401 closes it and asks to sign in.
  for (const [status, heading] of [[403, /^View unavailable$/], [401, /^Sign in/i]] as const) {
    refuse = status;
    await page.goto("/?view=frameworks");
    await previewFramework(page, "Security", iso.name);
    await page.getByRole("dialog", { name: "ISO/IEC 27001", exact: true }).getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
    await page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" }).getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
    await expect(page.getByRole("alertdialog")).toHaveCount(0);
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
  }
});

test("an activation or deactivation answered 404 closes its confirmation and marks the workspace's data stale", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, { ...custom, active: true }], nextBefore: null },
  }));
  const writes: string[] = [];
  await page.route(/\/api\/framework-packs\/(shipped|custom)\/[^/]+\/[^/]+\/activation$/, (route) => {
    writes.push(route.request().url());
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/?view=frameworks");
  const region = page.getByRole("region", { name: "All frameworks" });

  await previewFramework(page, "Security", iso.name);
  await page.getByRole("dialog", { name: "ISO/IEC 27001", exact: true }).getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
  const refresh = page.getByRole("region", { name: "Workspace refresh status" });
  await expect(refresh).toHaveCount(0);
  await page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" })
    .getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  await expect.poll(() => writes.length).toBe(1);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(refresh).toContainText("Workspace data could not be refreshed");

  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  await page.getByRole("alertdialog", { name: `Deactivate ${custom.name}?` })
    .getByRole("button", { name: "Deactivate framework" }).click();
  await expect.poll(() => writes.length).toBe(2);
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect(refresh).toContainText("Workspace data could not be refreshed");
});

test("opening a form closes a lasting error toast", async ({ page }) => {
  await mockSession(page);
  await failUndoReactivation(page);
  await page.goto("/?view=frameworks");
  await deactivatePack(page, custom.name);
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(toastCount(page)).toHaveCount(1);
  await page.getByRole("button", { name: "Import custom pack" }).click();
  await expect(page.getByRole("dialog", { name: "Import custom pack" })).toBeVisible();
  await expect(toastCount(page)).toHaveCount(0);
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
  await page.getByRole("dialog", { name: iso.name }).getByRole("link", { name: "Open full page" }).click();
  await expect(page).toHaveURL(/[?&]pack=shipped/);
  await expect(toastCount(page)).toHaveCount(0);
});

test("Deactivate sits behind a confirmation, a failed deactivation stays in it and Try again sends the same request, and Undo keeps the person on the frameworks list", async ({ page }) => {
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

  // Deactivate is not a row button; it sits in the row menu behind a confirmation that writes nothing until confirmed.
  const region = page.getByRole("region", { name: "All frameworks" });
  await expect(region.getByRole("button", { name: /Deactivate/ })).toHaveCount(0);
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Deactivate ${custom.name}?` });
  await expect(confirm).toBeVisible();
  expect(writes).toHaveLength(0);
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(0);

  // A failed deactivation stays in the confirmation with Try again, which sends the same request.
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  await confirm.getByRole("button", { name: "Deactivate framework" }).click();
  await expect(confirm.getByRole("button", { name: "Try again" })).toBeVisible();
  await confirm.getByRole("button", { name: "Try again" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  await expect(activeFramework(page, custom.name)).toHaveCount(0);
  await expect(region.getByRole("link", { name: custom.name, exact: true })).toBeVisible();

  // Undo activates it again in place and the person stays on the list.
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect.poll(() => active).toBe(true);
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await expect(page.getByRole("menuitem", { name: "Deactivate", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();

  // Deactivating it again after the Undo is a new change, not a retry: it goes out under a new request ID.
  await region.getByRole("button", { name: `Actions for ${custom.name}` }).click();
  await page.getByRole("menuitem", { name: "Deactivate", exact: true }).click();
  await confirm.getByRole("button", { name: "Deactivate framework" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(4);
  const [first, , undo, again] = writes as { requestId: string; active: boolean }[];
  expect(again?.active).toBe(false);
  expect(undo?.requestId).not.toBe(first?.requestId);
  expect(again?.requestId).toBeTruthy();
  expect(again?.requestId).not.toBe(first?.requestId);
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
  const examination: AuditPeriod = { engagementId: "42", title: "SOC 2 Type 2 examination", startsOn: dayFromNow(-372), lastDay: dayFromNow(-5) };
  const surveillance: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const quarters = [
    { start: dayFromNow(-370), end: dayFromNow(-280), state: "covered" },
    { start: dayFromNow(-279), end: dayFromNow(-190), state: "gap" },
    { start: dayFromNow(-189), end: dayFromNow(-100), state: "covered" },
    { start: dayFromNow(-99), end: dayFromNow(-10), state: "covered" },
    { start: dayFromNow(-9), end: dayFromNow(80), state: "open" },
  ] satisfies ControlPeriods["periods"];
  const available = [examination, surveillance];
  const reads = await openIsoWithPeriods(page, available,
    (period) => (period.startsOn ? [{ controlId: control.id, title: control.title, periods: quarters }] : []));
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  await expect(readiness.locator(`time[datetime="${recordedAt}"]`)).toBeVisible();
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);

  // An operating period is read as of its last day, labelled with that date, and shows each control's schedule periods.
  await choosePeriod(page, /^SOC 2 Type 2 examination/);
  await expect(page).toHaveURL(/period=42/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 0 of 3", exact: true })).toBeVisible();
  await expect(readiness).toContainText("0 of 2");
  await expect(readiness.locator(`time[datetime="${examination.lastDay}"]`)).toBeVisible();
  await expect(readiness.locator(`time[datetime="${recordedAt}"]`)).toHaveCount(0);
  expect(reads).toContain("42");
  const periods = page.getByRole("region", { name: "Evidence by period" });
  const row = periods.getByRole("row").filter({ has: page.getByRole("link", { name: control.title }) });
  const quarter = (start: string) => row.getByRole("listitem").filter({ has: page.locator(`time[datetime="${start}"]`) });
  await expect(row.getByRole("listitem")).toHaveCount(quarters.length);
  await expect(quarter(quarters[1]!.start).getByText("Not covered", { exact: true })).toBeVisible();
  await expect(quarter(quarters[0]!.start).getByText("Covered", { exact: true })).toBeVisible();
  await expect(quarter(quarters[4]!.start).getByText("Not covered", { exact: true })).toHaveCount(0);
  await expect(quarter(quarters[4]!.start).getByText("Not covered yet", { exact: true })).toBeVisible();
  await expect(periods.locator(`time[datetime="${examination.startsOn}"]`)).toBeVisible();
  await expect(periods.locator(`time[datetime="${examination.lastDay}"]`)).toBeVisible();

  // A point-in-time period is labelled the same way and has no evidence by period.
  await choosePeriod(page, /^ISO surveillance audit/);
  await expect(page).toHaveURL(/period=41/);
  await expect(readiness.locator(`time[datetime="${surveillance.lastDay}"]`)).toBeVisible();
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);

  // What the period's figure is missing is read as of the same day.
  await readiness.getByRole("link", { name: "Checks passing: 0 of 3", exact: true }).click();
  await expect(page).toHaveURL(/missing=checks/);
  await expect(page).toHaveURL(/period=41/);
  await expect(page.getByRole("region", { name: "Requirements not met" })).toHaveCount(0);
  await readiness.getByRole("link", { name: /^Requirements not met/ }).click();
  await expect(page.getByRole("region", { name: "Requirements not met" }).getByRole("link", { name: /A\.5\.9/ })).toBeVisible();

  // Revoking the engagement before returning to its cached period withdraws the figure, missing list and period choice.
  available.length = 0;
  await choosePeriod(page, "Today");
  await expect(page).not.toHaveURL(/period=/);
  await expect(readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true })).toBeVisible();
  await expect(readiness.locator(`time[datetime="${surveillance.lastDay}"]`)).toHaveCount(0);

  await page.goBack();
  await expect(page).toHaveURL(/period=41/);
  await expect(readiness.getByRole("button", { name: "Show today's readiness" })).toBeVisible();
  await expect(readiness).not.toContainText("0 of 2");
  await expect(readiness.locator(`time[datetime="${surveillance.lastDay}"]`)).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Evidence by period" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Requirements not met" })).toHaveCount(0);
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);
});

test("a period that is no closed audit period keeps the page and offers today's readiness, and a requirement opened from a closed period's missing list is read today", async ({ page }) => {
  const surveillance: AuditPeriod = { engagementId: "41", title: "ISO surveillance audit", startsOn: null, lastDay: dayFromNow(-10) };
  const available: AuditPeriod[] = [];
  const reads = await openIsoWithPeriods(page, available);
  const readiness = page.getByRole("region", { name: "Readiness", exact: true });
  const todayFigure = readiness.getByRole("link", { name: "Checks passing: 2 of 3", exact: true });
  const showToday = readiness.getByRole("button", { name: "Show today's readiness" });

  // A framework with no closed audit period offers no period to read.
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await expect(todayFigure).toBeVisible();
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);

  // A period that is not one of its closed audit periods is never silently replaced by today's figure.
  reads.length = 0;
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=99");
  await expect(showToday).toBeVisible();
  await expect(page.getByRole("tree")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Framework not found" })).toHaveCount(0);
  expect(reads).toContain("99");
  expect(reads).not.toContain(null);
  await showToday.click();
  await expect(page).not.toHaveURL(/period=/);
  await expect(todayFigure).toBeVisible();

  // A period named today is not taken for today's figure either.
  available.push(surveillance);
  reads.length = 0;
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=today");
  await expect(showToday).toBeVisible();
  await expect(readiness.getByRole("combobox", { name: "Audit period" })).toHaveCount(0);
  expect(reads).toContain("today");
  expect(reads).not.toContain(null);

  // A requirement opened from a closed period's missing list is read today, and the tree says it is judged today.
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&period=41");
  await expect(page.getByRole("region", { name: "Requirements", exact: true }).locator(`time[datetime="${surveillance.lastDay}"]`)).toBeVisible();
  await readiness.getByRole("link", { name: /^Requirements not met/ }).click();
  await page.getByRole("region", { name: "Requirements not met" }).getByRole("link", { name: /A\.5\.9/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.9/);
  await expect(page).not.toHaveURL(/period=/);
  await expect(todayFigure).toBeVisible();
  expect(reads.at(-1)).toBeNull();
});

test("gap view filter and search persist in the URL across reload and clear a filtered-out requirement", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

  await chooseRequirementStatus(page, "No control");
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
  await expect(page.getByRole("combobox", { name: /^Requirement status/ })).toContainText("No control");
  await expect(page.getByRole("textbox", { name: "Search requirements" })).toHaveValue("Identity");
  await expect(page.getByRole("treeitem", { name: /A\.5\.16/ })).toBeVisible();
  await expect(page.getByRole("treeitem", { name: /A\.5\.15/ })).toHaveCount(0);

  // Opening a matching requirement and then changing the filter drops the stale requirement from the URL and page.
  await page.getByRole("treeitem", { name: /A\.5\.16/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.16/);
  await expect(page.getByRole("region", { name: /A\.5\.16 Identity management/ })).toBeVisible();

  await chooseRequirementStatus(page, "Mapped");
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

test("a requirement detail's breadcrumb keeps its filters, and reload keeps the requirement with its filters", async ({ page }) => {
  await openJudgedIso(page);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");

  await chooseRequirementStatus(page, "Mapped");
  await page.getByRole("textbox", { name: "Search requirements" }).fill("Access");
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);

  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  const crumbs = page.getByRole("navigation", { name: "Framework navigation" });
  const backToReqs = crumbs.getByRole("link", { name: "Requirements", exact: true });
  await expect(backToReqs).toHaveAttribute("href", /state=mapped/);
  await expect(backToReqs).toHaveAttribute("href", /q=Access/);
  await expect(backToReqs).not.toHaveAttribute("href", /requirement=/);
  await expect(crumbs.getByRole("link", { name: "A", exact: true })).toHaveAttribute("href", /requirement=A(&|$)/);
  await expect(crumbs.getByRole("link", { name: "A.5", exact: true })).toHaveAttribute("href", /requirement=A\.5(&|$)/);
  await expect(crumbs).not.toContainText("A.5.15");
  await expect(page.getByRole("navigation", { name: "Requirement navigation" })).toHaveCount(0);

  // Reloading keeps the requirement open with its filter and search params intact.
  await page.reload();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);
  await expect(detail.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeVisible();
  await expect(page.getByRole("combobox", { name: /^Requirement status/ })).toContainText("Mapped");
  await expect(page.getByRole("textbox", { name: "Search requirements" })).toHaveValue("Access");

  // Following the page breadcrumb back to Requirements clears requirement while keeping filters.
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Requirements", exact: true }).click();
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page).toHaveURL(/section=requirements/);
  await expect(page).toHaveURL(/state=mapped/);
  await expect(page).toHaveURL(/q=Access/);

  // The framework breadcrumb leads back to the register.
  const back = page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "Frameworks", exact: true });
  await expect(back).toHaveAttribute("href", "/frameworks");
  await back.click();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks", exact: true })).toBeVisible();
});

test("Map control loads paged controls into the multi-select record picker with live search and asks before discarding unsaved choices", async ({ page }) => {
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
  await expect(drawer.getByRole("checkbox", { name: /^Select all/i })).toBeVisible();
  await expect(drawer.getByText(/Control ·/)).toHaveCount(0);

  // Live search filters as you type without pressing Enter.
  const search = drawer.getByRole("searchbox", { name: "Search controls" });
  await search.fill("inventory");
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
      await openDrawer.getByRole("checkbox", { name: control.title, exact: true }).check();
      await expect(openDrawer.getByRole("region", { name: "Selected items" })).toContainText(inventory.title);
      await expect(openDrawer.getByRole("region", { name: "Selected items" })).toContainText("2 selected");
      await expect(openDrawer.getByRole("button", { name: "Map 2 controls", exact: true })).toBeEnabled();
    },
    async (openDrawer) => {
      await expect(openDrawer.getByRole("checkbox", { name: inventory.title, exact: true })).toBeChecked();
      await expect(openDrawer.getByRole("checkbox", { name: control.title, exact: true })).toBeChecked();
    },
  );
});

test("Import custom pack closes without prompting when switching format on an empty form, and asks before discarding typed input", async ({ page }) => {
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

  // Switching CSV -> JSON with no input entered stays clean and closes at once.
  const formatDrawer = await openImport();
  await formatDrawer.getByRole("radio", { name: "Pack file (JSON)" }).check();
  await formatDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(formatDrawer).toBeHidden();

  await expectChangedAsksFirst(
    page,
    openImport,
    async (drawer) => { await drawer.getByRole("textbox", { name: "Framework name" }).fill("Vendor baseline"); },
    async (drawer) => { await expect(drawer.getByRole("textbox", { name: "Framework name" })).toHaveValue("Vendor baseline"); },
  );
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

test("a refused Map control keeps the drawer with the chosen control, and the retry after signing in again saves it", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  const refusal = await refusedSave(page, operator);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => refusal.answer(route, () => {
    state.mapped = true;
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: "41", requirementIdentifier: "A.5.15", controlId: control.id, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  }));

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.5.15");
  await page.getByRole("region", { name: /A\.5\.15 Access control/ }).getByRole("button", { name: "Map control" }).click();
  const drawer = page.getByRole("dialog", { name: "Map control", exact: true });
  const choice = drawer.getByRole("checkbox", { name: control.title, exact: true });
  await choice.check();

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Map control", exact: true }).click(),
    expectKept: () => expect(choice).toBeChecked(),
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ requirementIdentifier: "A.5.15", controlId: control.id });
  await expect(page.getByRole("link", { name: control.title })).toBeVisible();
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
  await page.getByRole("region", { name: "Unmapped citations" }).getByRole("button", { name: `Actions for ${inventory.title}` }).click();
  await page.getByRole("menuitem", { name: "Map to A.5.15", exact: true }).click();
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

async function mockDoraNonSectionParent(page: Page, options?: { parentMapped?: boolean; childCitation?: boolean }) {
  await mockSession(page);
  await mockConnectorCoverage(page);
  await mockControlTests(page, () => [], "shipped/eu-dora/2022-2554-l2-2024-2025");

  // DORA-ART-6 is a requirement of its own with requirements under it, so it is not only a section.
  const pack: Pack = { ...iso, framework: "eu-dora", edition: "2022-2554-l2-2024-2025", name: "DORA and Level 2 technical standards" };
  const baseRequirements = [
    requirement("DORA-CH2", "ICT risk management", null, "section"),
    requirement("DORA-ART-6", "ICT risk management framework", "DORA-CH2", "no_control"),
    requirement("DORA-ART-6(1)-(3)", "Sound, comprehensive and well-documented ICT risk management framework", "DORA-ART-6", "no_control"),
    requirement("DORA-ART-6(4)", "Assignment of ICT risk management and oversight responsibility to an independent control function", "DORA-ART-6", "no_control"),
    requirement("DORA-CH5", "ICT third-party risk management", null, "section"),
    requirement("DORA-ART-43", "Oversight fees", "DORA-CH5", "no_control"),
  ];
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

  // The framework's breadcrumb leads back to its requirements with the search kept.
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "DORA and Level 2 technical standards", exact: true }).click();
  await expect(page).toHaveURL(/q=oversight/);
  await expect(page).not.toHaveURL(/requirement=/);

  // Opening DORA-ART-6 from child DORA-ART-6(4)'s breadcrumb under the same search keeps it open too.
  await childTreeItem.click();
  await expect(childDetail).toBeVisible();
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "DORA-ART-6", exact: true }).click();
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
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "DORA and Level 2 technical standards", exact: true }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(parentTreeItem).toBeVisible();
  await expect(childTreeItem).toBeVisible();
  await parentTreeItem.getByText(parentLabel, { exact: true }).click();
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  // Mapped parent DORA-ART-6 also opens from child DORA-ART-6(4)'s breadcrumb under No control.
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "DORA and Level 2 technical standards", exact: true }).click();
  await childTreeItem.click();
  await expect(childDetail).toBeVisible();
  await page.getByRole("navigation", { name: "Framework navigation" }).getByRole("link", { name: "DORA-ART-6", exact: true }).click();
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

test("a requirement with nothing above it leads back to its framework's requirements from the breadcrumb", async ({ page }) => {
  await mockDoraNonSectionParent(page);
  await page.goto("/frameworks?pack=shipped%2Feu-dora%2F2022-2554-l2-2024-2025&requirement=DORA-CH2");
  await expect(page).toHaveURL(/requirement=DORA-CH2(&|$)/);

  const back = page.getByRole("navigation", { name: "Framework navigation" })
    .getByRole("link", { name: "DORA and Level 2 technical standards", exact: true });
  await expect(back).toBeVisible();
  await back.click();
  await expect(page).not.toHaveURL(/requirement=/);
  await expect(page.getByRole("treeitem", { name: /^DORA-CH2 / })).toBeVisible();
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
  await chooseRequirementStatus(page, "No control");
  await expect(page).toHaveURL(/state=no_control/);
  await expect(page).toHaveURL(/requirement=DORA-ART-6(&|$)/);
  await expect(parentDetail).toBeVisible();

  await page.getByRole("region", { name: "Unmapped citations" }).getByRole("button", { name: `Actions for ${inventory.title}` }).click();
  await page.getByRole("menuitem", { name: "Map to DORA-ART-6(4)", exact: true }).click();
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

function requirementsRegion(page: Page) {
  return page.getByRole("region", { name: "Requirements", exact: true });
}

async function chooseFacet(page: Page, label: FacetLabel, optionName: string | RegExp) {
  const combobox = await revealFilterCombobox(page, new RegExp(`^${escapePattern(label)}`), requirementsRegion(page));
  await combobox.click();
  const option = page.getByRole("option", { name: optionName, exact: typeof optionName === "string" });
  await expect(option).toBeVisible();
  await option.click();
}

/** Picks a status in the requirement tree's Status menu; `null` clears it, so every requirement shows. */
async function chooseRequirementStatus(page: Page, status: "No control" | "Mapped" | null) {
  const combobox = await revealFilterCombobox(page, /^Requirement status/, requirementsRegion(page));
  if (status === null) {
    await page.getByRole("button", { name: "Clear Requirement status" }).click();
    return;
  }
  await combobox.click();
  await page.getByRole("option", { name: status, exact: true }).click();
}

async function expectFacetPickers(page: Page, expected: readonly FacetLabel[]) {
  const region = requirementsRegion(page);
  for (const label of expected) {
    await expect(await revealFilterCombobox(page, new RegExp(`^${escapePattern(label)}`), region), label).toBeVisible();
  }
  await openOverflowFilters(region);
  for (const label of ALL_FACET_LABELS) {
    if (expected.includes(label)) continue;
    await expect(page.getByRole("combobox", { name: new RegExp(`^${escapePattern(label)}`) }), label).toHaveCount(0);
  }
  await closeOverflowFilters(region);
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

test("SP 800-53 baseline picker filters Low, Moderate, High and Privacy, preserves ancestor context, persists in URL, clears stale detail, and renders Baselines", async ({ page }) => {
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

  // The baselines read in their canonical order, not alphabetically.
  await requirementsRegion(page).getByRole("combobox", { name: /^Baseline/ }).click();
  await expect(page.getByRole("option")).toHaveText(["Low", "Moderate", "High", "Privacy"]);
  await page.keyboard.press("Escape");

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
  await chooseRequirementStatus(page, "No control");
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
  const crumbs = page.getByRole("navigation", { name: "Framework navigation" });
  await expect(crumbs.getByRole("link", { name: "NIST SP 800-53 Rev. 5", exact: true })).toHaveAttribute("href", /baseline=moderate/);
  await expect(crumbs.getByRole("link", { name: "AC-2", exact: true })).toHaveAttribute("href", /baseline=moderate/);

  await page.reload();
  await expect(page).toHaveURL(/baseline=moderate/);
  await expect(page).toHaveURL(/state=no_control/);
  await expect(detail).toBeVisible();
  await expect(count).toHaveText("1 of 4 requirements");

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
  await chooseRequirementStatus(page, "No control");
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

test("FedRAMP role, risk class and applies-from pickers combine without splitting verbatim risk classes, persist across reload, and format dates", async ({ page }) => {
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

test("EU AI Act and CRA split snake_case role and risk-class lists into single token options and match requirements by token", async ({ page }) => {
  const aiAct = usPackFixture("eu-ai-act", "2024-1689-2026-07-27", "EU AI Act", [
    requirement("S1", "Provisions", null, "section"),
    { ...requirement("ART-4(1)", "AI literacy", "S1", "no_control"), details: { role: "provider,deployer", riskClass: "general", appliesFrom: "2025-02-02" } },
    { ...requirement("ART-5(1)", "Prohibited AI practices", "S1", "no_control"), details: { role: "provider", riskClass: "prohibited", appliesFrom: "2025-02-02" } },
    { ...requirement("ART-26(1)", "Obligations of deployers", "S1", "no_control"), details: { role: "deployer", riskClass: "high_risk", appliesFrom: "2026-08-02" } },
    { ...requirement("ART-22(1)", "Authorised representatives", "S1", "no_control"), details: { role: "provider,authorized_representative,deployer", riskClass: "high_risk", appliesFrom: "2026-08-02" } },
    { ...requirement("ART-53(1)", "Obligations of general-purpose model providers", "S1", "no_control"), details: { role: "gpai_provider", riskClass: "gpai", appliesFrom: "2025-08-02" } },
  ]);
  await mockUsGapPack(page, "eu-ai-act", "2024-1689-2026-07-27", () => aiAct);

  await page.goto("/frameworks?pack=shipped%2Feu-ai-act%2F2024-1689-2026-07-27");
  await expectFacetPickers(page, ["Role", "Risk class", "Applies from"]);
  const count = page.getByRole("status").filter({ hasText: /requirements$/ });
  await expect(count).toHaveText("5 requirements");

  // The role picker lists single tokens, never a combined list such as "Provider, Deployer".
  await requirementsRegion(page).getByRole("combobox", { name: /^Role/ }).click();
  await expect(page.getByRole("option")).toHaveCount(4);
  await expect(page.getByRole("option", { name: "Provider, Deployer", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Deployer", exact: true }).click();
  await expect(page).toHaveURL(/role=deployer(&|$)/);
  await expect(count).toHaveText("3 of 5 requirements");
  await expect(page.getByRole("treeitem", { name: /^ART-4\(1\) AI literacy/ })).toBeVisible();

  await page.getByRole("treeitem", { name: /^ART-4\(1\) AI literacy/ }).click();
  const aiDetail = page.getByRole("region", { name: /ART-4\(1\) AI literacy/ });
  await expect(aiDetail.getByLabel("Requirement levels")).toContainText("Provider, Deployer");

  await page.reload();
  await expect(page).toHaveURL(/role=deployer(&|$)/);
  await expect(count).toHaveText("3 of 5 requirements");
  await expect(aiDetail).toBeVisible();

  // A requirement matches by whole token: GPAI provider is not a provider.
  await chooseFacet(page, "Role", "Provider");
  await expect(page).toHaveURL(/role=provider(&|$)/);
  await expect(count).toHaveText("3 of 5 requirements");
  await expect(page.getByRole("treeitem", { name: /^ART-53\(1\) / })).toHaveCount(0);

  const cra = usPackFixture("eu-cra", "2024-2847", "Cyber Resilience Act", [
    requirement("S1", "Provisions", null, "section"),
    { ...requirement("ART-6", "Requirements for products with digital elements", "S1", "no_control"), details: { role: "manufacturer,importer,distributor", riskClass: "all", appliesFrom: "2027-12-11" } },
    { ...requirement("ART-7(1)", "Important products with digital elements", "S1", "no_control"), details: { role: "manufacturer", riskClass: "important_class_i,important_class_ii", appliesFrom: "2027-12-11" } },
    { ...requirement("ART-7(2)", "Critical products with digital elements", "S1", "no_control"), details: { role: "manufacturer", riskClass: "important_class_i,important_class_ii,critical", appliesFrom: "2027-12-11" } },
    { ...requirement("ART-9", "Default products", "S1", "no_control"), details: { role: "importer", riskClass: "default,important_class_i", appliesFrom: "2027-12-11" } },
    { ...requirement("ART-20", "Stewards and representatives", "S1", "no_control"), details: { role: "authorized_representative,importer,distributor,open_source_steward", riskClass: "all", appliesFrom: "2027-12-11" } },
  ]);
  await mockUsGapPack(page, "eu-cra", "2024-2847", () => cra);

  await page.goto("/frameworks?pack=shipped%2Feu-cra%2F2024-2847");
  await expectFacetPickers(page, ["Role", "Risk class", "Applies from"]);
  await expect(count).toHaveText("5 requirements");

  await requirementsRegion(page).getByRole("combobox", { name: /^Role/ }).click();
  await expect(page.getByRole("option")).toHaveCount(5);
  await expect(page.getByRole("option", { name: "Manufacturer, Importer, Distributor", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Authorized representative", exact: true }).click();
  await expect(page).toHaveURL(/role=authorized_representative(&|$)/);
  await expect(count).toHaveText("1 of 5 requirements");

  await chooseFacet(page, "Role", "Manufacturer");
  await expect(count).toHaveText("3 of 5 requirements");
  await expect(page.getByRole("treeitem", { name: /^ART-6 / })).toBeVisible();

  // Clearing the filters, the risk-class picker splits its composite lists the same way.
  await page.getByRole("textbox", { name: "Search requirements" }).fill("no-match");
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(count).toHaveText("5 requirements");

  await requirementsRegion(page).getByRole("combobox", { name: /^Risk class/ }).click();
  await expect(page.getByRole("option")).toHaveCount(5);
  await expect(page.getByRole("option", { name: "Important class I, Important class II", exact: true })).toHaveCount(0);
  await page.getByRole("option", { name: "Important class I", exact: true }).click();
  await expect(page).toHaveURL(/riskClass=important_class_i(&|$)/);
  await expect(count).toHaveText("3 of 5 requirements");
  await expect(page.getByRole("treeitem", { name: /^ART-7\(1\) / })).toBeVisible();

  await chooseFacet(page, "Risk class", "Important class II");
  await expect(count).toHaveText("2 of 5 requirements");

  await chooseFacet(page, "Risk class", "Critical");
  await expect(count).toHaveText("1 of 5 requirements");
});

test("opens a mapped control in place from a requirement, closes it, restores focus, and unwinds Back cleanly", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: true, writes: [] });
  await mockConnectorCoverage(page);
  await mockControlTests(page, () => []);
  await routeControlPage(page, control);

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  await page.getByRole("treeitem", { name: /A\.5\.15/ }).click();
  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  await expect(detail).toBeVisible();
  await detail.evaluate((el) => { el.dataset.mountToken = "gap-detail-mounted"; });

  const mappedControls = detail.getByRole("region", { name: "Mapped controls" });
  const mappedLink = mappedControls.getByRole("link", { name: control.title, exact: true });
  await expect(mappedLink).toHaveAttribute("href", `/controls/${control.id}`);

  await mappedLink.click();
  const peek = page.getByRole("dialog", { name: control.title, exact: true });
  // Wait for either the in-place peek or a full-page control navigation so regressions fail immediately on URL assertions.
  await expect(peek.or(page.getByRole("heading", { level: 1, name: control.title, exact: true }))).toBeVisible();
  expect(new URL(page.url()).pathname).toBe("/frameworks");
  expect(new URL(page.url()).searchParams.get("requirement")).toBe("A.5.15");
  expect(new URL(page.url()).searchParams.get("peek")).toBe(`control:${control.id}`);
  await expect(peek).toBeVisible();
  await expect(mappedLink).toHaveAttribute("aria-current", "true");
  await expect(peek.getByRole("link", { name: "Open full record", exact: true })).toHaveAttribute("href", `/controls/${control.id}`);
  await expect(detail).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  expect(new URL(page.url()).pathname).toBe("/frameworks");
  expect(new URL(page.url()).searchParams.get("requirement")).toBe("A.5.15");
  expect(new URL(page.url()).searchParams.get("peek")).toBeNull();
  await expect(detail.getByRole("heading", { level: 2, name: /A\.5\.15 Access control/ })).toBeVisible();
  expect(await detail.evaluate((el) => el.dataset.mountToken)).toBe("gap-detail-mounted");
  await expect(mappedLink).toBeFocused();

  // Closing unwound the peek entry so a single Back leaves the requirement instead of repeating A.5.15.
  await page.goBack();
  await expect.poll(() => new URL(page.url()).searchParams.get("requirement")).toBeNull();
});

test("previews an inactive framework's requirements without activating it", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: false, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  const activationWrites: string[] = [];
  const previewReads: string[] = [];
  await page.route("**/api/framework-packs/shipped/pci-dss/4.0.1/activation", (route) => {
    activationWrites.push(route.request().url());
    return route.fulfill({ json: { access: operator, pack: { ...pci, active: true } } });
  });
  await page.route("**/api/framework-packs/shipped/pci-dss/4.0.1/requirements*", (route) => {
    const url = new URL(route.request().url());
    previewReads.push(url.search);
    if (url.searchParams.get("preview") !== "true") {
      return route.fulfill({ status: 409, json: { error: "pack_inactive" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        pack: pci,
        counts: { noControl: 2, mapped: 0 },
        requirements: [
          requirement("CC6", "Logical and physical access controls", null, "section"),
          requirement("CC6.1", "Logical access security software and infrastructure", "CC6", "no_control"),
          requirement("CC6.2", "Register and authorise new users", "CC6", "no_control"),
        ],
        unmappedCitations: [],
      },
    });
  });

  await page.goto("/frameworks");
  const catalogue = availableFrameworks(page);
  const view = catalogue.getByRole("link", { name: pci.name, exact: true });
  await expect(view).toBeVisible();
  await view.click();

  const peek = page.getByRole("dialog", { name: pci.name, exact: true });
  await expect(peek.or(page.getByRole("heading", { level: 1, name: pci.name, exact: true }))).toBeVisible();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
  expect(new URL(page.url()).searchParams.get("peek")).toBe("pack:shipped/pci-dss/4.0.1");
  await expect(peek).toBeVisible();
  expect(previewReads).toContain("?preview=true");

  await expect(peek.getByRole("treeitem", { name: /CC6\.1 Logical access security software and infrastructure/ })).toBeVisible();
  await expect(peek.getByRole("treeitem", { name: /CC6\.2 Register and authorise new users/ })).toBeVisible();
  await expect(peek.getByRole("button", { name: `Activate ${pci.name}`, exact: true })).toBeVisible();

  await peek.getByRole("textbox", { name: "Search requirements preview" }).fill("authorise");
  await expect(peek.getByRole("treeitem", { name: /CC6\.2 Register and authorise new users/ })).toBeVisible();
  await expect(peek.getByRole("treeitem", { name: /CC6\.1 / })).toHaveCount(0);

  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  expect(new URL(page.url()).searchParams.get("peek")).toBeNull();
  expect(activationWrites).toEqual([]);
  expect(state.writes).toEqual([]);
  await expect(view).toBeVisible();
});

test("keeps Frameworks catalog mounted and focused across search, clear, sections, peek unwind, and delivers the activation toast", async ({ page }) => {
  await mockSession(page);
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  const state = { isoActive: false, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  let soc2Active = false;
  await page.route("**/api/framework-packs", (route) =>
    route.fulfill({
      json: {
        access: operator,
        packs: [{ ...iso, active: false }, { ...pci, active: soc2Active }, { ...gdpr }, custom],
      },
    }),
  );
  await page.route("**/api/framework-packs/shipped/pci-dss/4.0.1/activation", (route) => {
    soc2Active = true;
    return route.fulfill({ json: { access: operator, pack: { ...pci, active: true } } });
  });
  await page.route("**/api/framework-packs/shipped/pci-dss/4.0.1/requirements*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        pack: pci,
        counts: { noControl: 1, mapped: 0 },
        requirements: [requirement("CC6.1", "Logical access protection", null, "no_control")],
        unmappedCitations: [],
      },
    }),
  );
  await page.route(/\/api\/framework-packs\/shipped\/eu-gdpr\/.*\/requirements(?:\?|$)/, (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
  );

  // Start on an unavailable pack page and follow "Back to frameworks" so Back has a prior history entry to unwind to.
  await page.goto("/frameworks?pack=shipped%2Fmissing-pack%2F2026");
  await page.getByRole("link", { name: "Back to frameworks", exact: true }).click();
  const table = page.getByRole("region", { name: "All frameworks" });
  await expect(table).toBeVisible();
  await table.evaluate((el) => { el.dataset.mountToken = "frameworks-catalog-mounted"; });
  const baselineSessions = sessionReads;

  // Typing in search updates ?q= after debounce without remounting or losing focus.
  const searchBox = page.getByRole("textbox", { name: "Search frameworks" });
  await searchBox.click();
  await searchBox.fill("soc");
  await expect(page).toHaveURL(/q=soc/);
  await expect(searchBox).toBeFocused();
  expect(await table.evaluate((el) => el.dataset.mountToken)).toBe("frameworks-catalog-mounted");
  expect(sessionReads).toBe(baselineSessions);

  // Clearing the search and opening a section keep the catalog mounted without re-verifying /api/session.
  await searchBox.fill("zzz-no-match");
  await expect(page).toHaveURL(/q=zzz-no-match/);
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await expect(page).not.toHaveURL(/(?:^|[?&])q=/);
  expect(await table.evaluate((el) => el.dataset.mountToken)).toBe("frameworks-catalog-mounted");
  expect(sessionReads).toBe(baselineSessions);

  // Opening and closing FrameworkPreviewPeek restores focus, keeps mount, and unwinds Back history cleanly.
  const pciView = table.getByRole("link", { name: pci.name, exact: true });
  await pciView.press("Enter");
  const peek = page.getByRole("dialog", { name: pci.name, exact: true });
  await expect(peek).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toBeHidden();
  expect(await table.evaluate((el) => el.dataset.mountToken)).toBe("frameworks-catalog-mounted");
  await expect(pciView).toBeFocused();
  expect(sessionReads).toBe(baselineSessions);

  await page.goBack();
  await expect(page).toHaveURL(/pack=shipped%2Fmissing-pack%2F2026/);
  await page.goForward();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(table).toBeVisible();
  await table.evaluate((el) => { el.dataset.mountToken = "frameworks-catalog-mounted-2"; });

  // Activating from inside FrameworkPreviewPeek dismisses the peek without remounting and delivers the toast.
  await pciView.press("Enter");
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `Activate ${pci.name}`, exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Activate ${pci.name}?` });
  await confirm.getByRole("button", { name: `Activate ${pci.name}`, exact: true }).click();
  await expect(confirm).toBeHidden();
  await expect(peek).toBeHidden();
  expect(await table.evaluate((el) => el.dataset.mountToken)).toBe("frameworks-catalog-mounted-2");
  await expect(activeFramework(page, pci.name).getByRole("link", { name: pci.name, exact: true })).toBeVisible();
  await expect(availableFrameworks(page).getByRole("link", { name: pci.name, exact: true })).toHaveCount(0);
  await expect(notifications(page).getByText(`${pci.name} activated.`)).toBeVisible();
  await expect(notifications(page).getByRole("link", { name: "View", exact: true })).toHaveAttribute(
    "href",
    "/frameworks?pack=shipped%2Fpci-dss%2F4.0.1",
  );

  // A 404 from ?preview=true renders a non-retryable unavailable state without firing a workspace access failure.
  await table.getByRole("link", { name: gdpr.name, exact: true }).press("Enter");
  const gdprPeek = page.getByRole("dialog", { name: gdpr.name, exact: true });
  await expect(gdprPeek).toBeVisible();
  await expect(gdprPeek.getByRole("heading", { name: "Framework unavailable" })).toBeVisible();
  await expect(gdprPeek.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(table).toBeVisible();
});

/** Where, down the page, each comma inside `scope` is the first thing on its line: nothing of its block's content is to its left. */
async function commasStartingALine(scope: Locator) {
  return scope.evaluate((root) => {
    const tops: number[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent ?? "";
      for (let at = text.indexOf(","); at !== -1; at = text.indexOf(",", at + 1)) {
        const range = document.createRange();
        range.setStart(node, at);
        range.setEnd(node, at + 1);
        const comma = range.getBoundingClientRect();
        if (comma.width === 0) continue;
        let block = node.parentElement;
        while (block && getComputedStyle(block).display.startsWith("inline")) block = block.parentElement;
        if (!block) continue;
        const edge = block.getBoundingClientRect().left + (parseFloat(getComputedStyle(block).paddingLeft) || 0);
        if (comma.left - edge < 2) tops.push(Math.round(comma.top));
      }
    }
    return tops;
  });
}

/** Resizes to each width, lets the layout settle, and returns the widths at which a comma starts a line inside `region`. */
async function widthsWithACommaStartingALine(page: Page, region: Locator, widths: number[]) {
  const found: number[] = [];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    if ((await commasStartingALine(region)).length > 0) found.push(width);
  }
  return found;
}

test("a list of linked codes or titles wraps between its items, never with a comma first or alone on a line", { tag: "@webkit" }, async ({ page }) => {
  const codes = Array.from({ length: 30 }, (_, index) => `A.5.${index + 1}`);
  const titles = [
    "Access reviews are performed on a regular schedule by owners",
    "Change management approvals are recorded before every release",
    "Production database backups are restored and verified each quarter",
    "Vendor security assessments are completed before onboarding",
  ];
  const [missing] = isoReadiness().controls.missing;
  await openJudgedIso(page, () => ({
    ...isoReadiness(),
    controls: { met: 0, total: 1, missing: [{ ...missing!, requirements: codes }] },
    policies: { met: 0, total: 1, missing: [{
      title: "Access control policy", required: true, state: "no_policy_linked", policy: null,
      controls: titles.map((title, index) => ({ controlId: String(900 + index), title })), requirements: ["A.5.15"],
    }] } as unknown as FrameworkReadiness["policies"],
  }));

  // Short codes: a comma that did not fit after a link used to start the next line, at these widths.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&missing=controls");
  const controls = page.getByRole("region", { name: "Controls without current evidence" });
  await expect(controls.getByRole("link", { name: "A.5.30", exact: true })).toBeVisible();
  await expect(controls).toContainText(codes.join(", "));
  expect(await widthsWithACommaStartingALine(page, controls, [355, 505, 565])).toEqual([]);

  // Titles as wide as the line: the comma used to drop to a line of its own.
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&missing=policies");
  const policies = page.getByRole("region", { name: "Policies not in force" });
  await expect(policies.getByRole("link", { name: titles[3]!, exact: true })).toBeVisible();
  await expect(policies).toContainText(titles.join(", "));
  expect(await widthsWithACommaStartingALine(page, policies, [360, 720])).toEqual([]);
});

test("readiness missing controls menu opens Evidence directly, missing documents row links directly, and 360 px skips the control peek", async ({ page }) => {
  await openJudgedIso(page, () => ({
    ...isoReadiness(),
    controls: {
      met: 0,
      total: 1,
      missing: [{
        controlId: control.id,
        title: control.title,
        owner: { id: operator.memberId, displayName: "Priya Shah", active: true },
        freshness: { state: "never_provided", date: null },
        evidenceNotDefined: false,
        documentsNotCollected: 1,
        requirements: ["A.5.15"],
      }],
    },
    evidenceDocuments: {
      met: 0,
      total: 1,
      missing: [{
        itemId: "item-1",
        name: "Access review log",
        controlId: control.id,
        controlTitle: control.title,
        state: "missing",
        evidenceOn: null,
        dueOn: null,
        requirements: ["A.5.15"],
      }],
    },
  }));
  await routeControlPage(page, control);

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&missing=controls");
  const missingControls = page.getByRole("region", { name: "Controls without current evidence" });
  await missingControls.getByRole("button", { name: `Actions for ${control.title}` }).click();
  const openEvidenceItem = page.getByRole("menuitem", { name: "Open evidence", exact: true });
  await expect(openEvidenceItem).toHaveAttribute("href", `/controls/${control.id}?tab=evidence`);

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&missing=documents");
  const missingDocs = page.getByRole("region", { name: "Evidence documents not collected" });
  const docLink = missingDocs.getByRole("link", { name: "Access review log", exact: true });
  await expect(docLink).toHaveAttribute("href", `/controls/${control.id}?tab=evidence`);
  await expect(missingDocs.getByRole("button", { name: /^Actions for/ })).toHaveCount(0);
  await docLink.click();
  await expect(page).toHaveURL(new RegExp(`/controls/${control.id}\\?tab=evidence$`));

  // At 360 px, tapping a mapped control on a requirement navigates directly to the full control record instead of opening a peek.
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&section=requirements&requirement=A.5.15");
  const detail = page.getByRole("region", { name: /A\.5\.15 Access control/ });
  const mappedLink = detail.getByRole("region", { name: "Mapped controls" }).getByRole("link", { name: control.title, exact: true });
  await mappedLink.click();
  await expect(page).toHaveURL(new RegExp(`/controls/${control.id}$`));
  await expect(page.getByRole("dialog", { name: control.title, exact: true })).toHaveCount(0);
});

test("saves a custom draft, resumes it and publishes from the drawer", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  let draft: unknown;
  let failed = true;
  await page.route("**/api/framework-packs/editor*", async (route) => {
    if (failed) {
      failed = false;
      return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    }
    if (route.request().method() === "POST") {
      const input = route.request().postDataJSON();
      draft = input.publish ? undefined : input.document;
      return route.fulfill({ json: { access: operator, revision: input.revision + 1 } });
    }
    return route.fulfill({ json: {
      access: operator, choices: draft ? [{ name: "Log review", framework: "logs", draft: true }] : [],
      revision: draft ? 1 : 0, baseEdition: null, document: draft ?? null,
    } });
  });
  await page.goto("/frameworks");
  const open = page.getByRole("region", { name: "Active", exact: true }).getByRole("button", { name: "Custom frameworks", exact: true });
  const drawer = page.getByRole("dialog");
  await open.click();
  await drawer.getByRole("button", { name: "Retry" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("textbox", { name: /^Framework name/ }).fill("Log review");
  await drawer.getByRole("textbox", { name: /^Framework ID/ }).fill("logs");
  await drawer.getByRole("textbox", { name: /^Edition/ }).fill("v1");
  await drawer.getByRole("button", { name: "Add requirement" }).click();
  await drawer.getByRole("textbox", { name: /^Requirement ID/ }).fill("A.1");
  await drawer.getByRole("textbox", { name: /^Title/ }).fill("Read the daily log");
  await drawer.getByRole("button", { name: "Save draft" }).click();
  await expect(drawer).toHaveCount(0);
  await open.click();
  await drawer.getByRole("button", { name: /^Framework Create custom/ }).click();
  await page.getByRole("option", { name: /Log review/ }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await expect(drawer.getByRole("textbox", { name: /^Title/ })).toHaveValue("Read the daily log");
  await drawer.getByRole("button", { name: "Publish version" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page)).toContainText("Log review published");
});

test("an earlier custom edition can be consulted without mapping actions", async ({ page }) => {
  await mockSession(page);
  const previous = { ...custom, superseded: true };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [previous], nextBefore: null } }));
  await page.route("**/api/framework-packs/custom/*/*/requirements", (route) =>
    route.fulfill({ json: { access: operator, pack: previous, superseded: true, counts: { mapped: 0, noControl: 1 },
      requirements: [requirement("A.1", "Read the daily log", null, "no_control")], unmappedCitations: [] } }));
  await page.goto("/frameworks");
  const active = page.getByRole("region", { name: "Active", exact: true });
  await expect(active.getByRole("link", { name: "Map controls" })).toHaveCount(0);
  await active.getByRole("link", { name: "Review requirements" }).click();
  await expect(page.getByRole("treeitem", { name: /Read the daily log/ })).toBeVisible();
  await expect(page.getByRole("button", { name: "Map control" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add starter controls" })).toHaveCount(0);
});

test("operators can cancel or confirm a request to discard a shared draft", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  const document = { framework: "sample", name: "Shared sample", edition: "", licenceNote: "", sourceNote: "", items: [] };
  let discarded = false;
  await page.route("**/api/framework-packs/editor*", (route) => {
    if (route.request().method() === "POST") {
      discarded = route.request().postDataJSON().discard === true;
      return route.fulfill({ json: { access: operator, revision: 2 } });
    }
    return route.fulfill({ json: {
      access: operator, choices: discarded ? [] : [{ framework: "sample", name: document.name, draft: true }],
      revision: 1, baseEdition: null, document,
    } });
  });
  await page.goto("/frameworks");
  const open = page.getByRole("button", { name: "Custom frameworks" });
  const dialog = page.getByRole("dialog");
  const discard = dialog.getByRole("button", { name: "Discard draft" });
  await open.click();
  await dialog.getByRole("button", { name: /^Framework Create custom/ }).click();
  await page.getByRole("option", { name: /Shared sample/ }).click();
  await discard.click();
  await dialog.getByRole("button", { name: "Back" }).click();
  await expect(dialog.getByRole("button", { name: "Continue" })).toBeEnabled();
  await discard.click();
  await discard.click();
  await expect(dialog).toHaveCount(0);
  await open.click();
  await expect(dialog.getByText("No custom frameworks yet.")).toBeVisible();
});
