import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { packAttributions } from "../src/framework-packs/packAttributions";
import { scanAccessibility } from "./support/accessibility";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { notifications } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];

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

function gaps(accessRuleMapped: boolean): Gaps {
  const assets = requirement("A.5.9", "Inventory of information and other assets", "A.5", "mapped");
  assets.controls = [mappedTo(inventory)];
  const accessRule = requirement("A.5.15", "Access control", "A.5", accessRuleMapped ? "mapped" : "no_control");
  accessRule.description = "Rules to control physical and logical access to information are established and applied.";
  if (accessRuleMapped) accessRule.controls = [mappedTo(control)];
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
}

async function mockPackRoutes(page: Page, state: { isoActive: boolean; mapped: boolean; writes: unknown[] }) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: packs(state.isoActive), nextBefore: null },
  }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    state.writes.push(route.request().postDataJSON());
    state.isoActive = true;
    return route.fulfill({ json: { access: operator, pack: { ...iso, active: true } } });
  });
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(state.mapped) }));
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/mappings", (route) => {
    state.writes.push(route.request().postDataJSON());
    state.mapped = true;
    return route.fulfill({ status: 201, json: { access: operator, mapping: {
      id: "5", requirementIdentifier: "A.5.15", controlId: control.id, controlRevision: 1,
      mappedByMemberId: operator.memberId, mappedAt: recordedAt,
    } } });
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [control, inventory], nextBefore: null },
  }));
}

test("activates a shipped pack, lists requirements with no control and maps a control from the requirement", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: false, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);

  await page.goto("/?view=frameworks");
  const header = page.locator("header.oc-page-header");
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

  await expect(page.getByRole("heading", { name: "ISO/IEC 27001", level: 2 })).toBeVisible();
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
  await drawer.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: new RegExp(control.title) }).click();
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(page.getByLabel("Notifications").getByText(`${control.title} mapped to A.5.15.`)).toBeVisible();
  expect(state.writes[1]).toMatchObject({ requirementIdentifier: "A.5.15", controlId: control.id });
  await expect(page.getByRole("link", { name: control.title })).toBeVisible();

  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
});

test("maps a control from an unmapped citation with the requirement and control chosen for the user", async ({ page }) => {
  await mockSession(page);
  const state = { isoActive: true, mapped: false, writes: [] as unknown[] };
  await mockPackRoutes(page, state);
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022");
  await page.getByRole("button", { name: `Map ${control.title} to A.5.15` }).click();
  const drawer = page.getByRole("dialog", { name: "Map control" });
  await expect(drawer.getByRole("button", { name: /^Requirement/ })).toContainText("A.5.15 Access control");
  await expect(drawer.getByRole("button", { name: /^Control/ })).toContainText(control.title);
  await drawer.getByRole("button", { name: "Map control" }).click();
  await expect(page).toHaveURL(/requirement=A\.5\.15/);
  await expect(page).toHaveTitle(/^A\.5\.15 Access control · ISO\/IEC 27001 · /);
  expect(state.writes).toEqual([expect.objectContaining({ requirementIdentifier: "A.5.15", controlId: control.id })]);
});

test("lists frameworks as a register with search, a status filter and a result count", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();
  await page.getByRole("radio", { name: "Active", exact: true }).click();
  await expect(page.getByRole("status").filter({ hasText: "1 of 4 frameworks" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Deactivate Northwind vendor security standard" })).toBeVisible();
  await page.getByRole("radio", { name: "All", exact: true }).click();
  await page.getByRole("textbox", { name: "Search frameworks" }).fill("gdpr");
  await expect(page.getByRole("status").filter({ hasText: "1 of 4 frameworks" })).toBeVisible();
  await page.getByRole("textbox", { name: "Search frameworks" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No frameworks match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page.getByRole("status").filter({ hasText: "4 frameworks" })).toBeVisible();
});

test("the list links to what each connector would test", async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("link", { name: "What each connector would test" })).toHaveAttribute("href", "/connector-coverage");
});

test("a requirement names the connectors whose tests would provide its evidence, or says it stays manual", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: true, mapped: false, writes: [] });
  await mockConnectorCoverage(page);
  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.8.5");
  const tests = page.getByRole("region", { name: "Automated tests" });
  await expect(tests.getByRole("link", { name: "Google Workspace" })).toHaveAttribute("href", "/connector-coverage?connector=google_workspace");
  await expect(tests.getByText("Administrator 2-Step Verification", { exact: false })).toBeVisible();
  await expect(tests.getByText("Not connected", { exact: true })).toBeVisible();

  await page.goto("/frameworks?pack=shipped%2Fiso-iec-27001%2F2022&requirement=A.6.1");
  await expect(page.getByRole("region", { name: "Automated tests" }).getByText("No connector in this release tests this requirement, so it stays manual evidence."))
    .toBeVisible();
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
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
  await page.route(`**/api/framework-packs/shipped/${pack.framework}/${pack.edition}/requirements`, (route) => route.fulfill({ json: {
    access: operator, pack: { ...pack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt }, requirementCount: noControl },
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

/** A shipped pack file as the gap view would serve it right after activation: every requirement at `No control`. */
function shippedGaps(file: string) {
  const shipped = JSON.parse(readFileSync(join(shippedPacksDir, file), "utf8")) as ShippedPack;
  const parents = new Set(shipped.requirements.map((item) => item.parent));
  const requirements = shipped.requirements.map((item): Requirement => {
    const section = item.section ?? parents.has(item.identifier);
    const details: Record<string, unknown> = {};
    if (item.criticalityLevel !== undefined) details.criticalityLevel = item.criticalityLevel;
    if (item.maturityLevels !== undefined) details.maturityLevels = item.maturityLevels;
    return {
      ...requirement(item.identifier, item.title, item.parent ?? null, section ? "section" : "no_control"),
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
    await expect(page.getByRole("heading", { name: pack.name, level: 2 })).toBeVisible();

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

test("gives every navigation item its own icon", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await mockPackRoutes(page, { isoActive: false, mapped: false, writes: [] });
  await page.goto("/?view=frameworks");
  if ((page.viewportSize()?.width ?? 0) < 1024) await page.getByRole("button", { name: "Open navigation" }).click();
  const icons = await page.locator("a.workspace-sidebar-link:visible").evaluateAll((links) =>
    links.map((link) => ({ label: link.textContent?.trim(), icon: link.querySelector("svg")?.outerHTML ?? "" })));
  expect(icons.length).toBeGreaterThan(8);
  expect(icons.every((item) => item.icon !== "")).toBe(true);
  expect(new Set(icons.map((item) => item.icon)).size).toBe(icons.length);
});

test("filters to requirements with no control", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: gaps(true) }));
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022");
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
  await page.screenshot({ path: test.info().outputPath("import-problems.png"), fullPage: true });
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

test("shows the unavailable state when the workspace refuses framework packs", async ({ page }) => {
  await mockSession(page);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("heading", { name: "Frameworks unavailable" })).toBeVisible();
});

async function failDeactivation(page: Page) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, custom], nextBefore: null },
  }));
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/activation", (route) => route.fulfill({ status: 500, json: { error: "unexpected" } }));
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

test("opening a form closes a lasting error toast, so the form's own buttons are not covered", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await failDeactivation(page);
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: `Deactivate ${custom.name}` }).click();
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
  await failDeactivation(page);
  await page.route("**/api/framework-packs/custom/northwind-vendor-security/2026/requirements", (route) => route.fulfill({ json: gaps(false) }));
  await page.goto("/?view=frameworks");
  await page.getByRole("button", { name: `Deactivate ${custom.name}` }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry" })).toBeVisible();
  await page.getByRole("link", { name: custom.name }).click();
  await expect(page).toHaveURL(/pack=custom/);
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
  await page.getByRole("button", { name: `Deactivate ${custom.name}` }).click();
  await notifications(page).getByRole("button", { name: "Undo" }).click();
  await expect.poll(() => active).toBe(true);
  await expect(page.getByRole("button", { name: `Deactivate ${custom.name}` })).toBeVisible();
  expect(new URL(page.url()).searchParams.get("pack")).toBeNull();
});
