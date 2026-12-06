import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { NO_AUTOMATED_TEST } from "../src/connector-coverage/counting";
import { mockConnectorCoverage } from "./support/connectorCoverage";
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
  await drawer.getByRole("button", { name: /^Control/ }).click();
  await page.getByRole("option", { name: new RegExp(source.title) }).click();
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
  await expect(page.getByRole("region", { name: "Automated tests" }).getByText(NO_AUTOMATED_TEST, { exact: false })).toBeVisible();
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations).toEqual([]);
});

test("a requirement lists the tests of its mapped controls apart from its automated tests, read again whenever its mapped controls change", { tag: "@matrix" }, async ({ page }) => {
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
  await expect(listed.getByRole("link", { name: "GitHub" })).toHaveAttribute("href", "/connector-coverage?connector=github");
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
      // The page keeps the requirements it loaded, with their load time, and offers to read them again.
      await expect(page.getByRole("alert").locator("time")).toBeVisible();
      await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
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
  await expect(page.getByRole("alert").locator("time")).toBeVisible();
  await expect(ofControls).toHaveCount(0);
  expect(frameworkAnswers).toHaveLength(1);

  await page.getByRole("button", { name: "Retry" }).click();
  await expect(ofControls.getByRole("listitem").filter({ hasText: codeScanning.title })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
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
