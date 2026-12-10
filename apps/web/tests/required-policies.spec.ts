import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { observeLayoutShift } from "./support/layoutShift";
import { expectOneToastOnly } from "./support/toast";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Required = Schemas["RequiredPolicy"];
type Standing = Schemas["PolicyStanding"];
type Link = Schemas["PolicyControlLink"];
type Requirement = Schemas["LinkedRequirement"];
type Need = Schemas["RequiredPolicyNeed"];
type Unadopted = Schemas["UnadoptedRequiredPolicy"];
type Library = Schemas["StarterLibrary"];
type Entry = Schemas["OfferedEntry"];
type Template = Schemas["PolicyTemplate"];

const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const marcus = person(actor.memberId, "Marcus Lee");
const soc2 = (identifier: string, title: string): Requirement =>
  ({ framework: "aicpa-soc2-security", edition: "2017", packName: "SOC 2", identifier, title });
const iso = (identifier: string, title: string): Requirement =>
  ({ framework: "iso-iec-27001", edition: "2022", packName: "ISO/IEC 27001", identifier, title });
const gdpr = (identifier: string, title: string): Requirement =>
  ({ framework: "eu-gdpr", edition: "2016-679", packName: "GDPR", identifier, title });
const need = ({ framework, edition, packName }: Requirement, value: Need["need"]): Need =>
  ({ framework, edition, packName, need: value });

const changePolicy: Policy = {
  id: "49", title: "Change management policy", currentRevision: 1, currentState: "in_force", latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z", createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"),
  reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02", reviewDue: false,
  retiredAt: null,
};
const developmentPolicy: Policy = {
  ...changePolicy, id: "51", title: "Incident response policy", currentState: "draft", latestPublishedRevision: null,
  lastPublishedAt: null, inForceRevision: null, effectiveFrom: null, nextReviewOn: null,
};
const standing = (policy: Policy): Standing => ({
  policyId: policy.id, title: policy.title, state: policy.currentState, currentRevision: policy.currentRevision,
  inForceRevision: policy.inForceRevision, nextReviewOn: policy.nextReviewOn, reviewDue: policy.reviewDue,
});
const acknowledged = { assigned: 6, acknowledged: 4 };
const accessRules: Required = {
  title: "Access control policy",
  needs: [need(soc2("CC6.1", ""), "expected_by_auditors"), need(iso("A.5.15", ""), "required_when_applicable")],
  controlId: "14", controlTitle: "Access control rules", controlRevision: 1, status: "missing",
  requirements: [soc2("CC6.1", "Logical access security"), iso("A.5.15", "Access control"), iso("A.8.3", "Information access restriction")],
  policies: [],
};
const development: Required = {
  title: "Incident response policy",
  needs: [need(soc2("CC7.3", ""), "expected_by_auditors"), need(iso("A.5.26", ""), "required_when_applicable")],
  controlId: "18", controlTitle: "Incident response plan", controlRevision: 1, status: "missing",
  requirements: [soc2("CC7.3", "Security event evaluation"), iso("A.5.26", "Response to information security incidents")],
  policies: [{ linkId: "7", linkedAt: "2026-12-03T10:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
    policy: standing(developmentPolicy), acknowledgements: null }],
};
const securityPolicy: Required = {
  title: "Information security policy",
  needs: [need(soc2("CC2.2", ""), "expected_by_auditors"), need(iso("A.5.1", ""), "required")],
  controlId: "11", controlTitle: "Information security policy", controlRevision: 2, status: "in_force",
  requirements: [soc2("CC2.2", "Internal communication"), iso("A.5.1", "Policies for information security")],
  policies: [{ linkId: "5", linkedAt: "2026-12-01T10:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
    policy: { ...standing(changePolicy), policyId: "40", title: "Information security policy" }, acknowledgements: acknowledged }],
};
const dataProtection: Required = {
  title: "Data protection policy", needs: [need(gdpr("ART-24", ""), "required_when_proportionate")],
  controlId: "30", controlTitle: "Data protection policy", controlRevision: 1, status: "missing",
  requirements: [gdpr("ART-24", "Responsibility of the controller")], policies: [],
};
const riskManagement: Unadopted = {
  title: "Risk management policy", starterEntryId: "risk-management-policy",
  needs: [need(soc2("CC3.2", ""), "expected_by_auditors"), need(iso("6.1.2", ""), "required")],
  requirements: [soc2("CC3.2", "Risk identification and analysis"), iso("6.1.2", "Information security risk assessment")],
};
const starterEntry = (id: string, title: string, status: Entry["status"], controlId: string | null = null): Entry => ({
  id, title, objective: "The policy is written, approved and reviewed every year.", scope: "The whole program.",
  evidenceType: "policy", reviewInterval: "yearly", evidence: { evidenceCadence: "policy" }, status, controlId,
  mappings: [{ framework: "aicpa-soc2-security", edition: "2017", requirements: ["CC3.2"] }],
});
const starterTemplate = (id: string, title: string, primaryStarterControl: string): Template => ({
  id, title, purpose: `${title} purpose.`, content: `${title}\n\nOwner: [Policy Owner]`, placeholders: ["[Policy Owner]"],
  starterControls: [primaryStarterControl], shippedPrimaryStarterControl: primaryStarterControl, inShippedRequiredPolicies: true,
  ownerRole: "Security lead", scope: "The whole organization.", sectionOutline: ["Purpose"], sources: [],
  frameworkMappings: [{ framework: "aicpa-soc2-security", edition: "2017", need: "expected_by_auditors", inShippedPack: true,
    basis: "Shipped requiredPolicies entry", requirements: ["CC3.2"] }],
});
const policyTemplates: Template[] = [
  starterTemplate("access-control-policy", "Access Control Policy", "access-control-rules"),
  starterTemplate("risk-management-policy", "Risk Management Policy", "risk-management-policy"),
];
const starterLibrary: Library = {
  access: actor, version: 2, name: "Open Compliance starter controls", note: "Written by the Open Compliance project.",
  packs: [{ framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2", active: true }],
  entries: [
    starterEntry("change-management-policy", "Change management policy", "available"),
    starterEntry("risk-management-policy", "Risk management policy", "not_adopted"),
  ],
  mappingUpdates: [],
};
const changeLink: Link = {
  id: "9", policy: standing(changePolicy), controlId: "21", controlTitle: "Independent approval of production changes",
  policyRevision: 1, controlRevision: 1, linkedAt: "2026-12-04T09:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
  unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null, current: true,
  requirements: [soc2("CC5.2", "Control activities"), soc2("CC8.1", "Change management"), iso("A.8.32", "Change management")],
};
const endedLink: Link = {
  ...changeLink, id: "6", controlId: "14", controlTitle: "Access control rules", linkedAt: "2026-11-20T09:00:00Z",
  unlinkedAt: "2026-11-25T09:00:00Z", unlinkedByMemberId: actor.memberId, unlinkedBy: marcus, current: false,
  requirements: [soc2("CC6.1", "Logical access security")],
};
const controls = [
  { id: "14", title: "Access control rules" },
  { id: "21", title: "Independent approval of production changes" },
];

/** The starter set once "Risk management policy" is adopted. */
const riskAdopted = (set: Library): Library => ({
  ...set,
  entries: set.entries.map((entry): Entry => (entry.id === riskManagement.starterEntryId ? { ...entry, status: "adopted" } : entry)),
});
/** The control the row's flow creates, as the required list shows it once the starter control is adopted. */
const adoptedRiskManagement: Required = {
  title: "Risk management policy", needs: riskManagement.needs, controlId: "40", controlTitle: "Risk management policy",
  controlRevision: 1, status: "missing", requirements: riskManagement.requirements, policies: [],
};
const soc2Pack: Schemas["PackSummary"] = {
  origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security (Common Criteria)",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 3,
  active: true, activation: { active: true, recordedByMemberId: actor.memberId, recordedAt: "2026-12-03T10:00:00Z" }, recorded: null,
};

type Options = {
  /** The starter set no longer offers the "Risk management policy" entry: it was adopted in another tab. */
  entryAdopted?: boolean;
  /** The policy library answers one policy per page, newest first. */
  pagedPolicies?: boolean;
  /** The first page of controls leaves out "Access control rules". */
  pagedControls?: boolean;
  /** The change management policy is retired. */
  retired?: boolean;
  /** The required policies answer once this settles. */
  requiredHeld?: Promise<void>;
  /** The first required-policies read fails so the error banner and Retry path can be tested. */
  requiredFailsOnce?: boolean;
  /** Mocks the starter template catalog so missing and unadopted rows offer `Use template`. */
  templates?: boolean;
};

const controlRecord = (control: { id: string; title: string }) => ({
  ...control, objective: "Objective.", scope: "Production systems.", ownerMemberId: actor.memberId, owner: marcus, ownerActive: true,
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01", createdByMemberId: actor.memberId,
  createdAt: "2026-12-01T09:00:00Z", revision: 1, revisedByMemberId: actor.memberId, revisedBy: marcus, revisedAt: "2026-12-01T09:00:00Z",
  evidenceCadence: "policy", evidenceInterval: null, evidenceGraceDays: null, evidenceAssigneeMemberId: null,
  evidenceAssignee: null, automatedRule: null,
});

async function fixture(page: Page, options: Options = {}) {
  const change = options.retired ? { ...changePolicy, retiredAt: "2026-12-04T08:00:00Z" } : changePolicy;
  let required: Required[] = [securityPolicy, accessRules, development, dataProtection];
  let notAdopted: Unadopted[] = [riskManagement];
  let library: Library = options.templates
    ? { ...starterLibrary, entries: [...starterLibrary.entries, starterEntry("access-control-rules", "Access control rules", "adopted", "14")] }
    : starterLibrary;
  const adoptions: unknown[] = [];
  const links: unknown[] = [];
  const unlinks: unknown[] = [];
  let policyLinks: Link[] = [changeLink, endedLink];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (!options.pagedPolicies) return route.fulfill({ json: { access: actor, policies: [developmentPolicy, change], nextBefore: null } });
    const older = new URL(route.request().url()).searchParams.get("before") === developmentPolicy.id;
    return route.fulfill({ json: older
      ? { access: actor, policies: [change], nextBefore: null }
      : { access: actor, policies: [developmentPolicy], nextBefore: developmentPolicy.id } });
  });
  let requiredFailures = options.requiredFailsOnce ? 1 : 0;
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, async (route) => {
    await options.requiredHeld;
    if (requiredFailures > 0) {
      requiredFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({ json: { access: actor, required, notAdopted, nextAfter: null } });
  });
  if (options.templates) {
    await page.route("**/api/program/policies/templates", (route) => route.fulfill({
      json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: policyTemplates },
    }));
  }
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: options.entryAdopted ? riskAdopted(library) : library }));
  await page.route("**/api/starter-controls/adoptions", (route) => {
    adoptions.push(route.request().postDataJSON());
    required = [...required, adoptedRiskManagement];
    notAdopted = [];
    library = riskAdopted(library);
    return route.fulfill({ status: 201, json: { access: actor, adoption: {
      id: "3", libraryVersion: 2, ownerMemberId: actor.memberId, recordedByMemberId: actor.memberId, recordedAt: "2026-12-04T10:00:00Z",
      created: [{ entryId: riskManagement.starterEntryId, controlId: adoptedRiskManagement.controlId, title: adoptedRiskManagement.title }],
      notAdopted: [],
    } } });
  });
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: actor, packs: [soc2Pack], nextBefore: null } }));
  await page.route(/\/api\/framework-packs\/shipped\/[^/]+\/[^/]+\/requirements$/, (route) => route.fulfill({ json: {
    access: actor, pack: soc2Pack, counts: { noControl: 30, mapped: 3 },
    requirements: [{ identifier: "CC3.2", title: "Risk identification and analysis", parent: null, description: null, state: "mapped",
      controls: [], notAdopted: [], policies: [] }],
    unmappedCitations: [],
  } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: actor, memberIds: [actor.memberId], nextAfter: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const older = new URL(route.request().url()).searchParams.get("before") !== null;
    const page = !options.pagedControls ? { nextBefore: null, controls }
      : older ? { nextBefore: null, controls: controls.slice(0, 1) } : { nextBefore: "21", controls: controls.slice(1) };
    return route.fulfill({ json: { access: actor, nextBefore: page.nextBefore, controls: page.controls.map(controlRecord) } });
  });
  await page.route("**/api/program/policies/49/controls", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, links: policyLinks, nextBefore: null } });
    const body = route.request().postDataJSON();
    links.push(body);
    required = required.map((row) => row.controlId === "14"
      ? { ...row, status: "in_force", policies: [{ linkId: "12", linkedAt: "2026-12-04T11:00:00Z", linkedByMemberId: actor.memberId,
        linkedBy: marcus, policy: standing(changePolicy), acknowledgements: { assigned: 0, acknowledged: 0 } }] }
      : row);
    return route.fulfill({ status: 201, json: { access: actor, links: [{ ...changeLink, id: "12", controlId: "14", controlTitle: "Access control rules" }] } });
  });
  await page.route("**/api/program/policies/49/controls/9/unlink", (route) => {
    unlinks.push(route.request().postDataJSON());
    const ended = { ...changeLink, unlinkedAt: "2026-12-04T12:00:00Z", unlinkedByMemberId: actor.memberId, unlinkedBy: marcus, current: false };
    policyLinks = [ended, endedLink];
    return route.fulfill({ json: { access: actor, link: ended } });
  });
  await page.route("**/api/program/policies/49", (route) => route.fulfill({ json: {
    access: actor, policy: change, currentRevision: inForceRevision, lastPublishedRevision: inForceRevision, inForceRevision,
  } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");
  return { links, unlinks, adoptions };
}

const inForceRevision: Schemas["PolicyRevision"] = {
  policyId: "49", revision: 1, title: changePolicy.title, state: "in_force", change: null,
  content: "Every change to production is approved by someone other than its author.",
  createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah", createdBy: person("priya-shah", "Priya Shah"),
  submission: null,
  review: { decision: "approved", reason: "Ready.", reviewedAt: "2026-11-02T09:12:21Z", reviewedByMemberId: actor.memberId,
    reviewedBy: marcus, singleOperator: false },
  publication: { publishedAt: "2026-11-02T09:12:21Z", publishedByMemberId: actor.memberId, publishedBy: marcus,
    effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02", supersedesRevision: null, approvalRecorded: true },
};

function requiredTable(page: Page) {
  return page.getByRole("table", { name: "Required by the active frameworks" });
}

test("required policies list each policy control with its requirements, status and one action", { tag: "@narrow" }, async ({ page }) => {
  await fixture(page);
  const table = requiredTable(page);
  await expect(page.getByRole("heading", { name: "Required policies", exact: true })).toBeVisible();
  await expect(page.getByText("5 listed · 4 missing", { exact: true })).toBeVisible();
  const missing = table.getByRole("row").filter({ hasText: "Access control policy" });
  await expect(missing).toContainText(/SOC 2\s*·\s*Expected by auditors\s*·\s*CC6\.1/);
  await expect(missing).toContainText(/ISO\/IEC 27001\s*·\s*Required when the control is applicable\s*·\s*A\.5\.15, A\.8\.3/);
  await expect(missing).toContainText("Missing");
  await expect(missing).toContainText("No policy linked");
  const draft = table.getByRole("row").filter({ hasText: "Incident response policy" });
  await expect(draft).toContainText("Missing");
  await expect(draft).toContainText("Draft");
  await expect(draft).not.toContainText("In force");
  await expect(draft.getByRole("button", { name: "Link policy" })).toHaveCount(1);
  const inForce = table.getByRole("row").filter({ hasText: "Information security policy" });
  await expect(inForce.getByText("In force")).toHaveCount(1);
  await expect(inForce).toContainText(/SOC 2\s*·\s*Expected by auditors\s*·\s*CC2\.2/);
  await expect(inForce).toContainText(/ISO\/IEC 27001\s*·\s*Required\s*·\s*A\.5\.1/);
  const dataProtectionRow = table.getByRole("row").filter({ hasText: "Data protection policy" });
  await expect(dataProtectionRow).toContainText(/GDPR\s*·\s*Required when proportionate\s*·\s*ART-24/);
  await expect(inForce).toContainText("Revision 1");
  await expect(inForce).toContainText("4 of 6");
  await expect(inForce.getByRole("button", { name: "Link policy" })).toHaveCount(0);
  const action = await missing.getByRole("button", { name: "Link policy", exact: true }).boundingBox();
  expect(action!.x + action!.width).toBeLessThanOrEqual(page.viewportSize()!.width);
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await expect(page.locator("main code")).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("required policies arriving move nothing already on screen", { tag: ["@narrow", "@tablet"] }, async ({ page, browserName }) => {
  test.skip(browserName !== "chromium", "Only Chromium reports layout shifts.");
  let release!: () => void;
  await fixture(page, { requiredHeld: new Promise<void>((resolve) => { release = resolve; }) });
  await expect(page.getByRole("heading", { name: "Required policies", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toBeVisible();
  const layoutShift = await observeLayoutShift(page);
  release();
  await expect(requiredTable(page)).toBeVisible();
  await expect(page.getByRole("region", { name: "All policies", exact: true })).toBeVisible();
  expect(await layoutShift()).toBe(0);
});

function riskRow(page: Page) {
  return requiredTable(page).getByRole("row").filter({ hasText: "Risk management policy" });
}

function startFlow(page: Page) {
  return page.getByRole("dialog", { name: "Add starter controls" });
}

/** Opens the flow on the Risk management row, moves to the owner step and creates its control. */
async function createFromRow(page: Page) {
  const add = riskRow(page).getByRole("button", { name: "Add control", exact: true });
  await add.click();
  const drawer = startFlow(page);
  await expect(drawer.getByRole("checkbox", { name: /^Risk management policy/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await drawer.getByRole("button", { name: "Create 1 control", exact: true }).click();
  await expect(drawer.getByText("1 control created")).toBeVisible();
  return { drawer, add };
}

test("a listed policy whose starter control is not adopted is missing and adds that starter control", async ({ page }) => {
  await fixture(page);
  const row = riskRow(page);
  await expect(row).toContainText("Missing");
  await expect(row).toContainText(/SOC 2\s*·\s*Expected by auditors\s*·\s*CC3\.2/);
  await expect(row).toContainText(/ISO\/IEC 27001\s*·\s*Required\s*·\s*6\.1\.2/);
  await expect(row.getByRole("button", { name: "Link policy" })).toHaveCount(0);
  const add = row.getByRole("button", { name: "Add control", exact: true });
  await add.click();
  const drawer = startFlow(page);
  await expect(drawer.getByRole("checkbox", { name: /^Risk management policy/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(add).toBeFocused();
});

test("the flow opened from a row offers and records only that row's starter control", async ({ page }) => {
  const { adoptions } = await fixture(page);
  await riskRow(page).getByRole("button", { name: "Add control", exact: true }).click();
  const drawer = startFlow(page);
  await expect(drawer.getByRole("checkbox")).toHaveCount(1);
  await expect(drawer.getByRole("checkbox", { name: /^Change management policy/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(drawer.getByText("recorded as not adopted", { exact: false })).toHaveCount(0);
  await expect(drawer.getByText(/^Creates 1 control mapped to /)).toBeVisible();
  await drawer.getByRole("button", { name: "Create 1 control", exact: true }).click();
  await expect(drawer.getByText("1 control created")).toBeVisible();
  expect(adoptions).toHaveLength(1);
  expect(adoptions[0]).toMatchObject({ entryIds: ["risk-management-policy"], shownEntryIds: ["risk-management-policy"] });
});

test("a row whose starter control is no longer offered says so and offers nothing else", async ({ page }) => {
  const { adoptions } = await fixture(page, { entryAdopted: true });
  const add = riskRow(page).getByRole("button", { name: "Add control", exact: true });
  await add.click();
  const drawer = startFlow(page);
  await expect(drawer.getByRole("heading", { name: "No longer offered" })).toBeVisible();
  await expect(drawer.getByRole("checkbox")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Select all", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toHaveCount(0);
  await expect(drawer.getByText(/\d+ of \d+ selected/)).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Choose frameworks", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Back", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Cancel", exact: true })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Close", exact: true }).filter({ hasText: "Close" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  await expect(add).toBeFocused();
  expect(adoptions).toEqual([]);
});

test("closing the drawer opened from a row asks before discarding a changed selection", async ({ page }) => {
  await fixture(page);
  const add = riskRow(page).getByRole("button", { name: "Add control", exact: true });
  await add.click();
  const drawer = startFlow(page);
  await drawer.getByRole("checkbox", { name: /^Risk management policy/ }).uncheck();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(add).toBeFocused();
});

test("the review's link to the requirements takes the person out of the flow from a policy row", async ({ page }) => {
  await fixture(page);
  const { drawer } = await createFromRow(page);
  await drawer.getByRole("link", { name: "See the requirements" }).click();
  await expect(page).toHaveURL(/\/frameworks\?.*pack=shipped(\/|%2F)aicpa-soc2-security/);
  await expect(drawer).toHaveCount(0);
});

test("after a row's flow creates its control, closing it puts focus on that row's new action", async ({ page }) => {
  await fixture(page);
  const { drawer } = await createFromRow(page);
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(drawer).toHaveCount(0);
  await expect(riskRow(page).getByRole("button", { name: "Add control" })).toHaveCount(0);
  await expect(riskRow(page).getByRole("button", { name: "Link policy", exact: true })).toBeFocused();
});

test("the required table needs no sideways scroll and keeps every action in view", { tag: ["@narrow", "@tablet"] }, async ({ page }, info) => {
  await fixture(page, { templates: true });
  const table = requiredTable(page);
  await expect(table.getByRole("button", { name: "Add control", exact: true })).toBeVisible();
  await expect(table.getByRole("button", { name: "Use template", exact: true }).first()).toBeVisible();
  const widths = info.project.use.viewport?.width === 1440 ? [1440, 1280] : [info.project.use.viewport!.width];
  for (const width of widths) {
    await page.setViewportSize({ width, height: 900 });
    const fit = await table.evaluate((element) => {
      const scroller = element.closest<HTMLElement>('[role="group"]')!;
      const bounds = scroller.getBoundingClientRect();
      const actions = [...element.querySelectorAll("button")].filter((button) =>
        /^(Add control|Link policy|New policy|Use template)$/.test(button.textContent?.trim() ?? ""));
      const templates = actions.filter((button) => button.textContent?.trim() === "Use template");
      return {
        overflow: scroller.scrollWidth - scroller.clientWidth,
        actions: actions.length,
        templates: templates.length,
        outside: actions.filter((button) => {
          const box = button.getBoundingClientRect();
          return box.left < bounds.left - 1 || box.right > bounds.right + 1 || button.scrollWidth > button.clientWidth + 1;
        }).length,
      };
    });
    expect(fit.actions, `actions at ${width}`).toBeGreaterThan(0);
    expect(fit.templates, `Use template actions at ${width}`).toBeGreaterThan(0);
    expect(fit.overflow, `sideways scroll at ${width}`).toBeLessThanOrEqual(0);
    expect(fit.outside, `actions outside the table at ${width}`).toBe(0);
  }
});

test("linking a policy from a missing row records the link and the row reads in force", async ({ page }) => {
  const { links } = await fixture(page);
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
  await row.getByRole("button", { name: "Link policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Link policy" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByText("Choose a policy.", { exact: true })).toBeVisible();
  expect(links).toEqual([]);
  await drawer.getByRole("button", { name: /^Policy/ }).click();
  await page.getByRole("option", { name: new RegExp(changePolicy.title) }).click();
  await drawer.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect.poll(() => links.length).toBe(1);
  expect(links[0]).toMatchObject({ workspaceId: actor.workspaceId, memberId: actor.memberId, controlIds: ["14"] });
  await expect(drawer).toHaveCount(0);
  await expectOneToastOnly(page);
  await expect(row).toContainText("In force");
  await expect(row).toContainText("Revision 1");
});

test("the drawer opened from a row names its control before that control's page is loaded", async ({ page }) => {
  const { links } = await fixture(page, { pagedControls: true });
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
  await row.getByRole("button", { name: "Link policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Link policy" });
  await expect(drawer.getByRole("button", { name: "Load more controls" })).toBeVisible();
  await expect(drawer).toContainText("Access control rules");
  await drawer.getByRole("button", { name: /^Policy/ }).click();
  await page.getByRole("option", { name: new RegExp(changePolicy.title) }).click();
  await drawer.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect.poll(() => links.length).toBe(1);
  expect(links[0]).toMatchObject({ controlIds: ["14"] });
});

test("the policy picker offers every policy, not only the ones the register has loaded", async ({ page }) => {
  await fixture(page, { pagedPolicies: true });
  await expect(page.getByRole("table", { name: "Policies", exact: true })).not.toContainText(changePolicy.title);
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
  await row.getByRole("button", { name: "Link policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Link policy" });
  await drawer.getByRole("button", { name: /^Policy/ }).click();
  await expect(page.getByRole("option", { name: new RegExp(changePolicy.title) })).toBeVisible();
  await expect(page.getByRole("option", { name: new RegExp(developmentPolicy.title) })).toBeVisible();
});

test("a retired policy's links can still be ended", async ({ page }) => {
  const { unlinks } = await fixture(page, { retired: true });
  await page.getByRole("table", { name: "Policies", exact: true }).getByRole("button", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("button", { name: "Controls", exact: true }).click();
  const linked = page.getByRole("table", { name: "Linked controls" });
  await expect(page.getByRole("button", { name: "Link controls" })).toBeDisabled();
  await linked.getByRole("button", { name: "More actions for Independent approval of production changes" }).click();
  await page.getByRole("menuitem", { name: "Unlink" }).click();
  await expect.poll(() => unlinks.length).toBe(1);
});

test("a policy shows the controls it supports with their requirements and keeps unlinked ones as history", { tag: "@narrow" }, async ({ page }) => {
  const { unlinks } = await fixture(page);
  await page.getByRole("table", { name: "Policies", exact: true }).getByRole("button", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("button", { name: "Controls", exact: true }).click();
  const linked = page.getByRole("table", { name: "Linked controls" });
  await expect(linked).toContainText("Independent approval of production changes");
  await expect(linked).toContainText("CC8.1");
  await expect(linked).toContainText("A.8.32");
  const earlier = page.getByRole("region", { name: "Earlier links" });
  await expect(earlier).toContainText("Access control rules");
  await linked.getByRole("button", { name: "More actions for Independent approval of production changes" }).click();
  await page.getByRole("menuitem", { name: "Unlink" }).click();
  await expect.poll(() => unlinks.length).toBe(1);
  expect(unlinks[0]).toMatchObject({ workspaceId: actor.workspaceId, memberId: actor.memberId });
  await expectOneToastOnly(page);
  await expect(page.getByRole("heading", { name: "Not linked to a control" })).toBeVisible();
  await expect(earlier).toContainText("Independent approval of production changes");
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("a failed required-policies load shows a titled error banner and Retry loads the table", async ({ page }) => {
  await fixture(page, { requiredFailsOnce: true });
  const region = page.getByRole("region", { name: "Required policies", exact: true });
  await expect(region.getByRole("alert").getByRole("heading", { level: 3 })).toBeVisible();
  await region.getByRole("button", { name: "Retry", exact: true }).click();
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
  await expect(row.getByRole("button", { name: "Link policy", exact: true })).toBeVisible();
});

test(
  "selecting a required policy's InlineFacts supporting line never includes a separator",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    await fixture(page);
    const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
    const lines = row.locator(".oc-facts-line");
    await expect(lines.first()).toBeVisible();
    const lineCount = await lines.count();
    expect(lineCount).toBeGreaterThan(0);

    for (let i = 0; i < lineCount; i += 1) {
      const line = lines.nth(i);
      const facts = line.locator(".oc-fact");
      const factCount = await facts.count();
      expect(factCount).toBeGreaterThanOrEqual(2);
      const factTexts: string[] = [];
      for (let j = 0; j < factCount; j += 1) {
        const text = (await facts.nth(j).textContent())?.trim() ?? "";
        expect(text.length).toBeGreaterThan(0);
        expect(text).not.toContain("·");
        factTexts.push(text);
      }

      const selected = await line.evaluate((element) => {
        const selection = window.getSelection();
        if (!selection) return "";
        const range = document.createRange();
        range.selectNodeContents(element);
        selection.removeAllRanges();
        selection.addRange(range);
        const text = selection.toString();
        selection.removeAllRanges();
        return text;
      });
      for (const text of factTexts) expect(selected).toContain(text);
      expect(selected).not.toContain("·");
      expect(await line.ariaSnapshot()).not.toContain("·");
    }
  },
);
