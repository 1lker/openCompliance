import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { expectOneToastOnly, notifications } from "./support/toast";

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
/** The server's answer to Undo. Its date, linker and revisions differ from the row that was unlinked, so the test sees which one the row shows. */
const serverRestored: Link = {
  ...changeLink, policyRevision: 3, controlRevision: 2, linkedAt: "2026-10-14T09:00:00Z",
  linkedByMemberId: "priya-shah", linkedBy: person("priya-shah", "Priya Shah"),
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
  /** The first required-policies read fails so the error banner and Retry path can be tested. */
  requiredFailsOnce?: boolean;
  /** Where the page opens; the Policies register by default. */
  path?: string;
};

const controlRecord = (control: { id: string; title: string }) => ({
  ...control, objective: "Objective.", scope: "Production systems.", ownerMemberId: actor.memberId, owner: marcus, ownerActive: true,
  applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01", createdByMemberId: actor.memberId,
  createdAt: "2026-12-01T09:00:00Z", revision: 1, revisedByMemberId: actor.memberId, revisedBy: marcus, revisedAt: "2026-12-01T09:00:00Z",
  evidenceCadence: "policy", evidenceInterval: null, evidenceGraceDays: null, evidenceAssigneeMemberId: null,
  evidenceAssignee: null, automatedRule: null,
});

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

async function fixture(page: Page, options: Options = {}) {
  const change = options.retired ? { ...changePolicy, retiredAt: "2026-12-04T08:00:00Z" } : changePolicy;
  let required: Required[] = [securityPolicy, accessRules, development, dataProtection];
  let notAdopted: Unadopted[] = [riskManagement];
  let library: Library = starterLibrary;
  const adoptions: unknown[] = [];
  const links: unknown[] = [];
  const unlinks: unknown[] = [];
  let policyLinks: Link[] = [changeLink, endedLink];
  const restores: unknown[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (new URL(route.request().url()).searchParams.get("q")) return route.fulfill({ json: { access: actor, policies: [], nextBefore: null } });
    if (!options.pagedPolicies) return route.fulfill({ json: { access: actor, policies: [developmentPolicy, change], nextBefore: null } });
    const older = new URL(route.request().url()).searchParams.get("before") === developmentPolicy.id;
    return route.fulfill({ json: older
      ? { access: actor, policies: [change], nextBefore: null }
      : { access: actor, policies: [developmentPolicy], nextBefore: developmentPolicy.id } });
  });
  let requiredFailures = options.requiredFailsOnce ? 1 : 0;
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) => {
    if (requiredFailures > 0) {
      requiredFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({ json: { access: actor, required, notAdopted, nextAfter: null } });
  });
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
    const pageData = !options.pagedControls ? { nextBefore: null, controls }
      : older ? { nextBefore: null, controls: controls.slice(0, 1) } : { nextBefore: "21", controls: controls.slice(1) };
    return route.fulfill({ json: { access: actor, nextBefore: pageData.nextBefore, controls: pageData.controls.map(controlRecord) } });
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
  await page.route("**/api/program/policies/49/controls/9/restore", (route) => {
    restores.push(route.request().postDataJSON());
    policyLinks = [serverRestored, endedLink];
    return route.fulfill({ json: { access: actor, link: serverRestored } });
  });
  await page.route("**/api/program/policies/49", (route) => route.fulfill({ json: {
    access: actor, policy: change, currentRevision: inForceRevision, lastPublishedRevision: inForceRevision, inForceRevision,
  } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto(options.path ?? "/policies?tab=required");
  return { links, unlinks, restores, adoptions };
}

function requiredTable(page: Page) {
  return page.getByRole("table", { name: "Required by the active frameworks" });
}

function riskRow(page: Page) {
  return requiredTable(page).getByRole("row").filter({ hasText: "Risk management policy" });
}

function startFlow(page: Page) {
  return page.getByRole("dialog", { name: "Add starter controls" });
}

/** A missing row's one action, a visible button named for its row ("Link policy: Access control policy"). */
function rowAction(page: Page, title: string, action: string) {
  return requiredTable(page).getByRole("row").filter({ hasText: title })
    .getByRole("button", { name: `${action}: ${title}`, exact: true });
}

async function clickRowAction(page: Page, title: string, action: string) {
  await rowAction(page, title, action).click();
}

/** Opens the flow on the Risk management row, moves to the owner step and creates its control. */
async function createFromRow(page: Page) {
  const menu = rowAction(page, "Risk management policy", "Add control");
  await clickRowAction(page, "Risk management policy", "Add control");
  const drawer = startFlow(page);
  await expect(drawer.getByRole("checkbox", { name: /^Risk management policy/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await drawer.getByRole("button", { name: "Create 1 control", exact: true }).click();
  await expect(drawer.getByText("1 control created")).toBeVisible();
  return { drawer, menu };
}

test("required policies list each policy control with its requirements, status and action", async ({ page }) => {
  await fixture(page);
  const table = requiredTable(page);
  await expect(page.getByRole("link", { name: "Required", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByText("4 missing of 5", { exact: true })).toBeVisible();
  const missing = table.getByRole("row").filter({ hasText: "Access control policy" });
  await expect(missing).toContainText(/SOC 2[^,]*CC6\.1, ISO\/IEC 27001[^·]*A\.5\.15, A\.8\.3/);
  await expect(missing).toContainText("Expected by auditors, Required when the control is applicable");
  await expect(missing).toContainText("Missing");
  await expect(missing).toContainText("No review date");
  await expect(rowAction(page, "Access control policy", "Link policy")).toBeVisible();
  const draft = table.getByRole("row").filter({ hasText: "Incident response policy" });
  await expect(draft).toContainText("Missing");
  await expect(draft).toContainText("Draft");
  await expect(draft).not.toContainText("In force");
  await expect(rowAction(page, "Incident response policy", "Link policy")).toBeVisible();
  const inForce = table.getByRole("row").filter({ hasText: "Information security policy" });
  await expect(inForce.getByText("In force")).toHaveCount(1);
  await expect(inForce).toContainText(/SOC 2[^,]*CC2\.2, ISO\/IEC 27001[^·]*A\.5\.1/);
  const dataProtectionRow = table.getByRole("row").filter({ hasText: "Data protection policy" });
  await expect(dataProtectionRow).toContainText("ART-24");
  await expect(dataProtectionRow).toContainText("Required when proportionate");
  await expect(inForce).toContainText("Revision 1");
  await expect(inForce.getByRole("button")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
});

test("a required policy that is in force reads as a good outcome and a missing one as an action to take", async ({ page }) => {
  await fixture(page);
  const statusOf = (title: string) => requiredTable(page).getByRole("row").filter({ hasText: title }).locator("[data-status-form]").first();
  await expect(statusOf("Information security policy")).toHaveAttribute("data-status-form", "done");
  await expect(statusOf("Access control policy")).toHaveAttribute("data-status-form", "attention");
});

test("an unadopted row's starter-control flow guards discard, creates only that row's control, and focuses its row menu with Link policy", async ({ page }) => {
  const { adoptions } = await fixture(page);
  const row = riskRow(page);
  await expect(row).toContainText("Missing");
  await expect(row).toContainText(/SOC 2[^,]*CC3\.2, ISO\/IEC 27001[^·]*6\.1\.2/);

  // Clean cancel restores focus to the row's action without prompting to discard.
  const menu = rowAction(page, "Risk management policy", "Add control");
  await expect(rowAction(page, "Risk management policy", "Link policy")).toHaveCount(0);
  await menu.click();
  const drawer = startFlow(page);
  await expect(drawer.getByRole("checkbox", { name: /^Risk management policy/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(menu).toBeFocused();

  // Unchecking the pre-selected entry asks before discarding and restores focus on confirm.
  await clickRowAction(page, "Risk management policy", "Add control");
  await drawer.getByRole("checkbox", { name: /^Risk management policy/ }).uncheck();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toHaveCount(0);
  await expect(menu).toBeFocused();

  // Completing the row's flow offers and records only that row's starter control.
  await clickRowAction(page, "Risk management policy", "Add control");
  await expect(drawer.getByRole("checkbox")).toHaveCount(1);
  await expect(drawer.getByRole("checkbox", { name: /^Change management policy/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(drawer.getByText("recorded as not adopted", { exact: false })).toHaveCount(0);
  await expect(drawer.getByText(/^Creates 1 control mapped to /)).toBeVisible();
  await drawer.getByRole("button", { name: "Create 1 control", exact: true }).click();
  await expect(drawer.getByText("1 control created")).toBeVisible();
  expect(adoptions).toHaveLength(1);
  expect(adoptions[0]).toMatchObject({ entryIds: ["risk-management-policy"], shownEntryIds: ["risk-management-policy"] });

  // Closing the review puts focus on that row's action, which is now Link policy.
  await drawer.getByRole("button", { name: "Close", exact: true }).last().click();
  await expect(drawer).toHaveCount(0);
  const linkAction = rowAction(page, "Risk management policy", "Link policy");
  await expect(linkAction).toBeFocused();
  await expect(rowAction(page, "Risk management policy", "Add control")).toHaveCount(0);
});

test("a row whose starter control is no longer offered says so and offers nothing else", async ({ page }) => {
  const { adoptions } = await fixture(page, { entryAdopted: true });
  const menu = rowAction(page, "Risk management policy", "Add control");
  await clickRowAction(page, "Risk management policy", "Add control");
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
  await expect(menu).toBeFocused();
  expect(adoptions).toEqual([]);
});

test("the review's link to the requirements takes the person out of the flow from a policy row", async ({ page }) => {
  await fixture(page);
  const { drawer } = await createFromRow(page);
  await drawer.getByRole("link", { name: "See the requirements" }).click();
  await expect(page).toHaveURL(/\/frameworks\?.*pack=shipped(\/|%2F)aicpa-soc2-security/);
  await expect(drawer).toHaveCount(0);
});

test("a policy search that matches nothing keeps the Link policy action on required policies", async ({ page }) => {
  await fixture(page, { path: "/policies" });
  await page.getByRole("searchbox", { name: "Search policies" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No policies match", level: 2 })).toBeVisible();
  await page.getByRole("link", { name: "Required", exact: true }).click();
  await expect(rowAction(page, "Access control policy", "Link policy")).toBeVisible();
  await expect(rowAction(page, "Access control policy", "New policy")).toHaveCount(0);
});

test("a no-match search already in the URL keeps the Link policy action on required policies", async ({ page }) => {
  await fixture(page, { path: "/policies?tab=required&q=nothing%20like%20this" });
  await expect(rowAction(page, "Access control policy", "Link policy")).toBeVisible();
  await expect(rowAction(page, "Access control policy", "New policy")).toHaveCount(0);
});

test("linking a policy from a missing row records the link and the row reads in force", async ({ page }) => {
  const { links } = await fixture(page);
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control policy" });
  await clickRowAction(page, "Access control policy", "Link policy");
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

test("a control already linked to the policy is offered as unavailable, and neither Enter nor a press chooses it", async ({ page }) => {
  await fixture(page, { path: "/policies" });
  // The search answers as the server does, so the linked control is the first and only match of its title.
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q")?.toLowerCase();
    const matches = q ? controls.filter(({ title }) => title.toLowerCase().includes(q)) : controls;
    return route.fulfill({ json: { access: actor, nextBefore: null, controls: matches.map(controlRecord) } });
  });
  await page.getByRole("main").getByRole("link", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: changePolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  await page.getByRole("button", { name: "Link controls", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Link controls", exact: true });
  const field = drawer.getByRole("combobox", { name: /^Controls/ });
  await field.fill("Independent approval");
  // The typed search has answered: the linked control is the only option, so Enter acts on it.
  await expect(page.getByRole("option")).toHaveCount(1);
  const linked = page.getByRole("option", { name: /^Independent approval of production changes/ });
  await expect(linked).toHaveAttribute("aria-disabled", "true");
  const submit = drawer.getByRole("button", { name: "Link controls", exact: true });
  await expect(submit).toBeDisabled();
  await field.press("Enter");
  await expect(field).toHaveValue("Independent approval");
  await expect(linked).toBeVisible();
  await linked.click({ force: true });
  await expect(field).toHaveValue("Independent approval");
  await expect(linked).toBeVisible();
  await expect(submit).toBeDisabled();
});

test("the Link policy drawer names an unloaded control and offers every policy across register pages", async ({ page }) => {
  // A state filter keeps the library one paged list, so the register reads only its first page.
  const { links } = await fixture(page, { pagedControls: true, pagedPolicies: true, path: "/policies?state=draft" });
  const register = page.getByRole("table", { name: "Policies", exact: true });
  await expect(register.getByRole("link", { name: developmentPolicy.title, exact: true })).toBeVisible();
  await expect(register).not.toContainText(changePolicy.title);
  await page.getByRole("link", { name: "Required", exact: true }).click();
  await clickRowAction(page, "Access control policy", "Link policy");
  const drawer = page.getByRole("dialog", { name: "Link policy" });
  await expect(drawer).toContainText("Access control rules");
  await drawer.getByRole("button", { name: /^Policy/ }).click();
  await expect(page.getByRole("option", { name: new RegExp(developmentPolicy.title) })).toBeVisible();
  const pageTwoPolicy = page.getByRole("option", { name: new RegExp(changePolicy.title) });
  await expect(pageTwoPolicy).toBeVisible();
  await pageTwoPolicy.click();
  await drawer.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect.poll(() => links.length).toBe(1);
  expect(links[0]).toMatchObject({ controlIds: ["14"] });
});

test("a retired policy's links can still be ended after confirmation", async ({ page }) => {
  const { unlinks } = await fixture(page, { retired: true, path: "/policies" });
  // A retired policy sits in the library's folded Retired group.
  await page.getByRole("button", { name: /^Retired\s*1$/ }).click();
  await page.getByRole("main").getByRole("link", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: changePolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  const linked = page.getByRole("list", { name: "Linked controls" });
  await expect(page.getByRole("button", { name: "Link controls" })).toBeDisabled();
  await linked.getByRole("button", { name: "More actions for Independent approval of production changes" }).click();
  const unlinkItem = page.getByRole("menuitem", { name: "Unlink" });
  await expect(unlinkItem).toBeEnabled();
  await unlinkItem.click();
  // Retired policies cannot be re-linked, so Unlink asks for confirmation first.
  expect(unlinks).toHaveLength(0);
  const confirm = page.getByRole("alertdialog", { name: "Unlink Independent approval of production changes?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Unlink", exact: true }).click();
  await expect.poll(() => unlinks.length).toBe(1);
  await expect(confirm).toHaveCount(0);
});

test("unlinking a control from an active policy offers Undo and the server restores the same link", async ({ page }) => {
  const { links, unlinks, restores } = await fixture(page, { path: "/policies" });
  await page.getByRole("main").getByRole("link", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: changePolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  const linked = page.getByRole("list", { name: "Linked controls" });
  await expect(linked).toContainText("Independent approval of production changes");

  await linked.getByRole("button", { name: "More actions for Independent approval of production changes" }).click();
  await page.getByRole("menuitem", { name: "Unlink" }).click();
  await expect.poll(() => unlinks.length).toBe(1);
  await expect(page.getByRole("heading", { name: "Not linked to a control" })).toBeVisible();

  const undo = notifications(page).getByRole("button", { name: "Undo", exact: true });
  await expect(undo).toBeVisible();
  await undo.click();

  // Undo asks the server to restore the link the person ended, naming that unlink; it never makes a new link.
  await expect.poll(() => restores.length).toBe(1);
  const { requestId } = unlinks[0] as { requestId: string };
  expect(restores[0]).toEqual({ workspaceId: actor.workspaceId, memberId: actor.memberId, unlinkRequestId: requestId });
  expect(links).toHaveLength(0);
  // The row shows the link as the server returned it, and no ended copy is left behind.
  const row = linked.getByRole("listitem").filter({ hasText: "Independent approval of production changes" });
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("at revision 3");
  await expect(page.getByRole("region", { name: "Earlier links" })).not.toContainText("Independent approval of production changes");
});

test("a policy shows the controls it supports with their requirements and keeps unlinked ones as history", async ({ page }) => {
  const { unlinks } = await fixture(page, { path: "/policies" });
  await page.getByRole("main").getByRole("link", { name: changePolicy.title, exact: true }).click();
  await page.getByRole("dialog", { name: changePolicy.title }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  const linked = page.getByRole("list", { name: "Linked controls" });
  await expect(linked).toContainText("Independent approval of production changes");
  await expect(linked).toContainText("CC8.1");
  await expect(linked).toContainText("A.8.32");
  const earlier = page.getByRole("region", { name: "Earlier links" });
  await expect(earlier).toContainText("Access control rules");
  // A region inside a region is one step under its parent: a smaller, secondary title.
  const parentTitle = page.getByRole("heading", { name: "Controls this policy supports", level: 2 });
  const nestedTitle = earlier.getByRole("heading", { name: "Earlier links", level: 3 });
  const titleStyle = (heading: typeof parentTitle) => heading.evaluate((element) => {
    const style = getComputedStyle(element);
    return { size: parseFloat(style.fontSize), color: style.color };
  });
  const [parentStyle, nestedStyle] = [await titleStyle(parentTitle), await titleStyle(nestedTitle)];
  expect(nestedStyle.size).toBeLessThan(parentStyle.size);
  expect(nestedStyle.color).not.toBe(parentStyle.color);
  await linked.getByRole("button", { name: "More actions for Independent approval of production changes" }).click();
  await page.getByRole("menuitem", { name: "Unlink" }).click();
  await expect.poll(() => unlinks.length).toBe(1);
  expect(unlinks[0]).toMatchObject({ workspaceId: actor.workspaceId, memberId: actor.memberId });
  await expectOneToastOnly(page);
  await expect(page.getByRole("heading", { name: "Not linked to a control" })).toBeVisible();
  await expect(earlier).toContainText("Independent approval of production changes");
});

test("a failed required-policies load shows a titled error banner and Retry loads the table", async ({ page }) => {
  await fixture(page, { requiredFailsOnce: true });
  await expect(page.getByRole("alert").getByRole("heading", { level: 2, name: "Could not load the required policies" })).toBeVisible();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await retry.click();
  await expect(rowAction(page, "Access control policy", "Link policy")).toBeVisible();
});
