import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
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
const endedLink: Link = {
  ...changeLink, id: "6", controlId: "14", controlTitle: "Access control rules", linkedAt: "2026-11-20T09:00:00Z",
  unlinkedAt: "2026-11-25T09:00:00Z", unlinkedByMemberId: actor.memberId, unlinkedBy: marcus, current: false,
  requirements: [soc2("CC6.1", "Logical access security")],
};
const controls = [
  { id: "14", title: "Access control rules" },
  { id: "21", title: "Independent approval of production changes" },
];

const riskAdopted = (set: Library): Library => ({
  ...set,
  entries: set.entries.map((entry): Entry => (entry.id === riskManagement.starterEntryId ? { ...entry, status: "adopted" } : entry)),
});
const adoptedRiskManagement: Required = {
  title: "Risk management policy", needs: riskManagement.needs, controlId: "40", controlTitle: "Risk management policy",
  controlRevision: 1, status: "missing", requirements: riskManagement.requirements, policies: [],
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

async function fixture(page: Page) {
  let required: Required[] = [securityPolicy, accessRules, development, dataProtection];
  let notAdopted: Unadopted[] = [riskManagement];
  let library: Library = starterLibrary;
  const adoptions: unknown[] = [];
  const links: unknown[] = [];
  const unlinks: unknown[] = [];
  let policyLinks: Link[] = [changeLink, endedLink];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies: [developmentPolicy, changePolicy], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required, notAdopted, nextAfter: null } }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: library }));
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
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: actor, memberIds: [actor.memberId], nextAfter: null },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, nextBefore: null, controls: controls.map(controlRecord) } }));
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
    access: actor, policy: changePolicy, currentRevision: inForceRevision, lastPublishedRevision: inForceRevision, inForceRevision,
  } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");
  return { links, unlinks, adoptions };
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

test("a policy shows the controls it supports with their requirements and keeps unlinked ones as history", async ({ page }) => {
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
});
