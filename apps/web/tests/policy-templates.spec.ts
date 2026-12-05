import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type Required = Schemas["RequiredPolicy"];
type Standing = Schemas["PolicyStanding"];
type Requirement = Schemas["LinkedRequirement"];
type Template = Schemas["PolicyTemplate"];
type Library = Schemas["StarterLibrary"];
type Entry = Schemas["OfferedEntry"];

const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const marcus = person(actor.memberId, "Marcus Lee");
const soc2 = (identifier: string): Requirement =>
  ({ framework: "aicpa-soc2-security", edition: "2017", packName: "SOC 2", identifier, title: "" });

const incidentText = "Incident Response Policy\n\nOwner: [Policy Owner]\nEffective: [Effective Date]\n\nReport every incident to [Security Contact].";
const template = (id: string, title: string, purpose: string, starterControls: string[], placeholders: string[], content: string): Template => ({
  id, title, purpose, content, placeholders, starterControls, shippedPrimaryStarterControl: starterControls[0] ?? null,
  inShippedRequiredPolicies: true, ownerRole: "Security lead", scope: "The whole organization.", sectionOutline: ["Purpose"], sources: [],
  frameworkMappings: [{ framework: "aicpa-soc2-security", edition: "2017", need: "expected_by_auditors", inShippedPack: true,
    basis: "Shipped requiredPolicies entry", requirements: ["CC7.3", "CC7.4"] }],
});
const incident = template("incident-response-policy", "Incident Response Policy", "How security incidents are reported, handled and reviewed.",
  ["incident-response", "incident-review"], ["[Policy Owner]", "[Effective Date]", "[Security Contact]"], incidentText);
const risk = template("risk-management-policy", "Risk Management Policy", "How risks are identified, rated and treated.",
  ["risk-management-policy"], ["[Risk Owner]"], "Risk Management Policy\n\nOwner: [Risk Owner]");
const security = template("information-security-policy", "Information Security Policy", "What the organization protects and why.",
  ["security-policy"], ["[Organization Name]"], "Information Security Policy\n\n[Organization Name] protects its information.");
const access = template("access-control-policy", "Access Control Policy", "Who may reach which systems.",
  ["access-control-rules"], ["[Access Owner]"], "Access Control Policy\n\n[Access Owner] approves access.");
const catalog = [incident, risk, security, access];

const entry = (id: string, title: string, status: Entry["status"], controlId: string | null): Entry => ({
  id, title, objective: "The policy is written, approved and reviewed every year.", scope: "The whole program.",
  evidenceType: "policy", reviewInterval: "yearly", evidence: { evidenceCadence: "policy" }, status, controlId,
  mappings: [{ framework: "aicpa-soc2-security", edition: "2017", requirements: ["CC7.3"] }],
});
const library: Library = {
  access: actor, version: 10, name: "Open Compliance starter controls", note: "Written by the Open Compliance project.",
  packs: [{ framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2", active: true }],
  entries: [
    entry("incident-response", "Incident response plan", "adopted", "18"),
    entry("incident-review", "Post-incident review", "available", null),
    entry("risk-management-policy", "Risk management policy", "available", null),
    entry("security-policy", "Information security policy", "adopted", "11"),
    entry("access-control-rules", "Access control rules", "adopted", "14"),
  ],
  mappingUpdates: [],
};

const created = (id: string, title: string, state: Policy["currentState"] = "draft"): Policy => ({
  id, title, currentRevision: 1, currentState: state, latestPublishedRevision: null, lastPublishedAt: null,
  createdAt: "2026-12-06T09:00:00Z", createdByMemberId: actor.memberId, createdBy: marcus, ownerMemberId: actor.memberId, owner: marcus,
  reviewIntervalMonths: null, inForceRevision: null, effectiveFrom: null, nextReviewOn: null, reviewDue: false, retiredAt: null,
});
const standing = (policy: Policy): Standing => ({
  policyId: policy.id, title: policy.title, state: policy.currentState, currentRevision: policy.currentRevision,
  inForceRevision: policy.inForceRevision, nextReviewOn: policy.nextReviewOn, reviewDue: policy.reviewDue,
});
const revisionOf = (policy: Policy, content: string): Revision => ({
  policyId: policy.id, revision: 1, title: policy.title, state: "draft", change: null, content, createdAt: policy.createdAt,
  createdByMemberId: actor.memberId, createdBy: marcus, submission: null, review: null, publication: null,
});
const draftLink = (policy: Policy) => ({
  linkId: "3", linkedAt: "2026-12-05T10:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus, policy: standing(policy),
  acknowledgements: null,
});

const accessDraft = created("30", "Access Control Policy");
const securityInForce: Policy = {
  ...created("40", "Information Security Policy", "in_force"), latestPublishedRevision: 1, lastPublishedAt: "2026-11-02T09:12:21Z",
  inForceRevision: 1, effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02",
};
const incidentRow: Required = {
  title: "Incident response policy", needs: [{ framework: "aicpa-soc2-security", edition: "2017", packName: "SOC 2", need: "expected_by_auditors" }],
  controlId: "18", controlTitle: "Incident response plan", controlRevision: 1, status: "missing",
  requirements: [soc2("CC7.3")], policies: [],
};
const securityRow: Required = {
  ...incidentRow, title: "Information security policy", controlId: "11", controlTitle: "Information security policy", status: "in_force",
  policies: [{ ...draftLink(securityInForce), linkId: "5", acknowledgements: { assigned: 6, acknowledged: 4 } }],
};
const accessRow: Required = {
  ...incidentRow, title: "Access control policy", controlId: "14", controlTitle: "Access control rules", policies: [draftLink(accessDraft)],
};
const riskUnadopted = {
  title: "Risk management policy", starterEntryId: "risk-management-policy", needs: incidentRow.needs, requirements: [soc2("CC3.2")],
};

type Options = {
  /** The templates endpoint refuses the member. */
  refused?: boolean;
  /** The templates endpoint answers for another workspace. */
  otherWorkspace?: boolean;
  /** The first request to link the new draft to its controls fails. */
  linkFailsOnce?: boolean;
  /** The placeholders the server lists when it refuses a submit. */
  listed?: string[];
};

async function fixture(page: Page, options: Options = {}) {
  const policies: Policy[] = [securityInForce, accessDraft];
  let required: Required[] = [securityRow, accessRow, incidentRow];
  const creates: Record<string, unknown>[] = [];
  const links: Record<string, unknown>[] = [];
  const submits: unknown[] = [];
  let newPolicy: Policy | undefined;
  let linkFailures = options.linkFailsOnce ? 1 : 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: actor, memberIds: [actor.memberId], nextAfter: null } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const replay = creates.some(({ requestId }) => requestId === body.requestId);
    creates.push(body);
    if (!replay) {
      newPolicy = created("60", String(body.title));
      policies.unshift(newPolicy);
    }
    return route.fulfill({ status: replay ? 200 : 201, json: { access: actor, revision: revisionOf(newPolicy!, String(body.content)) } });
  });
  await page.route("**/api/program/policies/templates", (route) => {
    if (options.refused) return route.fulfill({ status: 403, json: { error: "forbidden" } });
    return route.fulfill({ json: { access: options.otherWorkspace ? { ...actor, workspaceId: "other" } : actor,
      licenceNote: "Licence.", sourceNote: "Sources.", templates: catalog } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required, notAdopted: [riskUnadopted], nextAfter: null } }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: library }));
  await page.route("**/api/program/policies/60", (route) => route.fulfill({ json: {
    access: actor, policy: newPolicy, currentRevision: revisionOf(newPolicy!, String(creates[0]?.content)),
    lastPublishedRevision: null, inForceRevision: null,
  } }));
  await page.route("**/api/program/policies/60/controls", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, links: [], nextBefore: null } });
    const body = route.request().postDataJSON() as { controlIds: string[]; requestId: string };
    links.push(body);
    if (linkFailures > 0) {
      linkFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    required = required.map((row) => (body.controlIds.includes(row.controlId) ? { ...row, policies: [draftLink(newPolicy!)] } : row));
    return route.fulfill({ status: 201, json: { access: actor, links: body.controlIds.map((controlId, index) => ({
      id: String(20 + index), policy: standing(newPolicy!), controlId, controlTitle: library.entries.find((item) => item.controlId === controlId)!.title,
      policyRevision: 1, controlRevision: 1, linkedAt: "2026-12-06T09:01:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
      unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null, requirements: [], current: true,
    })) } });
  });
  await page.route("**/api/program/policies/60/revisions/1/submit", (route) => {
    submits.push(route.request().postDataJSON());
    return route.fulfill({ status: 422, json: { error: "policy_has_placeholders",
      placeholders: options.listed ?? ["[Policy Owner]", "[Effective Date]", "[Security Contact]"] } });
  });
  await page.goto("/?view=policies");
  return { creates, links, submits };
}

function requiredTable(page: Page) {
  return page.getByRole("table", { name: "Required by the active frameworks" });
}

function row(page: Page, text: string) {
  return requiredTable(page).getByRole("row").filter({ hasText: text });
}

function drawer(page: Page) {
  return page.getByRole("dialog", { name: "Start from a template" });
}

test("a row with no policy linked offers its template, and a row that has one does not", { tag: "@matrix" }, async ({ page }) => {
  await fixture(page);
  await expect(row(page, "Incident response plan").getByRole("button", { name: "Use template", exact: true })).toHaveCount(1);
  const unadopted = row(page, "Risk management policy");
  await expect(unadopted.getByRole("button", { name: "Add control", exact: true })).toHaveCount(1);
  await expect(unadopted.getByRole("button", { name: "Use template", exact: true })).toHaveCount(1);
  await expect(row(page, "Access control rules")).toContainText("Draft");
  await expect(row(page, "Access control rules").getByRole("button", { name: "Use template" })).toHaveCount(0);
  await expect(row(page, "Information security policy").getByRole("button", { name: "Use template" })).toHaveCount(0);
});

test("a row's template makes a linked draft, lists the controls it could not link, and the row then reads draft", { tag: "@matrix" }, async ({ page }) => {
  const { creates, links } = await fixture(page);
  const incidentRowButtons = row(page, "Incident response plan");
  await incidentRowButtons.getByRole("button", { name: "Use template", exact: true }).click();
  const dialog = drawer(page);
  await expect(dialog.getByRole("button", { name: /^Template/ })).toContainText("Incident Response Policy");
  await expect(dialog).toContainText("How security incidents are reported, handled and reviewed.");
  await expect(dialog.getByText("Placeholders to fill in")).toBeVisible();
  await expect(dialog.getByText("3", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("list", { name: "Controls the draft is linked to" })).toContainText("Incident response plan");
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Post-incident review");
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).not.toContainText("Incident response plan");
  expect(creates).toEqual([]);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 2 })).toBeVisible();
  expect(creates).toHaveLength(1);
  expect(creates[0]).toMatchObject({ workspaceId: actor.workspaceId, memberId: actor.memberId, title: incident.title, content: incident.content });
  expect(links).toHaveLength(1);
  expect(links[0]).toMatchObject({ controlIds: ["18"] });
  await expectOneToastOnly(page);
  await expect(page.getByText("3 placeholders to fill in before you submit this draft.")).toBeVisible();
  await expect(page.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Post-incident review");
  await expect(page.getByText("[Security Contact]").first()).toBeVisible();
  await page.getByRole("navigation", { name: "Policy navigation" }).getByText("Policies", { exact: true }).click();
  await expect(row(page, "Incident response plan")).toContainText("Draft");
  await expect(row(page, "Incident response plan").getByRole("button", { name: "Use template" })).toHaveCount(0);
});

test("a template none of whose controls are adopted still makes the draft and links nothing", async ({ page }) => {
  const { creates, links } = await fixture(page);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  await expect(dialog.getByText("Choose a template.", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Risk Management Policy" }).click();
  await expect(dialog).toContainText("None of its controls are added yet.");
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Risk management policy");
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Risk Management Policy", level: 2 })).toBeVisible();
  expect(creates).toHaveLength(1);
  expect(links).toEqual([]);
  await expect(page.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Risk management policy");
});

test("closing the drawer with a template chosen asks before discarding it, and creates nothing", async ({ page }) => {
  const { creates } = await fixture(page);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Incident Response Policy" }).click();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start from template", exact: true })).toBeFocused();
  expect(creates).toEqual([]);
});

test("a link that fails after the draft was saved is retried without a second draft", async ({ page }) => {
  const { creates, links } = await fixture(page, { linkFailsOnce: true });
  await row(page, "Incident response plan").getByRole("button", { name: "Use template", exact: true }).click();
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(dialog.getByText("The draft was saved, but it could not be linked to its controls.", { exact: false })).toBeVisible();
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 2 })).toBeVisible();
  expect(creates).toHaveLength(2);
  expect(creates[1]?.requestId).toBe(creates[0]?.requestId);
  expect(links).toHaveLength(2);
  expect(links[1]?.requestId).toBe(links[0]?.requestId);
});

test("submitting a draft that still has placeholders is refused and the server's list is shown", async ({ page }) => {
  const { submits } = await fixture(page, { listed: ["[Policy Owner]", "[Security Contact]"] });
  await row(page, "Incident response plan").getByRole("button", { name: "Use template", exact: true }).click();
  await drawer(page).getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 2 })).toBeVisible();
  await page.getByRole("button", { name: "Submit for review", exact: true }).click();
  const refusal = page.getByRole("alert").filter({ hasText: "still in this draft" });
  await expect(refusal).toContainText("2 placeholders are still in this draft.");
  const listed = refusal.getByRole("list", { name: "Placeholders still in the draft" });
  await expect(listed.getByRole("listitem")).toHaveText(["[Policy Owner]", "[Security Contact]"]);
  expect(submits).toHaveLength(1);
  await expect(page.getByText("submitted for review")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Submit for review", exact: true })).toBeEnabled();
  await refusal.getByRole("button", { name: "New draft revision" }).click();
  await expect(page.getByRole("dialog", { name: "New draft revision" })).toBeVisible();
  await expect(refusal).toHaveCount(0);
});

test("a template list the server refuses opens no way to create a draft", async ({ page }) => {
  const { creates } = await fixture(page, { refused: true });
  await expect(requiredTable(page)).toContainText("Incident response plan");
  await expect(page.getByRole("button", { name: "Use template" })).toHaveCount(0);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await expect(dialog.getByText("Could not load the templates.")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  expect(creates).toEqual([]);
});

test("templates read for another workspace are not offered", async ({ page }) => {
  const { creates } = await fixture(page, { otherWorkspace: true });
  await expect(requiredTable(page)).toContainText("Incident response plan");
  await expect(page.getByRole("button", { name: "Use template" })).toHaveCount(0);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await expect(dialog.getByText("Could not load the templates.")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  expect(creates).toEqual([]);
});
