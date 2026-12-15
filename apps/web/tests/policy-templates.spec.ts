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

const incidentText = "Incident Response Policy\n\nOwner: [Policy Owner]\nEffective: [Effective Date]\n\nReport every incident to [Security Contact].\n\nDeny wildcard *:* policies.\n\nFirst steps:\n1. Contain the incident\n2. Tell the security lead\n\n3. Lessons learned\n\nReview each incident within a week.";
const template = (id: string, title: string, purpose: string, starterControls: string[], placeholders: string[], content: string): Template => ({
  id, title, version: 1, purpose, content, placeholders, starterControls, shippedPrimaryStarterControl: starterControls[0] ?? null,
  guidance: [`Adapt the ${title} to how your team works.`, "Name real roles, not job titles you do not have."],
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
  /** The placeholders the server lists when it refuses a submit or an approval. */
  listed?: string[];
  /** The catalog leaves out a field the server always sends. */
  malformed?: boolean;
  /** The templates endpoint fails with HTTP 500 this many times before succeeding. */
  templatesFailures?: number;
  /** The starter controls library endpoint fails with HTTP 500 this many times before succeeding. */
  libraryFailures?: number;
};

async function fixture(page: Page, options: Options = {}) {
  const policies: Policy[] = [securityInForce, accessDraft];
  let required: Required[] = [securityRow, accessRow, incidentRow];
  const creates: Record<string, unknown>[] = [];
  const links: Record<string, unknown>[] = [];
  const submits: unknown[] = [];
  const reviews: unknown[] = [];
  const revisions: Record<string, unknown>[] = [];
  const stock: Library = structuredClone(library);
  const listed = options.listed ?? ["[Policy Owner]", "[Effective Date]", "[Security Contact]"];
  let newPolicy: Policy | undefined;
  let latest = { revision: 1, title: "", content: "", state: "draft" as Policy["currentState"] };
  const policyNow = (): Policy => ({ ...newPolicy!, currentRevision: latest.revision, currentState: latest.state });
  const revisionNow = (): Revision => ({
    ...revisionOf(newPolicy!, latest.content), title: latest.title, revision: latest.revision, state: latest.state,
    change: latest.revision > 1 ? { class: "material", reason: null } : null,
    submission: latest.state === "in_review"
      ? { submittedAt: "2026-12-06T09:30:00Z", submittedByMemberId: actor.memberId, submittedBy: marcus } : null,
  });
  let linkFailures = options.linkFailsOnce ? 1 : 0;
  let templatesFailures = options.templatesFailures ?? 0;
  let libraryFailures = options.libraryFailures ?? 0;
  let templateRequests = 0;
  let libraryRequests = 0;
  let settledTemplates = 0;
  let settledLibrary = 0;
  page.on("response", (response) => {
    const url = response.url();
    if (url.endsWith("/api/program/policies/templates")) settledTemplates += 1;
    else if (url.endsWith("/api/starter-controls")) settledLibrary += 1;
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: actor, memberIds: [actor.memberId], nextAfter: null } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    const body = route.request().postDataJSON() as Record<string, unknown>;
    const replay = creates.some(({ requestId }) => requestId === body.requestId);
    creates.push(body);
    if (!replay) {
      const start = body.template as { id: string; version: number } | undefined;
      const origin = start && catalog.find(({ id }) => id === start.id);
      newPolicy = {
        ...created("60", String(body.title)),
        ...(start ? { template: { ...start, title: origin?.title ?? null, latestVersion: origin?.version ?? null } } : {}),
      };
      latest = { revision: 1, title: String(body.title), content: String(body.content), state: "draft" };
      policies.unshift(newPolicy);
    }
    return route.fulfill({ status: replay ? 200 : 201, json: { access: actor, revision: revisionOf(newPolicy!, String(body.content)) } });
  });
  await page.route("**/api/program/policies/templates", (route) => {
    templateRequests += 1;
    if (options.refused) return route.fulfill({ status: 403, json: { error: "forbidden" } });
    if (templatesFailures > 0) {
      templatesFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    const templates = options.malformed ? catalog.map(({ sectionOutline: _outline, ...rest }) => rest) : catalog;
    return route.fulfill({ json: { access: options.otherWorkspace ? { ...actor, workspaceId: "other" } : actor,
      licenceNote: "Licence.", sourceNote: "Sources.", templates } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required, notAdopted: [riskUnadopted], nextAfter: null } }));
  await page.route("**/api/starter-controls", (route) => {
    libraryRequests += 1;
    if (libraryFailures > 0) {
      libraryFailures -= 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    return route.fulfill({ json: stock });
  });
  await page.route("**/api/program/policies/60", (route) => route.fulfill({ json: {
    access: actor, policy: policyNow(), currentRevision: revisionNow(), lastPublishedRevision: null, inForceRevision: null,
  } }));
  await page.route("**/api/program/policies/60/revisions", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    revisions.push(body);
    const nextRevision = body.inPlace ? latest.revision : latest.revision + 1;
    latest = { revision: nextRevision, title: String(body.title), content: String(body.content), state: "draft" };
    return route.fulfill({ status: body.inPlace ? 200 : 201, json: { access: actor, revision: revisionNow() } });
  });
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
      id: String(20 + index), policy: standing(newPolicy!), controlId, controlTitle: stock.entries.find((item) => item.controlId === controlId)!.title,
      policyRevision: 1, controlRevision: 1, linkedAt: "2026-12-06T09:01:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
      unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null, requirements: [], current: true,
    })) } });
  });
  const refusal = { error: "policy_has_placeholders", placeholders: listed };
  await page.route("**/api/program/policies/60/revisions/1/submit", (route) => {
    submits.push(route.request().postDataJSON());
    if (listed.some((token) => latest.title.includes(token) || latest.content.includes(token))) {
      return route.fulfill({ status: 422, json: refusal });
    }
    latest = { ...latest, state: "in_review" };
    return route.fulfill({ status: 201, json: { access: actor, revision: revisionNow() } });
  });
  await page.route("**/api/program/policies/60/revisions/2/submit", (route) => {
    submits.push(route.request().postDataJSON());
    latest = { ...latest, state: "in_review" };
    return route.fulfill({ status: 201, json: { access: actor, revision: revisionNow() } });
  });
  await page.route("**/api/program/policies/60/revisions/1/review", (route) => {
    reviews.push(route.request().postDataJSON());
    return route.fulfill({ status: 422, json: refusal });
  });
  await page.goto("/policies?tab=required");
  /** Adopts a starter entry as a control, as another tab would, for the next read of the library. */
  const adopt = (id: string, controlId: string) => {
    const found = stock.entries.find((item) => item.id === id)!;
    found.status = "adopted";
    found.controlId = controlId;
  };
  return {
    creates, links, submits, reviews, revisions, adopt,
    requests: () => ({ templates: templateRequests, library: libraryRequests }),
    settled: () => ({ templates: settledTemplates, library: settledLibrary }),
  };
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

function rowActionButton(page: Page, policyTitle: string, action: string) {
  return row(page, policyTitle).getByRole("button", { name: `${action}: ${policyTitle}`, exact: true });
}

function moreActionsButton(page: Page, policyTitle: string) {
  return row(page, policyTitle).getByRole("button", { name: `More actions for ${policyTitle}`, exact: true });
}

async function clickUseTemplateFor(page: Page, policyTitle: string) {
  await moreActionsButton(page, policyTitle).click();
  await page.getByRole("menuitem", { name: "Use template", exact: true }).click();
}

async function startIncidentDraft(page: Page) {
  await clickUseTemplateFor(page, "Incident response policy");
  await drawer(page).getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 1 })).toBeVisible();
}

test("unlinked rows offer templates, linked rows do not, and creating a template draft links adopted controls", async ({ page }) => {
  const { creates, links } = await fixture(page);
  await expect(moreActionsButton(page, "Incident response policy")).toHaveCount(1);
  await expect(rowActionButton(page, "Risk management policy", "Add control")).toBeVisible();
  await moreActionsButton(page, "Risk management policy").click();
  await expect(page.getByRole("menuitem", { name: "Use template", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(row(page, "Access control policy")).toContainText("Draft");
  await expect(rowActionButton(page, "Access control policy", "Link policy")).toBeVisible();
  await expect(moreActionsButton(page, "Access control policy")).toHaveCount(0);
  await expect(moreActionsButton(page, "Information security policy")).toHaveCount(0);

  await clickUseTemplateFor(page, "Incident response policy");
  const dialog = drawer(page);
  await expect(dialog.getByRole("button", { name: /^Template/ })).toContainText("Incident Response Policy");
  await expect(dialog).toContainText("How security incidents are reported, handled and reviewed.");
  await expect(dialog.getByText("Placeholders to fill in")).toBeVisible();
  await expect(dialog.getByText("3", { exact: true })).toBeVisible();
  await expect(dialog).toContainText("SOC 2");
  await expect(dialog).toContainText("CC7.3, CC7.4");
  await expect(dialog.getByRole("list", { name: "Controls the draft is linked to" })).toContainText("Incident response plan");
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Post-incident review");
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).not.toContainText("Incident response plan");
  const guidance = dialog.getByRole("list", { name: "Guidance for this template" });
  for (const note of incident.guidance) await expect(guidance).toContainText(note);
  await expect(dialog.getByText("For you while you adapt the template. Not added to the policy.")).toBeVisible();
  expect(creates).toEqual([]);
  let requiredReads = 0;
  page.on("request", (request) => {
    if (request.method() === "GET" && new URL(request.url()).pathname === "/api/program/policies/required") requiredReads += 1;
  });
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 1 })).toBeVisible();
  // The save reads the required policies again once, a cancelled read included.
  expect(requiredReads).toBe(1);
  expect(creates).toHaveLength(1);
  expect(creates[0]).toMatchObject({
    workspaceId: actor.workspaceId, memberId: actor.memberId, title: incident.title, content: incident.content,
    template: { id: incident.id, version: 1 },
  });
  for (const note of incident.guidance) expect(String(creates[0]!.content)).not.toContain(note);
  // The facts strip keeps at most five facts; where the policy came from sits with its revision text.
  const facts = page.getByRole("region", { name: "Policy facts" });
  expect(await facts.locator("dt").count()).toBeLessThanOrEqual(5);
  await expect(facts).not.toContainText("Started from");
  const revision = page.getByRole("region", { name: "Current revision" });
  await expect(revision.getByText("Started from Incident Response Policy")).toBeVisible();
  await expect(revision).toContainText("version 1");
  await expect(revision).not.toContainText("available");
  await expect(page.getByRole("heading", { name: /^Template version/ })).toHaveCount(0);
  expect(links).toHaveLength(1);
  expect(links[0]).toMatchObject({ controlIds: ["18"] });
  await expectOneToastOnly(page);
  await expect(page.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Post-incident review");
  await expect(page.getByText("[Security Contact]").first()).toBeVisible();
  await page.getByRole("navigation", { name: "Policy navigation" }).getByText("Policies", { exact: true }).click();
  await page.getByRole("navigation", { name: "Policy views" }).getByRole("link", { name: "Required", exact: true }).click();
  await expect(row(page, "Incident response policy")).toContainText("Draft");
  await expect(moreActionsButton(page, "Incident response policy")).toHaveCount(0);
});

test("closing with a template chosen asks before discarding, and an unadopted template creates a draft without linking", async ({ page }) => {
  const { creates, links } = await fixture(page);
  const startButton = page.getByRole("button", { name: "Start from template", exact: true });
  await startButton.click();
  const dialog = drawer(page);
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  await expect(dialog.getByText("Choose a template.", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Incident Response Policy" }).click();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(startButton).toBeFocused();
  expect(creates).toEqual([]);

  await startButton.click();
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Risk Management Policy" }).click();
  await expect(dialog.getByRole("list", { name: "Controls the draft is linked to" })).toHaveCount(0);
  await expect(dialog.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Risk management policy");
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Risk Management Policy", level: 1 })).toBeVisible();
  expect(creates).toHaveLength(1);
  expect(links).toEqual([]);
  await expect(page.getByRole("list", { name: "Controls the draft is not linked to" })).toContainText("Risk management policy");
});

test("a link that fails after the draft was saved is retried without a second draft", async ({ page }) => {
  const { creates, links } = await fixture(page, { linkFailsOnce: true });
  await clickUseTemplateFor(page, "Incident response policy");
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 1 })).toBeVisible();
  expect(creates).toHaveLength(2);
  expect(creates[1]?.requestId).toBe(creates[0]?.requestId);
  expect(links).toHaveLength(2);
  expect(links[1]?.requestId).toBe(links[0]?.requestId);
});

test("approving or submitting a draft with placeholders shows the server's list, cancel restores focus, and revising clears the notice", async ({ page }) => {
  const { submits, reviews, revisions } = await fixture(page, { listed: ["[Policy Owner]", "[Security Contact]"] });
  await startIncidentDraft(page);
  await expect(page.getByRole("list", { name: "Controls the draft is not linked to" })).toBeVisible();

  // Approving a draft with placeholders is refused inside the review drawer and cancelling clears the refusal.
  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Review revision" }).click();
  const reviewForm = page.getByRole("dialog", { name: "Review revision" });
  await reviewForm.getByRole("radio", { name: /^Approve/ }).check();
  await reviewForm.getByLabel("Review reason").fill("Ready.");
  await reviewForm.getByLabel("Effective from").fill("4 Jan 2027");
  await reviewForm.getByLabel("Effective from").press("Enter");
  await reviewForm.getByRole("button", { name: "Record review", exact: true }).click();
  await page.getByRole("alertdialog", { name: /Incident Response Policy/ }).getByRole("button", { name: "Approve revision", exact: true }).click();
  await expect.poll(() => reviews.length).toBe(1);
  await expect(reviewForm.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await reviewForm.getByRole("button", { name: "Expand" }).click();
  await expect(reviewForm.getByRole("list", { name: "Placeholders still in the revision" }).getByRole("listitem"))
    .toHaveText(["[Policy Owner]", "[Security Contact]"]);
  await expect(reviewForm.getByRole("button", { name: "Record review", exact: true })).toBeEnabled();
  await reviewForm.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(reviewForm).toHaveCount(0);
  await expect(page.getByRole("list", { name: /^Placeholders still in the/ })).toHaveCount(0);

  // Submitting a draft with placeholders is refused on the page and shows the server's list.
  await page.getByRole("button", { name: "Submit for review", exact: true }).click();
  const refusal = page.getByRole("list", { name: "Placeholders still in the draft" });
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(refusal.getByRole("listitem")).toHaveText(["[Policy Owner]", "[Security Contact]"]);
  expect(submits).toHaveLength(1);
  await expect(page.getByText("Revision 1 submitted for review.", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Submit for review", exact: true })).toBeEnabled();

  // Opening Edit draft clears the refusal banner; cancelling returns focus to the record heading.
  await page.getByRole("button", { name: "Edit draft", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit draft" });
  await expect(form).toBeVisible();
  await expect(refusal).toHaveCount(0);
  await form.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 1 })).toBeFocused();

  // Editing the unpublished draft in place without placeholders clears the placeholder notice without asking for Material/Minor.
  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Edit draft" }).click();
  await expect(form.getByRole("radio", { name: /^Material/ })).toHaveCount(0);
  await form.getByLabel("Policy text").fill("Incident Response Policy\n\nOwner: Marcus Lee\nEffective: 6 Dec 2026\n\nReport every incident to security@northwind.test.");
  await form.getByRole("button", { name: "Save draft", exact: true }).click();
  await expect(form).toHaveCount(0);
  await expect.poll(() => revisions.length).toBe(1);
  expect(revisions[0]).toMatchObject({ inPlace: true, expectedRevision: 1 });
  await expect(page.getByRole("button", { name: "Submit for review", exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: "Placeholders still in the draft" })).toHaveCount(0);
  await page.getByRole("button", { name: "Submit for review", exact: true }).click();
  await expect.poll(() => submits.length).toBe(2);
  await expect(page.getByRole("button", { name: "Review revision", exact: true })).toBeVisible();
  await expect(page.getByRole("list", { name: "Placeholders still in the draft" })).toHaveCount(0);
});

test("a member the server refuses the templates is shown no way to create a draft", async ({ page }) => {
  const { creates } = await fixture(page, { refused: true });
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^More actions for / })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Start from template" })).toHaveCount(0);
  expect(creates).toEqual([]);
});

test("templates read for another workspace are not offered", async ({ page }) => {
  const { creates } = await fixture(page, { otherWorkspace: true });
  await expect(requiredTable(page)).toContainText("Incident response policy");
  await expect(moreActionsButton(page, "Incident response policy")).toHaveCount(0);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  expect(creates).toEqual([]);
});

test("a catalog that leaves out a field the server always sends is refused as a whole", async ({ page }) => {
  const { creates } = await fixture(page, { malformed: true });
  await expect(requiredTable(page)).toContainText("Incident response policy");
  await expect(moreActionsButton(page, "Incident response policy")).toHaveCount(0);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  await expect(drawer(page).getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  expect(creates).toEqual([]);
});

test("switching template after a link failure clears the error, and each template keeps its own request", async ({ page }) => {
  const { creates } = await fixture(page, { linkFailsOnce: true });
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Incident Response Policy" }).click();
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Risk Management Policy" }).click();
  await expect(dialog.getByRole("alert")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Risk Management Policy", level: 1 })).toBeVisible();
  expect(creates).toHaveLength(2);
  expect(creates[1]?.requestId).not.toBe(creates[0]?.requestId);
});

test("a retried link after the controls changed finishes the same draft", async ({ page }) => {
  const { creates, links, adopt } = await fixture(page, { linkFailsOnce: true });
  await clickUseTemplateFor(page, "Incident response policy");
  const dialog = drawer(page);
  const linkedTo = dialog.getByRole("list", { name: "Controls the draft is linked to" }).getByRole("listitem");
  await expect(linkedTo).toHaveCount(1);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  adopt("incident-review", "19");
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect(linkedTo).toHaveCount(2);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Incident Response Policy", level: 1 })).toBeVisible();
  expect(new Set(creates.map(({ requestId }) => requestId)).size).toBe(1);
  expect(links.at(-1)).toMatchObject({ controlIds: ["18", "19"] });
});

test("a draft saved before its link failed is listed with the policies when the drawer is closed", async ({ page }) => {
  await fixture(page, { linkFailsOnce: true });
  await clickUseTemplateFor(page, "Incident response policy");
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await page.getByRole("navigation", { name: "Policy views" }).getByRole("link", { name: "All", exact: true }).click();
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("link", { name: "Incident Response Policy", exact: true })).toBeVisible();
});

test("an unavailable template catalog with a failed controls read asks to reload instead of offering retry", async ({ page }) => {
  const { creates, settled } = await fixture(page, { malformed: true, libraryFailures: Number.POSITIVE_INFINITY });
  await expect(requiredTable(page)).toContainText("Incident response policy");
  await expect.poll(() => settled().templates).toBeGreaterThanOrEqual(1);
  await expect.poll(() => settled().library).toBeGreaterThanOrEqual(1);
  await expect(moreActionsButton(page, "Incident response policy")).toHaveCount(0);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  const alert = dialog.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).toContainText(/reload/i);
  await expect(dialog.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeDisabled();
  expect(creates).toEqual([]);
});

test("a retryable read failure in the template drawer offers retry and loads once the read recovers", async ({ page }) => {
  const { requests, settled } = await fixture(page, { templatesFailures: 1, libraryFailures: 1 });
  await expect(requiredTable(page)).toContainText("Incident response policy");
  await expect.poll(() => settled().templates).toBeGreaterThanOrEqual(1);
  await expect.poll(() => settled().library).toBeGreaterThanOrEqual(1);
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  const alert = dialog.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).not.toContainText(/reload/i);
  const retry = dialog.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  const before = requests();
  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect.poll(() => requests().templates).toBeGreaterThan(before.templates);
  await expect.poll(() => requests().library).toBeGreaterThan(before.library);
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Incident Response Policy" }).click();
  await expect(dialog.getByRole("button", { name: "Create draft", exact: true })).toBeEnabled();
});

test("a dismissed template draft notice stays dismissed after opening and cancelling a drawer", async ({ page }) => {
  await fixture(page);
  await startIncidentDraft(page);
  const record = page.getByRole("region", { name: "Incident Response Policy" });
  const unlinked = record.getByRole("list", { name: "Controls the draft is not linked to" });
  const dismiss = record.getByRole("button", { name: /^Dismiss/ });
  await expect(unlinked).toBeVisible();
  await dismiss.click();
  await expect(unlinked).toHaveCount(0);
  await expect(dismiss).toHaveCount(0);

  await record.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Edit draft" }).click();
  const revise = page.getByRole("dialog", { name: "Edit draft" });
  await expect(revise).toBeVisible();
  await revise.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(revise).toHaveCount(0);
  await expect(unlinked).toHaveCount(0);
  await expect(dismiss).toHaveCount(0);

  await record.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Review revision" }).click();
  const review = page.getByRole("dialog", { name: "Review revision" });
  await expect(review).toBeVisible();
  await review.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(review).toHaveCount(0);
  await expect(unlinked).toHaveCount(0);
  await expect(dismiss).toHaveCount(0);
});

test("editing template draft text then typing a placeholder letter by letter updates only exact tokens and clearing restores them", async ({ page }) => {
  await fixture(page);
  const accessWithTokens = template(
    "access-org-policy",
    "Access Policy for [Organization Name]",
    "Access governance rules.",
    ["access-control-rules"],
    ["[Organization Name]", "[Policy Owner Role - e.g., Chief Information Security Officer / Head of Security]", "[Policy Owner Role]"],
    "Access Control Policy\n\nAll staff at [Organization Name] follow Annual Access reviews.\nOwner: [Policy Owner Role - e.g., Chief Information Security Officer / Head of Security] ([Policy Owner Role]).",
  );
  await page.route("**/api/program/policies/templates", (route) =>
    route.fulfill({ json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: [accessWithTokens] } }));

  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = drawer(page);
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: "Access Policy for [Organization Name]" }).click();

  // Concise placeholder fields omit redundant [Token] placeholder repetition and group duplicate labels.
  const orgInput = dialog.getByRole("textbox", { name: /^Organization Name/ });
  await expect(orgInput).not.toHaveAttribute("placeholder", "[Organization Name]");
  await expect(dialog.getByRole("textbox", { name: /^Policy Owner Role/ })).toHaveCount(1);

  // Expand draft text and make a manual edit before typing into the placeholder.
  await dialog.getByRole("button", { name: "Review and edit draft text" }).click();
  const titleInput = dialog.getByRole("textbox", { name: "Policy title", exact: true });
  const textArea = dialog.getByRole("textbox", { name: "Policy text", exact: true });
  const initialContent = await textArea.inputValue();
  await textArea.fill(`${initialContent}\n\nApproved by All security leads.`);

  // Type "Acme" letter by letter into Organization Name: no other capital A changes, and title + content update together.
  await orgInput.click();
  await orgInput.pressSequentially("Acme");
  await expect(titleInput).toHaveValue("Access Policy for Acme");
  const afterAcme = await textArea.inputValue();
  expect(afterAcme).toContain("Access Control Policy");
  expect(afterAcme).toContain("All staff at Acme follow Annual Access reviews.");
  expect(afterAcme).toContain("Approved by All security leads.");
  expect(afterAcme).not.toContain("Acccess");
  expect(afterAcme).not.toContain("Acll");
  expect(afterAcme).not.toContain("Acnnual");

  // Clearing the placeholder value restores the exact token in both title and content while keeping the manual edit.
  await orgInput.fill("");
  await expect(titleInput).toHaveValue("Access Policy for [Organization Name]");
  const afterClear = await textArea.inputValue();
  expect(afterClear).toContain("All staff at [Organization Name] follow Annual Access reviews.");
  expect(afterClear).toContain("Approved by All security leads.");
});

test("a policy started from an older template version offers the newer text as a comparison and changes nothing", async ({ page }) => {
  const older: Policy = {
    ...created("70", "Information Security Policy"),
    template: { id: security.id, version: 1, title: security.title, latestVersion: 2 },
  };
  const text = "Information Security Policy\n\nNorthwind protects its information.";
  const compared: string[] = [];
  const writes: string[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: actor, memberIds: [actor.memberId], nextAfter: null } }));
  await page.route("**/api/program/policies/70", (route) => route.fulfill({ json: {
    access: actor, policy: older, currentRevision: revisionOf(older, text), lastPublishedRevision: null, inForceRevision: null,
  } }));
  await page.route(/\/api\/program\/policies\/70\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/70/template-comparison", (route) => {
    compared.push(route.request().method());
    return route.fulfill({ json: {
      access: actor, revision: revisionOf(older, text), template: older.template,
      changes: [
        { kind: "unchanged", text: "Information Security Policy\n" },
        { kind: "removed", text: "Northwind protects its information." },
        { kind: "added", text: "[Organization Name] protects its information and reviews this policy every year." },
      ],
    } });
  });
  page.on("request", (request) => {
    if (request.method() !== "GET" && new URL(request.url()).pathname.startsWith("/api/program/policies")) writes.push(request.url());
  });
  await page.goto("/policies/70");
  await expect(page.getByRole("heading", { name: "Information Security Policy", level: 1 })).toBeVisible();
  const revision = page.getByRole("region", { name: "Current revision" });
  await expect(revision).toContainText("version 1");
  await expect(revision).toContainText("version 2 available");
  await expect(page.getByRole("heading", { name: "Template version 2 available" })).toBeVisible();
  // Nothing is read until the owner asks for the comparison.
  expect(compared).toEqual([]);
  await page.getByRole("button", { name: "Compare with this policy" }).click();
  const changes = page.getByRole("list", { name: "Changes from this policy to template version 2" });
  await expect(changes).toContainText("Removed");
  await expect(changes).toContainText("reviews this policy every year");
  expect(compared).toEqual(["GET"]);
  await page.getByRole("button", { name: "Hide comparison" }).click();
  await expect(changes).toHaveCount(0);
  expect(writes).toEqual([]);
});

test("the policy text editor finds each placeholder left, marks them in the preview and keeps the text as typed", { tag: ["@webkit"] }, async ({ page }) => {
  await fixture(page);
  await startIncidentDraft(page);
  // The record shows the draft as it reads, with the placeholders still in it marked.
  const revision = page.getByRole("region", { name: "Current revision" });
  await expect(revision.locator("mark")).toHaveText(["[Policy Owner]", "[Effective Date]", "[Security Contact]"]);
  // Characters that are not deliberate Markdown show as typed.
  await expect(revision.getByText("Deny wildcard *:* policies.", { exact: true })).toBeVisible();
  // A numbered section title right after a numbered list is still a title, not one more list item.
  await expect(revision.getByRole("heading", { name: "3. Lessons learned" })).toBeVisible();
  await expect(revision.getByRole("listitem")).toHaveText(["Contain the incident", "Tell the security lead"]);

  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Edit draft" }).click();
  const form = page.getByRole("dialog", { name: "Edit draft" });
  const text = form.getByRole("textbox", { name: "Policy text", exact: true });
  const selected = () => text.evaluate((field: HTMLTextAreaElement) => field.value.slice(field.selectionStart, field.selectionEnd));
  const next = form.getByRole("button", { name: "3 placeholders left", exact: true });
  await next.click();
  await expect(text).toBeFocused();
  await expect.poll(selected).toBe("[Policy Owner]");
  await next.click();
  await expect.poll(selected).toBe("[Effective Date]");
  await page.keyboard.type("6 Dec 2026");
  const two = form.getByRole("button", { name: "2 placeholders left", exact: true });
  await expect(two).toBeVisible();
  await two.click();
  await expect.poll(selected).toBe("[Security Contact]");

  await form.getByRole("radio", { name: "Preview", exact: true }).click();
  await expect(text).toHaveCount(0);
  const preview = form.getByRole("region", { name: "Preview", exact: true });
  await expect(preview.locator("mark")).toHaveText(["[Policy Owner]", "[Security Contact]"]);
  await expect(preview).toContainText("Effective: 6 Dec 2026");
  // Next placeholder from the preview goes back to the text with the first one selected.
  await form.getByRole("button", { name: "2 placeholders left", exact: true }).click();
  await expect(text).toBeFocused();
  await expect.poll(selected).toBe("[Policy Owner]");
  await expect(text).toHaveValue(incidentText.replace("[Effective Date]", "6 Dec 2026"));
});
