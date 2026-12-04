import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Required = Schemas["RequiredPolicy"];
type Standing = Schemas["PolicyStanding"];
type Link = Schemas["PolicyControlLink"];
type Requirement = Schemas["LinkedRequirement"];

const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const marcus = person(actor.memberId, "Marcus Lee");
const soc2 = (identifier: string, title: string): Requirement =>
  ({ framework: "aicpa-soc2-security", edition: "2017", packName: "SOC 2", identifier, title });
const iso = (identifier: string, title: string): Requirement =>
  ({ framework: "iso-iec-27001", edition: "2022", packName: "ISO/IEC 27001", identifier, title });

const changePolicy: Policy = {
  id: "49", title: "Change management policy", currentRevision: 1, currentState: "in_force", latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z", createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"),
  reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02", reviewDue: false,
  retiredAt: null,
};
const developmentPolicy: Policy = {
  ...changePolicy, id: "51", title: "Secure development policy", currentState: "draft", latestPublishedRevision: null,
  lastPublishedAt: null, inForceRevision: null, effectiveFrom: null, nextReviewOn: null,
};
const standing = (policy: Policy): Standing => ({
  policyId: policy.id, title: policy.title, state: policy.currentState, currentRevision: policy.currentRevision,
  inForceRevision: policy.inForceRevision, nextReviewOn: policy.nextReviewOn, reviewDue: policy.reviewDue,
});
const accessRules: Required = {
  controlId: "14", controlTitle: "Access control rules", controlRevision: 1, status: "missing",
  requirements: [soc2("CC6.1", "Logical access security"), iso("A.5.15", "Access control"), iso("A.8.3", "Information access restriction")],
  policies: [],
};
const development: Required = {
  controlId: "18", controlTitle: "Secure development practices", controlRevision: 1, status: "missing",
  requirements: [soc2("CC8.1", "Change management"), iso("A.8.25", "Secure development life cycle")],
  policies: [{ linkId: "7", linkedAt: "2026-12-03T10:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus, policy: standing(developmentPolicy) }],
};
const securityPolicy: Required = {
  controlId: "11", controlTitle: "Information security policy", controlRevision: 2, status: "published",
  requirements: [soc2("CC2.2", "Internal communication"), iso("A.5.1", "Policies for information security")],
  policies: [{ linkId: "5", linkedAt: "2026-12-01T10:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
    policy: { ...standing(changePolicy), policyId: "40", title: "Information security policy" } }],
};
const changeLink: Link = {
  id: "9", policy: standing(changePolicy), controlId: "21", controlTitle: "Independent approval of production changes",
  policyRevision: 1, controlRevision: 1, linkedAt: "2026-12-04T09:00:00Z", linkedByMemberId: actor.memberId, linkedBy: marcus,
  unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null,
  requirements: [soc2("CC5.2", "Control activities"), soc2("CC8.1", "Change management"), iso("A.8.32", "Change management")],
};
const endedLink: Link = {
  ...changeLink, id: "6", controlId: "14", controlTitle: "Access control rules", linkedAt: "2026-11-20T09:00:00Z",
  unlinkedAt: "2026-11-25T09:00:00Z", unlinkedByMemberId: actor.memberId, unlinkedBy: marcus,
  requirements: [soc2("CC6.1", "Logical access security")],
};
const controls = [
  { id: "14", title: "Access control rules" },
  { id: "21", title: "Independent approval of production changes" },
];

async function fixture(page: Page) {
  let required: Required[] = [securityPolicy, accessRules, development];
  const links: unknown[] = [];
  const unlinks: unknown[] = [];
  let policyLinks: Link[] = [changeLink, endedLink];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies: [developmentPolicy, changePolicy], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required, nextAfter: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: actor, nextBefore: null, controls: controls.map((control) => ({
      ...control, objective: "Objective.", scope: "Production systems.", ownerMemberId: actor.memberId, owner: marcus, ownerActive: true,
      applicability: "applicable", applicabilityRationale: null, nextReviewOn: "2027-03-01", createdByMemberId: actor.memberId,
      createdAt: "2026-12-01T09:00:00Z", revision: 1, revisedByMemberId: actor.memberId, revisedBy: marcus, revisedAt: "2026-12-01T09:00:00Z",
      evidenceCadence: "policy", evidenceInterval: null, evidenceGraceDays: null, evidenceAssigneeMemberId: null,
      evidenceAssignee: null, automatedRule: null,
    })) },
  }));
  await page.route("**/api/program/policies/49/controls", (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, links: policyLinks, nextBefore: null } });
    const body = route.request().postDataJSON();
    links.push(body);
    required = required.map((row) => row.controlId === "14"
      ? { ...row, status: "published", policies: [{ linkId: "12", linkedAt: "2026-12-04T11:00:00Z", linkedByMemberId: actor.memberId,
        linkedBy: marcus, policy: standing(changePolicy) }] }
      : row);
    return route.fulfill({ status: 201, json: { access: actor, links: [{ ...changeLink, id: "12", controlId: "14", controlTitle: "Access control rules" }] } });
  });
  await page.route("**/api/program/policies/49/controls/9/unlink", (route) => {
    unlinks.push(route.request().postDataJSON());
    const ended = { ...changeLink, unlinkedAt: "2026-12-04T12:00:00Z", unlinkedByMemberId: actor.memberId, unlinkedBy: marcus };
    policyLinks = [ended, endedLink];
    return route.fulfill({ json: { access: actor, link: ended } });
  });
  await page.route("**/api/program/policies/49", (route) => route.fulfill({ json: {
    access: actor, policy: changePolicy, currentRevision: inForceRevision, lastPublishedRevision: inForceRevision, inForceRevision,
  } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");
  return { links, unlinks };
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

test("required policies list each policy control with its requirements, status and one action", async ({ page }) => {
  await fixture(page);
  const table = requiredTable(page);
  await expect(page.getByRole("heading", { name: "Required policies", exact: true })).toBeVisible();
  await expect(page.getByText("3 required · 2 missing", { exact: true })).toBeVisible();
  const missing = table.getByRole("row").filter({ hasText: "Access control rules" });
  await expect(missing).toContainText("Missing");
  await expect(missing).toContainText("CC6.1");
  await expect(missing).toContainText("A.5.15, A.8.3");
  await expect(missing).toContainText("No policy linked");
  const draft = table.getByRole("row").filter({ hasText: "Secure development practices" });
  await expect(draft).toContainText("Missing");
  await expect(draft).toContainText("Draft");
  await expect(draft).not.toContainText("In force");
  await expect(draft.getByRole("button", { name: "Link policy" })).toHaveCount(0);
  const published = table.getByRole("row").filter({ hasText: "Information security policy" });
  await expect(published).toContainText("Published");
  await expect(published).toContainText("Revision 1");
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await expect(page.locator("main code")).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("linking a policy from a missing row records the link and the row reads published", async ({ page }) => {
  const { links } = await fixture(page);
  const row = requiredTable(page).getByRole("row").filter({ hasText: "Access control rules" });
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
  await expect(row).toContainText("Published");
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
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});
