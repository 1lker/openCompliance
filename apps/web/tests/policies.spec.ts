import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";

type Revision = components["schemas"]["PolicyRevision"];
type Policy = components["schemas"]["PolicySummary"];
const actor = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const inForce: Revision = {
  policyId: "49", revision: 1, title: "Deployment access policy", state: "in_force", change: null,
  content: "Purpose.\n\nAccess is reviewed yearly.\n\nOwners approve access.",
  createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah", createdBy: person("priya-shah", "Priya Shah"),
  submission: { submittedAt: "2026-11-02T08:35:00Z", submittedByMemberId: "priya-shah", submittedBy: person("priya-shah", "Priya Shah") },
  review: { decision: "approved", reason: "Independent approval for the deployment team.", reviewedAt: "2026-11-02T09:12:21Z",
    reviewedByMemberId: actor.memberId, reviewedBy: person(actor.memberId, "Marcus Lee"), singleOperator: false },
  publication: { publishedAt: "2026-11-02T09:12:21Z", publishedByMemberId: actor.memberId, publishedBy: person(actor.memberId, "Marcus Lee"),
    effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02", supersedesRevision: null, approvalRecorded: true },
};
const draft: Revision = {
  ...inForce, revision: 2, state: "in_review", content: "Purpose.\n\nAccess is reviewed every quarter.\n\nOwners approve access.",
  createdAt: "2026-12-02T12:34:50Z", createdByMemberId: actor.memberId, createdBy: person(actor.memberId, "Marcus Lee"),
  change: { class: "material", reason: null },
  submission: { submittedAt: "2026-12-02T12:40:00Z", submittedByMemberId: actor.memberId, submittedBy: person(actor.memberId, "Marcus Lee") },
  review: null, publication: null,
};
const summary: Policy = {
  id: "49", title: draft.title, currentRevision: 2, currentState: "in_review", latestPublishedRevision: 1,
  lastPublishedAt: inForce.publication!.publishedAt, createdAt: inForce.createdAt, createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"), reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02", reviewDue: false, retiredAt: null,
};
const overdue: Policy = {
  ...summary, id: "12", title: "Acceptable use policy", currentRevision: 3, currentState: "in_force", latestPublishedRevision: 3,
  lastPublishedAt: "2025-10-01T09:00:00Z", inForceRevision: 3, ownerMemberId: "dana-okafor", owner: person("dana-okafor", "Dana Okafor"),
  effectiveFrom: "2025-10-01", nextReviewOn: "2026-10-01", reviewDue: true,
};
const changes = [
  { kind: "unchanged", text: "Purpose.\n" },
  { kind: "removed", text: "Access is reviewed yearly." },
  { kind: "added", text: "Access is reviewed every quarter." },
  { kind: "unchanged", text: "\nOwners approve access." },
];

type FixtureOptions = {
  policies?: Policy[];
  currentRevision?: Revision;
};

async function fixture(page: Page, options: FixtureOptions = {}) {
  const {
    policies = [summary, overdue],
    currentRevision = draft,
  } = options;
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies, nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/49", (route) => route.fulfill({
    json: { access: actor, policy: summary, currentRevision, lastPublishedRevision: inForce, inForceRevision: inForce },
  }));
  await page.route(/\/api\/program\/policies\/49\/comparison\?/, (route) =>
    route.fulfill({ json: { access: actor, from: inForce, to: currentRevision, changes } }));
  await page.route(/\/api\/program\/policies\/49\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/49/revisions/2/review", (route) => {
    reviews.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.goto("/?view=policies");
  return { reviews };
}

async function open(page: Page, title: string = draft.title) {
  const row = page.getByRole("table", { name: "Policies" }).getByRole("button", { name: title, exact: true });
  await expect(row).toBeEnabled();
  await row.press("Enter");
  await expect(page.getByRole("heading", { name: title, level: 1 })).toBeFocused();
}

test("approving your own revision explains why Record review is disabled and confirms in an AlertDialog", async ({ page }) => {
  const { reviews } = await fixture(page);
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review revision" });
  const submit = drawer.getByRole("button", { name: "Record review", exact: true });
  const status = drawer.getByRole("status").filter({ hasText: /\S/ });
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);

  await drawer.getByRole("radio", { name: /^Approve/ }).check();
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);

  await drawer.getByLabel("Review reason").fill("Ready for the deployment team.");
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);
  await expect(drawer.getByRole("radio", { name: /^Request changes/ })).not.toBeChecked();
  expect(reviews).toEqual([]);

  await drawer.getByLabel("Effective from").fill("4 Jan 2027");
  await drawer.getByLabel("Effective from").press("Enter");
  await expect(submit).toBeEnabled();
  await expect(status).toHaveCount(0);

  await submit.press("Enter");
  const confirm = page.getByRole("alertdialog", { name: new RegExp(draft.title) });
  await expect(confirm).toBeVisible();
  expect(reviews).toEqual([]);

  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirm).toHaveCount(0);
  await expect(drawer).toBeVisible();
  expect(reviews).toEqual([]);

  await submit.press("Enter");
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Approve revision", exact: true }).click();
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ decision: "approved", singleOperator: true, effectiveFrom: "2027-01-04", nextReviewOn: null });
  await expect(confirm.getByRole("button", { name: "Retry approval", exact: true })).toBeVisible();
  await confirm.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(confirm).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Record review" })).toHaveCount(1);
  await expect(drawer.getByRole("button", { name: "Approve revision" })).toHaveCount(0);

  // Merged peer-approval check: approving another author's revision records the review without a self-approval AlertDialog.
  await page.unrouteAll({ behavior: "wait" });
  const peerDraft: Revision = {
    ...draft,
    createdByMemberId: "priya-shah",
    createdBy: person("priya-shah", "Priya Shah"),
  };
  const { reviews: peerReviews } = await fixture(page, { currentRevision: peerDraft });
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const peerDrawer = page.getByRole("dialog", { name: "Review revision" });
  await peerDrawer.getByRole("radio", { name: /^Approve/ }).check();
  await peerDrawer.getByLabel("Review reason").fill("Reviewed independently.");
  await peerDrawer.getByLabel("Effective from").fill("4 Jan 2027");
  await peerDrawer.getByLabel("Effective from").press("Enter");
  await peerDrawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect.poll(() => peerReviews.length).toBe(1);
  expect(peerReviews[0]).toMatchObject({ decision: "approved", singleOperator: false, effectiveFrom: "2027-01-04", nextReviewOn: null });
});

test("saving a new policy confirms with one toast and adds no text to the page", async ({ page }) => {
  const created: Revision = { ...inForce, policyId: "77", revision: 1, title: "Vendor access policy", state: "draft",
    content: "Purpose.\n\nVendors get access only for the work they are contracted for.", change: null, submission: null,
    review: null, publication: null, createdAt: "2026-12-04T08:00:00Z", createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee") };
  const createdSummary: Policy = { ...summary, id: "77", title: created.title, currentRevision: 1, currentState: "draft",
    latestPublishedRevision: null, lastPublishedAt: null, createdAt: created.createdAt, createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee"), ownerMemberId: actor.memberId, owner: person(actor.memberId, "Marcus Lee"),
    inForceRevision: null, effectiveFrom: null, nextReviewOn: null, reviewDue: false };
  let policies: Policy[] = [summary, overdue];
  const creates: unknown[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    creates.push(route.request().postDataJSON());
    policies = [createdSummary, ...policies];
    return route.fulfill({ status: 201, json: { access: actor, revision: created } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/77", (route) => route.fulfill({
    json: { access: actor, policy: createdSummary, currentRevision: created, lastPublishedRevision: null, inForceRevision: null },
  }));
  await page.route(/\/api\/program\/policies\/77\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/?view=policies");
  await page.getByRole("button", { name: "New policy", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New policy" });
  await drawer.getByLabel("Policy title").fill(created.title);
  await drawer.getByLabel("Policy text").fill(created.content);
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: created.title, level: 1 })).toBeVisible();
  expect(creates).toHaveLength(1);
  await expectOneToastOnly(page);
});
