import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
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
  inForceRevision: 3, ownerMemberId: "dana-okafor", owner: person("dana-okafor", "Dana Okafor"), effectiveFrom: "2025-10-01", nextReviewOn: "2026-10-01", reviewDue: true,
};
const changes = [
  { kind: "unchanged", text: "Purpose.\n" },
  { kind: "removed", text: "Access is reviewed yearly." },
  { kind: "added", text: "Access is reviewed every quarter." },
  { kind: "unchanged", text: "\nOwners approve access." },
];

async function fixture(page: Page, policies: Policy[] = [summary, overdue]) {
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const revisions: components["schemas"]["RevisePolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies, nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/49", (route) => route.fulfill({
    json: { access: actor, policy: summary, currentRevision: draft, lastPublishedRevision: inForce, inForceRevision: inForce },
  }));
  await page.route(/\/api\/program\/policies\/49\/comparison\?/, (route) =>
    route.fulfill({ json: { access: actor, from: inForce, to: draft, changes } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/49/revisions/2/review", (route) => {
    reviews.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.route(/\/api\/program\/policies\/49\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") revisions.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.goto("/?view=policies");
  return { reviews, revisions };
}

async function open(page: Page) {
  const row = page.getByRole("table", { name: "Policies" }).getByRole("button", { name: draft.title, exact: true });
  await expect(row).toBeEnabled();
  await row.press("Enter");
  await expect(page.getByRole("heading", { name: draft.title, level: 2 })).toBeFocused();
}

test("the register shows state, revision in force, owner and next review, with search and a count", { tag: "@matrix" }, async ({ page }) => {
  await fixture(page);
  const table = page.getByRole("table", { name: "Policies" });
  await expect(table.getByRole("button", { name: draft.title, exact: true })).toBeVisible();
  await expect(page.getByText("2 policies", { exact: true })).toBeVisible();
  await expect(table).toContainText("In review");
  await expect(table).toContainText("Priya Shah");
  await expect(table).not.toContainText("priya-shah");
  await expect(table).toContainText("Overdue · due 1 Oct 2026");
  await expect(page.locator("main code")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await page.getByRole("searchbox", { name: "Search policies" }).fill("acceptable");
  await expect(page.getByText("1 of 2 policies", { exact: true })).toBeVisible();
  await expect(table.getByRole("button", { name: draft.title, exact: true })).toHaveCount(0);
  await page.getByRole("searchbox", { name: "Search policies" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No policies match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search", exact: true }).press("Enter");
  await expect(page.getByText("2 policies", { exact: true })).toBeVisible();
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("an empty register names the next step once", async ({ page }) => {
  await fixture(page, []);
  await expect(page.getByRole("heading", { name: "No policies yet", level: 3 })).toBeVisible();
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await expect(page.getByRole("searchbox", { name: "Search policies" })).toHaveCount(0);
});

test("a record opens with its header strip and shows what changed since the revision in force", { tag: "@matrix" }, async ({ page }) => {
  await fixture(page);
  await open(page);
  await expect(page.getByRole("navigation", { name: "Policy navigation" })).toContainText("Policies");
  const strip = page.locator(".policy-strip");
  await expect(strip).toContainText("Priya Shah");
  await expect(strip).not.toContainText("priya-shah");
  await expect(strip).toContainText("Revision 1 since 2 Nov 2026");
  await expect(strip).toContainText("2 Nov 2027");
  await expect(strip).toContainText("Revision 2 by Marcus Lee");
  await expect(strip.locator('time[datetime="2026-12-02T12:34:50Z"]')).toHaveText(/12:34 UTC$/);
  await expect(page.locator("main code")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review revision", exact: true })).toBeVisible();
  const comparison = page.getByRole("list", { name: "Changes from revision 1 to revision 2" });
  await expect(comparison.locator("li.policy-comparison-removed")).toContainText("Removed");
  await expect(comparison.locator("li.policy-comparison-removed")).toContainText("Access is reviewed yearly.");
  await expect(comparison.locator("li.policy-comparison-added")).toContainText("Added");
  await expect(comparison.locator("ins, del")).toHaveCount(0);
  await expect(page.getByRole("link", { name: /^Export revision/ })).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  await page.getByRole("navigation", { name: "Policy navigation" }).getByText("Policies", { exact: true }).click();
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("button", { name: draft.title, exact: true })).toBeFocused();
});

test("approving your own revision needs the single-operator choice and an effective date", async ({ page }) => {
  const { reviews } = await fixture(page);
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review revision" });
  await drawer.getByRole("radio", { name: /^Approve/ }).check();
  await drawer.getByLabel("Review reason").fill("Ready for the deployment team.");
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(fieldError(drawer, "Choose the date this revision takes effect.")).toBeVisible();
  await expect(drawer.getByRole("radio", { name: /^Request changes/ })).not.toBeChecked();
  expect(reviews).toEqual([]);
  await drawer.getByLabel("Effective from").fill("4 Jan 2027");
  await drawer.getByLabel("Effective from").press("Enter");
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(fieldError(drawer, /You wrote this revision/)).toBeVisible();
  expect(reviews).toEqual([]);
  await drawer.getByLabel("Approve without an independent approver").check();
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ decision: "approved", singleOperator: true, effectiveFrom: "2027-01-04", nextReviewOn: null });
  await expect(drawer.getByRole("button", { name: "Record review" })).toHaveCount(1);
  await expect(drawer.getByRole("button", { name: "Approve revision" })).toHaveCount(0);
});

test("a minor change cannot be saved without a reason", async ({ page }) => {
  const { revisions } = await fixture(page);
  await open(page);
  await page.getByRole("button", { name: "More policy actions" }).press("Enter");
  await page.getByRole("menuitem", { name: "New draft revision" }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New draft revision" });
  await drawer.getByLabel("Policy text").fill("Purpose.\n\nAccess is reviewed monthly.");
  await drawer.getByRole("radio", { name: /^Minor/ }).check();
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect(fieldError(drawer, /Enter why this minor change/)).toBeVisible();
  expect(revisions).toEqual([]);
  await drawer.getByLabel("Reason for a minor change").fill("Wording only.");
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect.poll(() => revisions.length).toBe(1);
  expect(revisions[0]).toMatchObject({ changeClass: "minor", changeReason: "Wording only.", expectedRevision: 2 });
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
  await expect(page.getByRole("heading", { name: created.title, level: 2 })).toBeVisible();
  expect(creates).toHaveLength(1);
  await expectOneToastOnly(page);
});

test("a new policy opens in a drawer instead of inside the page", async ({ page }) => {
  await fixture(page);
  const create = page.getByRole("button", { name: "New policy", exact: true });
  await expect(create).toBeEnabled();
  await create.press("Enter");
  const drawer = page.getByRole("dialog", { name: "New policy" });
  await expect(drawer.getByLabel("Policy title")).toBeVisible();
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect(fieldError(drawer, "Enter a title of up to 160 characters.")).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(create).toBeFocused();
});
