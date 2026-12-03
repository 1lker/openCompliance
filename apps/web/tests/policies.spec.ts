import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Revision = components["schemas"]["PolicyRevision"];
type Policy = components["schemas"]["PolicySummary"];
const actor = { workspaceId: "policy-fixture", memberId: "policy-operator", role: "operator" } satisfies WorkspaceAccess;
const evidenceDirectory = process.env.OPEN_COMPLIANCE_SCREENSHOT_DIR;
const inForce: Revision = {
  policyId: "49", revision: 1, title: "Deployment access policy", state: "in_force", change: null,
  content: "Purpose.\n\nAccess is reviewed yearly.\n\nOwners approve access.",
  createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "policy-author",
  submission: { submittedAt: "2026-11-02T08:35:00Z", submittedByMemberId: "policy-author" },
  review: { decision: "approved", reason: "Independent approval for the deployment team.", reviewedAt: "2026-11-02T09:12:21Z",
    reviewedByMemberId: actor.memberId, singleOperator: false },
  publication: { publishedAt: "2026-11-02T09:12:21Z", publishedByMemberId: actor.memberId, effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02", supersedesRevision: null, approvalRecorded: true },
};
const draft: Revision = {
  ...inForce, revision: 2, state: "in_review", content: "Purpose.\n\nAccess is reviewed every quarter.\n\nOwners approve access.",
  createdAt: "2026-12-02T12:34:50Z", createdByMemberId: actor.memberId, change: { class: "material", reason: null },
  submission: { submittedAt: "2026-12-02T12:40:00Z", submittedByMemberId: actor.memberId }, review: null, publication: null,
};
const summary: Policy = {
  id: "49", title: draft.title, currentRevision: 2, currentState: "in_review", latestPublishedRevision: 1,
  lastPublishedAt: inForce.publication!.publishedAt, createdAt: inForce.createdAt, createdByMemberId: "policy-author",
  ownerMemberId: "policy-author", reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02",
  nextReviewOn: "2027-11-02", reviewDue: false, retiredAt: null,
};
const changes = [
  { kind: "unchanged", text: "Purpose.\n" },
  { kind: "removed", text: "Access is reviewed yearly." },
  { kind: "added", text: "Access is reviewed every quarter." },
  { kind: "unchanged", text: "\nOwners approve access." },
];

async function fixture(page: Page) {
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const revisions: components["schemas"]["RevisePolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies: [summary], nextBefore: null } }));
  await page.route("**/api/program/policies/49", (route) => route.fulfill({
    json: { access: actor, policy: summary, currentRevision: draft, lastPublishedRevision: inForce, inForceRevision: inForce },
  }));
  await page.route(/\/api\/program\/policies\/49\/comparison\?/, (route) =>
    route.fulfill({ json: { access: actor, from: inForce, to: draft, changes } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/1\/acknowledgements/, (route) =>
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
  const open = page.getByRole("list", { name: "Policy library" }).getByRole("button", { name: draft.title, exact: true });
  await expect(open).toBeEnabled();
  await open.press("Enter");
  await expect(page.getByRole("heading", { name: draft.title, level: 2 })).toBeFocused();
  return { reviews, revisions };
}

test("shows lifecycle, owner, governing dates and the change from the revision in force", async ({ page }, info) => {
  await fixture(page);
  const library = page.getByRole("list", { name: "Policy library" });
  await expect(library).toContainText("In review · revision 2");
  await expect(library).toContainText("policy-author");
  const comparison = page.getByRole("list", { name: "Changes from revision 1 to revision 2" });
  await expect(comparison.locator("del")).toHaveText("Access is reviewed yearly.");
  await expect(comparison.locator("ins")).toHaveText("Access is reviewed every quarter.");
  await expect(page.locator("time[datetime='2027-11-02']").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision in force" })).toContainText("In force · revision 1");
  await expect(page.getByRole("link", { name: /^Export revision/ })).toHaveCount(0);
  const scan = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  if (evidenceDirectory && info.project.name.startsWith("chromium")) {
    await page.screenshot({ path: `${evidenceDirectory}/policy-detail-${page.viewportSize()!.width}.png`, fullPage: true });
  }
});

test("own approval needs the single-operator choice and an effective date", async ({ page }, info) => {
  const { reviews } = await fixture(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review policy revision" });
  await drawer.getByRole("button", { name: "Approve revision", exact: true }).press("Enter");
  await drawer.getByLabel("Review reason").fill("Ready for the deployment team.");
  await drawer.getByLabel("Effective from").fill("2027-01-04");
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(drawer.locator("p[role=alert]")).toBeVisible();
  expect(reviews).toEqual([]);
  if (evidenceDirectory && info.project.name.startsWith("chromium")) {
    await page.screenshot({ path: `${evidenceDirectory}/policy-approval-drawer-${page.viewportSize()!.width}.png` });
  }
  await drawer.getByLabel("Approve without an independent approver").check();
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ decision: "approved", singleOperator: true, effectiveFrom: "2027-01-04", nextReviewOn: null });
});

test("a minor change cannot be saved without a reason", async ({ page }) => {
  const { revisions } = await fixture(page);
  await page.getByRole("button", { name: "New draft revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New draft revision" });
  await drawer.getByLabel("Policy text").fill("Purpose.\n\nAccess is reviewed monthly.");
  await drawer.getByRole("radio", { name: /^Minor/ }).check();
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect(drawer.locator("p[role=alert]")).toBeVisible();
  expect(revisions).toEqual([]);
  await drawer.getByLabel("Reason for a minor change").fill("Wording only.");
  await drawer.getByRole("button", { name: "Save draft", exact: true }).press("Enter");
  await expect.poll(() => revisions.length).toBe(1);
  expect(revisions[0]).toMatchObject({ changeClass: "minor", changeReason: "Wording only.", expectedRevision: 2 });
});
