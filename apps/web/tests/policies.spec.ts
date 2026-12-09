import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";
import { expectOneToastOnly } from "./support/toast";

type Revision = components["schemas"]["PolicyRevision"];
type Policy = components["schemas"]["PolicySummary"];
type PolicyControlLink = components["schemas"]["PolicyControlLink"];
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
const overdueRevision: Revision = {
  ...inForce,
  policyId: "12",
  revision: 3,
  title: overdue.title,
  state: "in_force",
  content: "Company devices and accounts are used for authorised work.",
  createdAt: "2025-10-01T08:00:00Z",
  createdByMemberId: "dana-okafor",
  createdBy: person("dana-okafor", "Dana Okafor"),
  publication: {
    publishedAt: "2025-10-01T09:00:00Z",
    publishedByMemberId: actor.memberId,
    publishedBy: person(actor.memberId, "Marcus Lee"),
    effectiveFrom: "2025-10-01",
    nextReviewOn: "2026-10-01",
    supersedesRevision: 2,
    approvalRecorded: true,
  },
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
  history?: Revision[];
  controls?: PolicyControlLink[];
};

async function fixture(page: Page, options: Policy[] | FixtureOptions = {}) {
  const {
    policies = [summary, overdue],
    currentRevision = draft,
    history,
    controls,
  } = Array.isArray(options) ? { policies: options } : options;
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const revisions: components["schemas"]["RevisePolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, policies, nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/49", (route) => route.fulfill({
    json: { access: actor, policy: summary, currentRevision, lastPublishedRevision: inForce, inForceRevision: inForce },
  }));
  await page.route("**/api/program/policies/12", (route) => route.fulfill({
    json: { access: actor, policy: overdue, currentRevision: overdueRevision, lastPublishedRevision: overdueRevision, inForceRevision: overdueRevision },
  }));
  await page.route(/\/api\/program\/policies\/49\/comparison\?/, (route) =>
    route.fulfill({ json: { access: actor, from: inForce, to: currentRevision, changes } }));
  await page.route(/\/api\/program\/policies\/49\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, links: controls ?? [], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/49\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/49/revisions/2/review", (route) => {
    reviews.push(route.request().postDataJSON());
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.route(/\/api\/program\/policies\/49\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      revisions.push(route.request().postDataJSON());
      return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    }
    if (history) return route.fulfill({ json: { access: actor, revisions: history, nextBefore: null } });
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });
  await page.goto("/?view=policies");
  return { reviews, revisions };
}

async function open(page: Page, title: string = draft.title) {
  const row = page.getByRole("table", { name: "Policies" }).getByRole("button", { name: title, exact: true });
  await expect(row).toBeEnabled();
  await row.press("Enter");
  await expect(page.getByRole("heading", { name: title, level: 1 })).toBeFocused();
}

test("the register shows state, revision in force, owner and next review, with search and a count", { tag: "@narrow" }, async ({ page }) => {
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

test("a record opens with its header strip and shows what changed since the revision in force", { tag: "@narrow" }, async ({ page }) => {
  await fixture(page);
  await open(page);
  const crumbs = page.getByRole("navigation", { name: "Policy navigation" });
  await expect(crumbs.getByRole("link", { name: "Policies", exact: true })).toHaveAttribute("href", "/policies");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();
  const strip = page.getByRole("region", { name: "Policy facts" });
  await expect(strip.getByRole("term")).toHaveCount(5);
  await expect(strip).toContainText("In review");
  await expect(strip).toContainText("Priya Shah");
  await expect(strip).not.toContainText("priya-shah");
  await expect(strip).toContainText("Revision 1 since 2 Nov 2026");
  await expect(strip).toContainText("2 Nov 2027");
  await expect(strip).toContainText("Revision 2 by Marcus Lee");
  await expect(strip.locator('time[datetime="2026-12-02T12:34:50Z"]')).toHaveText(/12:34 UTC$/);
  await expect(page.locator("main code")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Review revision", exact: true })).toBeVisible();
  const comparison = page.getByRole("list", { name: "Changes from revision 1 to revision 2" });
  const items = comparison.getByRole("listitem");
  await expect(items).toHaveCount(4);
  const removed = items.nth(1);
  const added = items.nth(2);
  const unchanged = items.filter({ hasText: "Unchanged" });
  await expect(removed).toContainText("Removed");
  await expect(removed).toContainText("Access is reviewed yearly.");
  await expect(added).toContainText("Added");
  await expect(added).toContainText("Access is reviewed every quarter.");
  await expect(unchanged).toHaveCount(2);
  await expect(comparison.locator("ins, del")).toHaveCount(0);
  await expect(added.locator('[aria-hidden="true"]')).toHaveText("+");
  await expect(removed.locator('[aria-hidden="true"]')).toHaveText("\u2212");
  await expect(unchanged.locator('[aria-hidden="true"]')).toHaveText(["=", "="]);
  const comparisonAria = await comparison.ariaSnapshot();
  expect(comparisonAria).toContain("Added");
  expect(comparisonAria).toContain("Removed");
  expect(comparisonAria).toContain("Unchanged");
  expect(comparisonAria).not.toMatch(/[+\u2212=]\s*(Added|Removed|Unchanged)/);
  await expect(page.getByRole("link", { name: /^Export revision/ })).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
  await crumbs.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("button", { name: draft.title, exact: true })).toBeFocused();
});

test("an in-force policy record shows its state and revision once in a single facts strip", async ({ page }) => {
  await fixture(page);
  await open(page, overdue.title);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: overdue.title, level: 1 })).toBeVisible();
  const strip = page.getByRole("region", { name: "Policy facts" });
  expect(await strip.getByRole("term").count()).toBeLessThanOrEqual(5);
  await expect(page.getByRole("main").getByText("In force", { exact: true })).toHaveCount(1);
  await expect(strip.getByText(/Revision 3/)).toHaveCount(1);
  await expect(strip).toContainText("1 Oct 2025");
});

test("policy history lists revisions as expandable views without a row button", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await open(page);
  await page.getByRole("button", { name: "History", exact: true }).click();
  const history = page.getByRole("region", { name: "Revision history" });
  await expect(history.getByRole("button", { name: /^View revision/ })).toHaveCount(0);
  const first = history.getByRole("button", { name: /^Revision 1\b/ });
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(history.getByText("Access is reviewed yearly.")).toBeHidden();
  await first.press("Enter");
  await expect(first).toHaveAttribute("aria-expanded", "true");
  await expect(history.getByRole("region", { name: "Policy revision 1", exact: true }).getByText("Access is reviewed yearly.")).toBeVisible();
  await first.press("Enter");
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(history.getByText("Access is reviewed yearly.")).toBeHidden();
});

test("a published revision's links to acknowledgements and the timeline carry the policy's own address", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await open(page);
  await page.getByRole("button", { name: "History", exact: true }).click();
  const history = page.getByRole("region", { name: "Revision history" });
  await history.getByRole("button", { name: /^Revision 1\b/ }).press("Enter");
  const revision = history.getByRole("region", { name: "Policy revision 1", exact: true });
  await expect(revision.getByRole("link", { name: "View acknowledgements" })).toHaveAttribute("href", "/policies/49?tab=acknowledgements");
  await expect(revision.getByRole("link", { name: /^View timeline/ })).toHaveAttribute("href", "/policies/49?tab=timeline");
});

test("policy controls and earlier links use the shared heading levels under the record H1", async ({ page }) => {
  const standing = {
    policyId: summary.id, title: summary.title, state: summary.currentState, currentRevision: summary.currentRevision,
    inForceRevision: summary.inForceRevision, nextReviewOn: summary.nextReviewOn, reviewDue: summary.reviewDue,
  };
  const currentLink: PolicyControlLink = {
    id: "9", policy: standing, controlId: "21", controlTitle: "Independent approval of production changes",
    policyRevision: 1, controlRevision: 1, linkedAt: "2026-12-04T09:00:00Z", linkedByMemberId: actor.memberId,
    linkedBy: person(actor.memberId, "Marcus Lee"), unlinkedAt: null, unlinkedByMemberId: null, unlinkedBy: null,
    current: true, requirements: [],
  };
  const endedLink: PolicyControlLink = {
    ...currentLink, id: "6", controlId: "14", controlTitle: "Access control rules",
    unlinkedAt: "2026-11-25T09:00:00Z", unlinkedByMemberId: actor.memberId,
    unlinkedBy: person(actor.memberId, "Marcus Lee"), current: false,
  };
  await fixture(page, { controls: [currentLink, endedLink] });
  await open(page);
  await page.getByRole("button", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Controls this policy supports", level: 2 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Earlier links", level: 3 })).toBeVisible();
  await expect(page.getByRole("main").locator("h4, h5, h6")).toHaveCount(0);
});

test("the register and a record leave no closed drawer in the page", async ({ page }) => {
  await fixture(page);
  await expect(page.getByRole("table", { name: "Policies" })).toBeVisible();
  for (const name of ["Link policy", "Start from a template"]) {
    await expect(page.getByRole("dialog", { name, includeHidden: true })).toHaveCount(0);
  }
  await open(page);
  await expect(page.getByRole("dialog", { name: "Assign policy", includeHidden: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Controls this policy supports", level: 2 })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Link policy", includeHidden: true })).toHaveCount(0);
});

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
});

test("approving another author's revision records the review without a self-approval confirm dialog", async ({ page }) => {
  const peerDraft: Revision = {
    ...draft,
    createdByMemberId: "priya-shah",
    createdBy: person("priya-shah", "Priya Shah"),
  };
  const { reviews } = await fixture(page, { currentRevision: peerDraft });
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review revision" });
  await drawer.getByRole("radio", { name: /^Approve/ }).check();
  await drawer.getByLabel("Review reason").fill("Reviewed independently.");
  await drawer.getByLabel("Effective from").fill("4 Jan 2027");
  await drawer.getByLabel("Effective from").press("Enter");
  await drawer.getByRole("button", { name: "Record review", exact: true }).press("Enter");
  await expect(page.getByRole("alertdialog")).toHaveCount(0);
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ decision: "approved", singleOperator: false, effectiveFrom: "2027-01-04", nextReviewOn: null });
});

test("a minor change disables Save draft with a reason until a reason is entered", async ({ page }) => {
  const { revisions } = await fixture(page);
  await open(page);
  await page.getByRole("button", { name: "More policy actions" }).press("Enter");
  await page.getByRole("menuitem", { name: "New draft revision" }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New draft revision" });
  const save = drawer.getByRole("button", { name: "Save draft", exact: true });
  const status = drawer.getByRole("status").filter({ hasText: /\S/ });
  await expect(save).toBeDisabled();
  await expect(status).toContainText(/\S/);
  await drawer.getByLabel("Policy text").fill("Purpose.\n\nAccess is reviewed monthly.");
  await drawer.getByRole("radio", { name: /^Minor/ }).check();
  await expect(save).toBeDisabled();
  await expect(status).toContainText(/\S/);
  expect(revisions).toEqual([]);
  await drawer.getByLabel("Reason for a minor change").fill("Wording only.");
  await expect(save).toBeEnabled();
  await expect(status).toHaveCount(0);
  await save.press("Enter");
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
  await expect(page.getByRole("heading", { name: created.title, level: 1 })).toBeVisible();
  expect(creates).toHaveLength(1);
  await expectOneToastOnly(page);
});

test("a new policy opens in a drawer, explains why Save draft is disabled, and returns focus on cancel", async ({ page }) => {
  await fixture(page);
  const create = page.getByRole("button", { name: "New policy", exact: true });
  await expect(create).toBeEnabled();
  await create.press("Enter");
  const drawer = page.getByRole("dialog", { name: "New policy" });
  const save = drawer.getByRole("button", { name: "Save draft", exact: true });
  const status = drawer.getByRole("status").filter({ hasText: /\S/ });
  await expect(drawer.getByLabel("Policy title")).toBeVisible();
  await expect(save).toBeDisabled();
  await expect(status).toContainText(/\S/);
  await drawer.getByRole("button", { name: "Cancel", exact: true }).press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(create).toBeFocused();
});

test("Save draft stays disabled with a reason until both policy title and text are entered", async ({ page }) => {
  await fixture(page);
  await page.getByRole("button", { name: "New policy", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New policy" });
  const save = drawer.getByRole("button", { name: "Save draft", exact: true });
  const status = drawer.getByRole("status").filter({ hasText: /\S/ });
  await expect(save).toBeDisabled();
  const titleReason = (await status.textContent())?.trim();
  expect(titleReason).toBeTruthy();

  await drawer.getByLabel("Policy title").fill("Incident response policy");
  await expect(save).toBeDisabled();
  const textReason = (await status.textContent())?.trim();
  expect(textReason).toBeTruthy();
  expect(textReason).not.toBe(titleReason);

  await drawer.getByLabel("Policy text").fill("Security incidents are reported and reviewed.");
  await expect(save).toBeEnabled();
  await expect(status).toHaveCount(0);
});

test("switching Decision away from Approve and back clears rejected date entries so Record review can submit", async ({ page }) => {
  const peerDraft: Revision = {
    ...draft,
    createdByMemberId: "priya-shah",
    createdBy: person("priya-shah", "Priya Shah"),
  };
  const { reviews } = await fixture(page, { currentRevision: peerDraft });
  await open(page);
  await page.getByRole("button", { name: "Review revision", exact: true }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "Review revision" });
  const approve = drawer.getByRole("radio", { name: /^Approve/ });
  const requestChanges = drawer.getByRole("radio", { name: /^Request changes/ });
  const effectiveFrom = drawer.getByLabel("Effective from");
  const nextReview = drawer.getByLabel("Next review");
  const submit = drawer.getByRole("button", { name: "Record review", exact: true });
  const status = drawer.getByRole("status").filter({ hasText: /\S/ });

  await approve.check();
  await drawer.getByLabel("Review reason").fill("Reviewed independently.");
  await effectiveFrom.fill("4 Jan 2027");
  await effectiveFrom.press("Enter");
  await expect(submit).toBeEnabled();
  await expect(status).toHaveCount(0);

  await nextReview.fill("not a date");
  await nextReview.press("Enter");
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);

  await requestChanges.check();
  await approve.check();
  await expect(nextReview).toHaveValue("");
  await expect(effectiveFrom).toHaveValue("4 Jan 2027");
  await expect(submit).toBeEnabled();
  await expect(status).toHaveCount(0);

  await effectiveFrom.fill("not a date");
  await effectiveFrom.press("Enter");
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);

  await requestChanges.check();
  await approve.check();
  await expect(effectiveFrom).toHaveValue("4 Jan 2027");
  await expect(submit).toBeEnabled();
  await expect(status).toHaveCount(0);

  expect(reviews).toEqual([]);
  await submit.click();
  await expect.poll(() => reviews.length).toBe(1);
  expect(reviews[0]).toMatchObject({ decision: "approved", singleOperator: false, effectiveFrom: "2027-01-04", nextReviewOn: null });
});

test("modified and non-primary clicks on the Policies breadcrumb keep the record open without preventing default navigation", async ({ page }) => {
  await fixture(page);
  await open(page);
  const crumbs = page.getByRole("navigation", { name: "Policy navigation" });
  const link = crumbs.getByRole("link", { name: "Policies", exact: true });
  const heading = page.getByRole("heading", { name: draft.title, level: 1 });
  await expect(link).toHaveAttribute("href", "/policies");

  await page.evaluate(() => {
    const capture = window as Window & { __crumbPrevented?: boolean | null };
    capture.__crumbPrevented = null;
    window.addEventListener("click", (event) => {
      capture.__crumbPrevented = event.defaultPrevented;
      event.preventDefault();
    }, { once: true });
  });
  await link.click({ modifiers: ["ControlOrMeta"] });
  expect(await page.evaluate(() => (window as Window & { __crumbPrevented?: boolean | null }).__crumbPrevented)).toBe(false);
  await expect(heading).toBeVisible();

  for (const init of [
    { metaKey: true },
    { ctrlKey: true },
    { shiftKey: true },
    { altKey: true },
    { button: 1 },
  ] as const) {
    const prevented = await link.evaluate((anchor, options) => {
      let preventedByApp = false;
      window.addEventListener("click", (event) => {
        preventedByApp = event.defaultPrevented;
        event.preventDefault();
      }, { once: true });
      anchor.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, button: 0, ...options }));
      return preventedByApp;
    }, init);
    expect(prevented, JSON.stringify(init)).toBe(false);
    await expect(heading).toBeVisible();
  }

  await link.click();
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("button", { name: draft.title, exact: true })).toBeVisible();
});

test("clicking the Policies breadcrumb while a write is in flight keeps the record open and preserves the template draft notice", async ({ page }) => {
  const templateRecord: components["schemas"]["PolicyTemplate"] = {
    id: "incident-response-policy",
    title: "Incident Response Policy",
    purpose: "How security incidents are reported, handled and reviewed.",
    content: "Incident Response Policy\n\nOwner: [Policy Owner]\n\nReport every incident.",
    placeholders: ["[Policy Owner]"],
    starterControls: ["incident-review"],
    shippedPrimaryStarterControl: "incident-review",
    inShippedRequiredPolicies: true,
    ownerRole: "Security lead",
    scope: "The whole organization.",
    sectionOutline: ["Purpose"],
    sources: [],
    frameworkMappings: [{
      framework: "aicpa-soc2-security",
      edition: "2017",
      need: "expected_by_auditors",
      inShippedPack: true,
      basis: "Shipped requiredPolicies entry",
      requirements: ["CC7.3"],
    }],
  };
  const starterLibrary: components["schemas"]["StarterLibrary"] = {
    access: actor,
    version: 10,
    name: "Open Compliance starter controls",
    note: "Written by the Open Compliance project.",
    packs: [{ framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2", active: true }],
    entries: [{
      id: "incident-review",
      title: "Post-incident review",
      objective: "The policy is written, approved and reviewed every year.",
      scope: "The whole program.",
      evidenceType: "policy",
      reviewInterval: "yearly",
      evidence: { evidenceCadence: "policy" },
      status: "available",
      controlId: null,
      mappings: [{ framework: "aicpa-soc2-security", edition: "2017", requirements: ["CC7.3"] }],
    }],
    mappingUpdates: [],
  };
  const templatePolicy: Policy = {
    id: "60",
    title: templateRecord.title,
    currentRevision: 1,
    currentState: "draft",
    latestPublishedRevision: null,
    lastPublishedAt: null,
    createdAt: "2026-12-06T09:00:00Z",
    createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee"),
    ownerMemberId: actor.memberId,
    owner: person(actor.memberId, "Marcus Lee"),
    reviewIntervalMonths: null,
    inForceRevision: null,
    effectiveFrom: null,
    nextReviewOn: null,
    reviewDue: false,
    retiredAt: null,
  };
  const templateRevision: Revision = {
    policyId: templatePolicy.id,
    revision: 1,
    title: templatePolicy.title,
    state: "draft",
    change: null,
    content: templateRecord.content,
    createdAt: templatePolicy.createdAt,
    createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee"),
    submission: null,
    review: null,
    publication: null,
  };
  let policies: Policy[] = [summary, overdue];
  let releaseSubmit = () => {};
  const submitHeld = new Promise<void>((resolve) => { releaseSubmit = resolve; });
  let submitStarted = false;

  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    policies = [templatePolicy, ...policies];
    return route.fulfill({ status: 201, json: { access: actor, revision: templateRevision } });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], notAdopted: [], nextAfter: null } }));
  await page.route("**/api/program/policies/templates", (route) =>
    route.fulfill({ json: { access: actor, licenceNote: "Licence.", sourceNote: "Sources.", templates: [templateRecord] } }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: starterLibrary }));
  await page.route("**/api/program/policies/60", (route) => route.fulfill({
    json: { access: actor, policy: templatePolicy, currentRevision: templateRevision, lastPublishedRevision: null, inForceRevision: null },
  }));
  await page.route(/\/api\/program\/policies\/60\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
  await page.route(/\/api\/program\/policies\/60\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.route("**/api/program/policies/60/revisions/1/submit", async (route) => {
    submitStarted = true;
    await submitHeld;
    return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
  });

  await page.goto("/?view=policies");
  await page.getByRole("button", { name: "Start from template", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Start from a template" });
  await dialog.getByRole("button", { name: /^Template/ }).click();
  await page.getByRole("option", { name: templateRecord.title }).click();
  await dialog.getByRole("button", { name: "Create draft", exact: true }).click();

  const heading = page.getByRole("heading", { name: templatePolicy.title, level: 1 });
  const unlinked = page.getByRole("list", { name: "Controls the draft is not linked to" });
  const submit = page.getByRole("button", { name: "Submit for review", exact: true });
  const policiesLink = page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true });
  await expect(heading).toBeVisible();
  await expect(unlinked).toContainText("Post-incident review");

  await submit.click();
  await expect.poll(() => submitStarted).toBe(true);
  await expect(submit).toBeDisabled();

  await policiesLink.click();
  await expect(heading).toBeVisible();
  await expect(unlinked).toBeVisible();

  releaseSubmit();
  await expect(submit).toBeEnabled();
  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "Review revision" }).click();
  await page.getByRole("dialog", { name: "Review revision" }).getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(unlinked).toBeVisible();

  await policiesLink.click();
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("button", { name: templatePolicy.title, exact: true })).toBeVisible();
});

test("a policy record has its own address under Policies, keeps its open tab in the URL, and reload, Back and a copied link return to both", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await open(page);
  await expect(page).toHaveURL("/policies/49");

  await page.getByRole("button", { name: "History", exact: true }).click();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Reload keeps the same policy record and open tab.
  await page.reload();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Back from the Policies breadcrumb returns to the same record and open tab.
  const copiedLink = page.url();
  await page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true }).click();
  await expect(page).toHaveURL("/policies");
  await expect(page.getByRole("heading", { name: "All policies", level: 2 })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Back again returns to the Policies list in one step because tab switches replace history.
  await page.goBack();
  await expect(page).toHaveURL("/policies");
  await expect(page.getByRole("heading", { name: "All policies", level: 2 })).toBeVisible();

  // A copied link opens the same policy record and tab directly.
  await page.goto(copiedLink);
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Returning to the default Revision tab drops the tab query parameter while keeping the record address.
  await page.getByRole("button", { name: "Revision", exact: true }).click();
  await expect(page).toHaveURL("/policies/49");
  await expect(page.getByRole("region", { name: "Current revision", exact: true })).toBeVisible();
});

test("a missing, malformed or unreadable policy shows the not-found state with a link back to Policies", async ({ page }) => {
  const malformedRequests: string[] = [];
  await fixture(page);
  await page.route("**/api/program/policies/999999", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/program/policies/not-a-policy", (route) => {
    malformedRequests.push(route.request().url());
    return route.fulfill({ status: 400, json: { error: "invalid_id" } });
  });
  await page.route("**/api/program/policies/888", (route) =>
    route.fulfill({ status: 200, json: { access: actor, policy: { broken: true } } }));

  // Missing policy (404).
  await page.goto("/policies/999999?tab=history");
  await expect(page).toHaveURL("/policies/999999?tab=history");
  await expect(page.getByRole("heading", { level: 1, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Policies unavailable" })).toHaveCount(0);
  const backLink = page.getByRole("link", { name: "Back to policies", exact: true });
  await expect(backLink).toHaveAttribute("href", "/policies");
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);

  await backLink.click();
  await expect(page).toHaveURL("/policies");
  await expect(page.getByRole("table", { name: "Policies" }).getByRole("button", { name: draft.title, exact: true })).toBeVisible();

  // Malformed policy ID never calls the API and shows the not-found state.
  await page.goto("/policies/not-a-policy");
  await expect(page.getByRole("heading", { level: 1, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to policies", exact: true })).toHaveAttribute("href", "/policies");
  expect(malformedRequests).toEqual([]);

  // Unreadable policy payload shows the not-found state with a link back to Policies.
  await page.goto("/policies/888");
  await expect(page.getByRole("heading", { level: 1, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to policies", exact: true })).toHaveAttribute("href", "/policies");
});
