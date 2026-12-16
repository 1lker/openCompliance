import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { refusedSave } from "./support/refusedSave";
import { expectSelectedTabPanel } from "./support/tabs";
import { clippedButtons, clippedStatuses, clippedText, doubleTextSize, horizontalOverflow, splitWords } from "./support/textZoom";
import { expectOneToastOnly, notifications } from "./support/toast";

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
};

/** The value of the fact labelled `label` inside `scope`. */
function factValue(scope: Locator, label: string) {
  return scope.getByRole("term").filter({ hasText: new RegExp(`^${label}$`) }).locator("+ dd");
}

async function fixture(page: Page, options: Policy[] | FixtureOptions = {}) {
  const {
    policies: initialPolicies = [summary, overdue],
    currentRevision = draft,
    history,
  } = Array.isArray(options) ? { policies: options } : options;
  let policies = [...initialPolicies];
  const reviews: components["schemas"]["ReviewPolicy"][] = [];
  const revisions: components["schemas"]["RevisePolicy"][] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: actor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const q = new URL(route.request().url()).searchParams.get("q");
    const matching = q
      ? policies.filter((policy) => policy.title.toLowerCase().includes(q.toLowerCase()))
      : policies;
    return route.fulfill({ json: { access: actor, policies: matching, nextBefore: null } });
  });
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
    route.fulfill({ json: { access: actor, links: [], nextBefore: null } }));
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
  return {
    reviews,
    revisions,
    setPolicies: (next: Policy[]) => { policies = [...next]; },
  };
}

/** The library's rows: one paged table, or one table for each group of the library. */
function policyList(page: Page) {
  return page.getByRole("main");
}

async function open(page: Page, title: string = draft.title) {
  const row = policyList(page).getByRole("link", { name: title, exact: true });
  await expect(row).toBeVisible();
  await row.press("Enter");
  const peek = page.getByRole("dialog", { name: title });
  await expect(peek).toBeVisible();
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page.getByRole("heading", { name: title, level: 1 })).toBeFocused();
}

test("the register hides search when empty and shows state, owner display name, overdue review and search when populated", async ({ page }) => {
  const { setPolicies } = await fixture(page, []);
  await expect(page.getByRole("heading", { name: "No policies yet", level: 2 })).toBeVisible();
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await expect(page.getByRole("searchbox", { name: "Search policies" })).toHaveCount(0);

  setPolicies([summary, overdue]);
  await page.reload();
  const table = policyList(page);
  await expect(table.getByRole("link", { name: draft.title, exact: true })).toBeVisible();
  await expect(page.getByText("2 policies", { exact: true })).toBeVisible();
  await expect(table).toContainText("In review");
  await expect(table).toContainText("Priya Shah");
  await expect(table).not.toContainText("priya-shah");
  await expect(table).toContainText("Overdue · due 1 Oct 2026");
  await expect(page.getByRole("button", { name: "New policy", exact: true })).toHaveCount(1);
  await page.getByRole("searchbox", { name: "Search policies" }).fill("acceptable");
  await expect(page.getByText("1 policy", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: draft.title, exact: true })).toHaveCount(0);
  await page.getByRole("searchbox", { name: "Search policies" }).fill("nothing like this");
  await expect(page.getByRole("heading", { name: "No policies match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear search", exact: true }).press("Enter");
  await expect(page.getByText("2 policies", { exact: true })).toBeVisible();
});

test("a record shows its facts strip, comparison diff, expandable history revisions, unmounted drawers and returns focus on breadcrumb", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await expect(policyList(page).getByRole("link", { name: draft.title, exact: true })).toBeVisible();
  for (const name of ["Link policy", "Start from a template"]) {
    await expect(page.getByRole("dialog", { name, includeHidden: true })).toHaveCount(0);
  }

  await open(page);
  await expect(page.getByRole("dialog", { name: "Assign policy", includeHidden: true })).toHaveCount(0);
  const crumbs = page.getByRole("navigation", { name: "Policy navigation" });
  await expect(crumbs.getByRole("link", { name: "Policies", exact: true })).toHaveAttribute("href", "/policies");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();

  const strip = page.getByRole("region", { name: "Policy facts" });
  await expect(strip).toContainText("In review");
  await expect(strip).toContainText("Priya Shah");
  await expect(strip).not.toContainText("priya-shah");
  await expect(strip).toContainText("Revision 1 since 2 Nov 2026");
  await expect(strip).toContainText("2 Nov 2027");
  await expect(strip).toContainText("Revision 2");
  const current = page.getByRole("region", { name: "Current revision" });
  await expect(factValue(current, "Drafted")).toContainText("Marcus Lee");
  await expect(current.locator('time[datetime="2026-12-02T12:34:50Z"]')).toHaveText(/12:34 UTC$/);
  await expect(page.getByRole("button", { name: "Review revision", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: /^Download (Markdown|PDF)$/ })).toHaveCount(0);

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
  const comparisonAria = await comparison.ariaSnapshot();
  expect(comparisonAria).toContain("Added");
  expect(comparisonAria).toContain("Removed");
  expect(comparisonAria).toContain("Unchanged");
  expect(comparisonAria).not.toMatch(/[+\u2212=]\s*(Added|Removed|Unchanged)/);

  // History lists revisions as expandable views without a row button and without links that repeat the tabs.
  await page.getByRole("tab", { name: "History", exact: true }).click();
  const historyRegion = page.getByRole("region", { name: "Revision history" });
  await expect(historyRegion.getByRole("button", { name: /^View revision/ })).toHaveCount(0);
  const first = historyRegion.getByRole("button", { name: /^Revision 1\b/ });
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(historyRegion.getByText("Access is reviewed yearly.")).toBeHidden();
  await first.press("Enter");
  await expect(first).toHaveAttribute("aria-expanded", "true");
  const revision = historyRegion.getByRole("region", { name: "Policy revision 1", exact: true });
  await expect(revision.getByText("Access is reviewed yearly.")).toBeVisible();
  await expect(revision.getByRole("heading")).toHaveCount(0);
  await expect(revision.getByRole("link")).toHaveCount(0);
  await expect(revision.getByRole("button", { name: "View point-in-time roster", exact: true })).toBeVisible();
  await first.press("Enter");
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(historyRegion.getByText("Access is reviewed yearly.")).toBeHidden();

  // Controls tab also leaves no closed Link controls drawer in the DOM.
  await page.getByRole("tab", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Controls this policy supports", level: 2 })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Link controls", includeHidden: true })).toHaveCount(0);

  // Returning via breadcrumb restores focus to the opened policy row.
  await crumbs.getByRole("link", { name: "Policies", exact: true }).click();
  await expect(policyList(page).getByRole("link", { name: draft.title, exact: true })).toBeFocused();

  // Opening an in-force record deduplicates state and revision in the facts strip.
  await open(page, overdue.title);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: overdue.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("main").getByText("In force", { exact: true })).toHaveCount(1);
  await expect(strip.getByText(/Revision 3/)).toHaveCount(1);
  await expect(strip).toContainText("1 Oct 2025");
});

test("History lists the owner changes of a policy, with the reason a member handover gave", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  const dana = person("dana-okafor", "Dana Okafor");
  const priya = person("priya-shah", "Priya Shah");
  const governance = {
    policyId: "49", previousReviewIntervalMonths: 12, reviewIntervalMonths: 12,
    changedByMemberId: actor.memberId, changedBy: person(actor.memberId, "Marcus Lee"),
  };
  await page.route(/\/api\/program\/policies\/49\/governance\/revisions(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: actor,
      revisions: [
        { ...governance, revision: 3, previousOwnerMemberId: dana.id, previousOwner: dana, ownerMemberId: priya.id, owner: priya,
          changedAt: "2026-12-10T09:00:00Z", handover: { reason: "Dana Okafor is leaving; Priya Shah takes over her policies." } },
        { ...governance, revision: 2, previousOwnerMemberId: priya.id, previousOwner: priya, ownerMemberId: priya.id, owner: priya,
          previousReviewIntervalMonths: 6, changedAt: "2026-12-05T09:00:00Z" },
      ],
      nextBefore: null,
    },
  }));
  await open(page);
  await page.getByRole("tab", { name: "History", exact: true }).click();

  const changes = page.getByRole("region", { name: "Revision history" }).getByRole("list", { name: "Policy owner changes", exact: true });
  const items = changes.getByRole("listitem");
  await expect(items).toHaveCount(1);
  await expect(items.first()).toContainText("Handed over from Dana Okafor to Priya Shah");
  await expect(items.first()).toContainText("Dana Okafor is leaving; Priya Shah takes over her policies.");
  await expect(items.first()).toContainText("Marcus Lee");
  await expect(items.first().locator('time[datetime="2026-12-10T09:00:00Z"]')).toBeVisible();
});

test("changing a policy's owner posts only the owner to its owner endpoint, shows the owner the reply names and keeps focus on the owner", async ({ page }) => {
  const priya = person("priya-shah", "Priya Shah");
  const omar = person("omar-haddad", "Omar Haddad");
  const writes: unknown[] = [];
  await page.route("**/api/workspace/members*", (route) => {
    const prefix = (new URL(route.request().url()).searchParams.get("prefix") ?? "").toLowerCase();
    const found = [priya, omar].filter((one) => one.displayName.toLowerCase().startsWith(prefix));
    return route.fulfill({ json: memberPage(actor, found.map((one) => [one.id, one.displayName] as const)) });
  });
  await page.route("**/api/program/policies/49/owner", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 201, json: { access: actor, policy: { ...summary, ownerMemberId: omar.id, owner: omar } } });
  });
  await fixture(page);
  await open(page);

  const owner = page.getByRole("combobox", { name: "Owner: Priya Shah" });
  await owner.focus();
  await page.keyboard.press("Enter");
  await page.keyboard.type("Omar");
  await expect(page.getByRole("option", { name: /Priya Shah/ })).toHaveCount(0);
  await expect(page.getByRole("option", { name: /Omar Haddad/ })).toBeVisible();
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");

  // The owner endpoint saves only the owner with a request ID and never sends back reviewIntervalMonths.
  const changed = page.getByRole("combobox", { name: "Owner: Omar Haddad" });
  await expect(changed).toBeVisible();
  expect(writes).toEqual([
    { workspaceId: actor.workspaceId, memberId: actor.memberId, requestId: expect.any(String), ownerMemberId: omar.id },
  ]);
  // The save is a change to the record on screen, not a new record: focus stays where the person was.
  await expect(changed).toBeFocused();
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
  await expect(drawer.getByLabel("Effective from")).not.toHaveValue("");

  await drawer.getByLabel("Review reason").fill("Ready for the deployment team.");
  await expect(submit).toBeEnabled();
  await expect(drawer.getByRole("radio", { name: /^Request changes/ })).not.toBeChecked();
  expect(reviews).toEqual([]);

  await drawer.getByLabel("Effective from").fill("");
  await drawer.getByLabel("Effective from").press("Enter");
  await expect(submit).toBeDisabled();
  await expect(status).toContainText(/\S/);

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

test("approving another author's revision skips self-approval confirmation and Decision switch clears rejected dates", async ({ page }) => {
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
  const effectiveFrom = drawer.getByLabel("Effective from", { exact: true });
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
  await submit.press("Enter");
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

test("a new policy drawer explains disabled Save draft, restores focus on cancel, and confirms save with one toast", async ({ page }) => {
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

  await create.press("Enter");
  await expect(save).toBeDisabled();
  const titleReason = (await status.textContent())?.trim();
  expect(titleReason).toBeTruthy();

  await drawer.getByLabel("Policy title").fill(created.title);
  await expect(save).toBeDisabled();
  const textReason = (await status.textContent())?.trim();
  expect(textReason).toBeTruthy();
  expect(textReason).not.toBe(titleReason);

  await drawer.getByLabel("Policy text").fill(created.content);
  await expect(save).toBeEnabled();
  await expect(status).toHaveCount(0);

  await save.press("Enter");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("heading", { name: created.title, level: 1 })).toBeVisible();
  expect(creates).toHaveLength(1);
  await expectOneToastOnly(page);
});

test("a refused new policy keeps the drawer with what was typed, and the retry after signing in again saves it", async ({ page }) => {
  const created: Revision = { ...inForce, policyId: "77", revision: 1, title: "Vendor access policy", state: "draft",
    content: "Purpose.\n\nVendors get access only for the work they are contracted for.", change: null, submission: null,
    review: null, publication: null, createdAt: "2026-12-04T08:00:00Z", createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee") };
  const createdSummary: Policy = { ...summary, id: "77", title: created.title, currentRevision: 1, currentState: "draft",
    latestPublishedRevision: null, lastPublishedAt: null, createdAt: created.createdAt, createdByMemberId: actor.memberId,
    createdBy: person(actor.memberId, "Marcus Lee"), ownerMemberId: actor.memberId, owner: person(actor.memberId, "Marcus Lee"),
    inForceRevision: null, effectiveFrom: null, nextReviewOn: null, reviewDue: false };
  let policies: Policy[] = [summary, overdue];
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const refusal = await refusedSave(page, actor);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fulfill({ json: { access: actor, policies, nextBefore: null } });
    return refusal.answer(route, () => {
      policies = [createdSummary, ...policies];
      return route.fulfill({ status: 201, json: { access: actor, revision: created } });
    });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: actor, required: [], nextAfter: null } }));
  await page.route("**/api/program/policies/77", (route) => route.fulfill({
    json: { access: actor, policy: createdSummary, currentRevision: created, lastPublishedRevision: null, inForceRevision: null },
  }));
  await page.route(/\/api\/program\/policies\/77\/revisions\/\d+\/acknowledgements/, (route) =>
    route.fulfill({ json: { access: actor, assignments: [], nextBefore: null } }));
  await page.goto("/policies");

  await page.getByRole("button", { name: "New policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New policy" });
  const title = drawer.getByLabel("Policy title");
  const text = drawer.getByLabel("Policy text");
  await title.fill(created.title);
  await text.fill(created.content);

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Save draft", exact: true }).click(),
    expectKept: async () => {
      await expect(title).toHaveValue(created.title);
      await expect(text).toHaveValue(created.content);
    },
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ title: created.title, content: created.content });
  await expect(page.getByRole("heading", { name: created.title, level: 1 })).toBeVisible();
});

test("a refused new draft revision keeps the drawer with the typed text, and the retry after signing in again saves it", async ({ page }) => {
  await fixture(page);
  const refusal = await refusedSave(page, actor);
  const content = "Purpose.\n\nAccess is reviewed monthly.";
  let saved: Revision | undefined;
  await page.route(/\/api\/program\/policies\/49\/revisions(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    return refusal.answer(route, () => {
      saved = {
        ...draft, revision: 3, state: "draft", content, change: { class: "material", reason: null }, submission: null,
        review: null, publication: null, createdAt: "2026-12-05T08:00:00Z", createdByMemberId: actor.memberId,
        createdBy: person(actor.memberId, "Marcus Lee"),
      };
      return route.fulfill({ status: 201, json: { access: actor, revision: saved } });
    });
  });
  await page.route("**/api/program/policies/49", (route) => (saved
    ? route.fulfill({ json: {
      access: actor, policy: { ...summary, currentRevision: 3, currentState: "draft" }, currentRevision: saved,
      lastPublishedRevision: inForce, inForceRevision: inForce,
    } })
    : route.fallback()));
  await open(page);
  await page.getByRole("button", { name: "More policy actions" }).click();
  await page.getByRole("menuitem", { name: "New draft revision" }).click();
  const drawer = page.getByRole("dialog", { name: "New draft revision" });
  const text = drawer.getByLabel("Policy text");
  await text.fill(content);
  const material = drawer.getByRole("radio", { name: /^Material/ });
  await material.check();

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Save draft", exact: true }).click(),
    expectKept: async () => {
      await expect(text).toHaveValue(content);
      await expect(material).toBeChecked();
    },
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ content, changeClass: "material", expectedRevision: 2 });
});

test("clicking the Policies breadcrumb while a write is in flight keeps the record open and preserves the template draft notice", async ({ page }) => {
  const templateRecord: components["schemas"]["PolicyTemplate"] = {
    id: "incident-response-policy",
    title: "Incident Response Policy",
    purpose: "How security incidents are reported, handled and reviewed.",
    content: "Incident Response Policy\n\nOwner: [Policy Owner]\n\nReport every incident.",
    placeholders: ["[Policy Owner]"],
    version: 1,
    guidance: ["Name the reporting channel."],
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
  await expect(policyList(page).getByRole("link", { name: templatePolicy.title, exact: true })).toBeVisible();
});

test("a policy record keeps its URL and tab across reload, Back and copied links, and honors modified breadcrumb clicks", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await open(page);
  await expect(page).toHaveURL("/policies/49");

  await page.getByRole("tab", { name: "History", exact: true }).click();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Reload keeps the same policy record and open tab.
  await page.reload();
  await expect(page).toHaveURL("/policies/49?tab=history");
  const heading = page.getByRole("heading", { name: draft.title, level: 1 });
  await expect(heading).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Modified and non-primary clicks on the Policies breadcrumb keep the record open without preventing default navigation.
  const copiedLink = page.url();
  const link = page.getByRole("navigation", { name: "Policy navigation" }).getByRole("link", { name: "Policies", exact: true });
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

  // Back from the Policies breadcrumb returns to the same record and open tab.
  await link.click();
  await expect(page).toHaveURL("/policies");
  await expect(page.getByRole("heading", { name: "Policies", level: 1, exact: true })).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(heading).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Back again returns to the Policies list in one step because tab switches replace history.
  await page.goBack();
  await expect(page).toHaveURL("/policies");
  await expect(page.getByRole("heading", { name: "Policies", level: 1, exact: true })).toBeVisible();

  // A copied link opens the same policy record and tab directly.
  await page.goto(copiedLink);
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expect(heading).toBeVisible();
  await expect(page.getByRole("region", { name: "Revision history", exact: true })).toBeVisible();

  // Returning to the default Revision tab drops the tab query parameter while keeping the record address.
  await page.getByRole("tab", { name: "Revision", exact: true }).click();
  await expect(page).toHaveURL("/policies/49");
  await expect(page.getByRole("region", { name: "Current revision", exact: true })).toBeVisible();
});

test("a policy record's sections are tabs that each name the panel they show", async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await open(page);
  await expectSelectedTabPanel(page, "Policy sections", "Revision");

  const tablist = page.getByRole("tablist", { name: "Policy sections", exact: true });
  await tablist.getByRole("tab", { name: "Revision", exact: true }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(tablist.getByRole("tab", { name: "Acknowledgements", exact: true })).toBeFocused();

  await tablist.getByRole("tab", { name: "History", exact: true }).click();
  await expect(page).toHaveURL("/policies/49?tab=history");
  await expectSelectedTabPanel(page, "Policy sections", "History");
  await expect(page.getByRole("tabpanel").getByRole("region", { name: "Revision history", exact: true })).toBeVisible();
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
  await expect(page.getByRole("heading", { level: 2, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Policies unavailable" })).toHaveCount(0);
  const backLink = page.getByRole("link", { name: "Back to policies", exact: true });
  await expect(backLink).toHaveAttribute("href", "/policies");

  await backLink.click();
  await expect(page).toHaveURL("/policies");
  await expect(policyList(page).getByRole("link", { name: draft.title, exact: true })).toBeVisible();

  // Malformed policy ID never calls the API and shows the not-found state.
  await page.goto("/policies/not-a-policy");
  await expect(page.getByRole("heading", { level: 2, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to policies", exact: true })).toHaveAttribute("href", "/policies");
  expect(malformedRequests).toEqual([]);

  // Unreadable policy payload shows the not-found state with a link back to Policies.
  await page.goto("/policies/888");
  await expect(page.getByRole("heading", { level: 2, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to policies", exact: true })).toHaveAttribute("href", "/policies");
});

test("with text at 200%, the policy filters show their chosen value whole on a phone", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "The filters stack one to a line only on a phone");
  await fixture(page);
  await page.goto("/policies");
  await expect(page.getByRole("heading", { name: "Policies", level: 1 })).toBeVisible();
  await doubleTextSize(page);

  const nextReview = page.getByRole("combobox", { name: "Next review", exact: true });
  await expect(nextReview).toHaveText(/Any review date/);
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  for (const name of ["State", "Owner", "Next review"]) {
    await expect.poll(() => clippedText(page.getByRole("combobox", { name, exact: true }))).toEqual([]);
  }
});

test("with text at 200%, a policy record keeps its header actions, facts and status whole inside the screen", { tag: "@narrow" }, async ({ page }) => {
  await fixture(page, { history: [draft, inForce] });
  await page.goto("/policies/49");
  const heading = page.getByRole("heading", { name: draft.title, level: 1 });
  await expect(heading).toBeVisible();
  await doubleTextSize(page);

  const header = page.locator("header", { has: heading });
  const facts = page.getByRole("region", { name: "Policy facts", exact: true });
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  await expect(header.getByRole("button", { name: "More policy actions", exact: true })).toBeInViewport({ ratio: 1 });
  await expect.poll(() => clippedButtons(header)).toEqual([]);
  // The header's buttons end above the tabs under it.
  const firstTab = page.getByRole("tab").first();
  await expect.poll(async () => {
    const tabTop = (await firstTab.boundingBox())?.y ?? 0;
    const bottoms = await header.getByRole("button").evaluateAll((buttons) => buttons.map((button) => button.getBoundingClientRect().bottom));
    return bottoms.filter((bottom) => bottom > tabTop + 1).length;
  }).toBe(0);
  await expect.poll(() => clippedStatuses(facts)).toEqual([]);
  await expect.poll(() => splitWords(facts)).toEqual([]);
});

test("with text at 200%, a policy record's menu scrolls to its last item on a phone and offers the revision's downloads", { tag: "@narrow" }, async ({ page }) => {
  await fixture(page);
  await page.goto("/policies/12");
  await expect(page.getByRole("heading", { name: overdue.title, level: 1 })).toBeVisible();
  await doubleTextSize(page);

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Download Markdown", exact: true })).toBeEnabled();
  await expect(page.getByRole("menuitem", { name: "Download PDF", exact: true })).toBeEnabled();
  const last = page.getByRole("menuitem", { name: "Audience directory & exclusions", exact: true });
  await last.scrollIntoViewIfNeeded();
  await expect(last).toBeInViewport({ ratio: 1 });
});

test("a policy record's PDF downloads from its menu, and a server error keeps the record and says so", { tag: "@webkit" }, async ({ page }) => {
  await fixture(page);
  let failing = true;
  await page.route("**/api/program/policies/12/revisions/3/pdf", (route) => failing
    ? route.fulfill({ status: 500, json: { error: "internal_error" } })
    : route.fulfill({
      status: 200,
      headers: { "content-type": "application/pdf", "content-disposition": 'attachment; filename="acceptable-use-policy-revision-3.pdf"' },
      body: Buffer.from("%PDF-1.7\n%synthetic\n"),
    }));
  await page.goto("/policies/12");
  const heading = page.getByRole("heading", { name: overdue.title, level: 1 });
  await expect(heading).toBeVisible();

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Download PDF", exact: true }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(heading).toBeVisible();
  await expect(page).toHaveURL("/policies/12");

  failing = false;
  const saved = page.waitForEvent("download");
  await notifications(page).getByRole("button", { name: "Retry", exact: true }).click();
  expect((await saved).suggestedFilename()).toBe("acceptable-use-policy-revision-3.pdf");
  await expect(heading).toBeVisible();
});

test("a policy record's Markdown downloads from its menu, and a server error keeps the record and says so", { tag: "@webkit" }, async ({ page }) => {
  await fixture(page);
  let failing = true;
  await page.route("**/api/program/policies/12/revisions/3/export", (route) => failing
    ? route.fulfill({ status: 500, json: { error: "internal_error" } })
    : route.fulfill({
      status: 200,
      headers: { "content-type": "text/markdown; charset=utf-8", "content-disposition": 'attachment; filename="acceptable-use-policy-revision-3.md"' },
      body: "# Acceptable use policy\n",
    }));
  await page.goto("/policies/12");
  const heading = page.getByRole("heading", { name: overdue.title, level: 1 });
  await expect(heading).toBeVisible();

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Download Markdown", exact: true }).click();
  await expect(notifications(page).getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(heading).toBeVisible();
  await expect(page).toHaveURL("/policies/12");

  failing = false;
  const saved = page.waitForEvent("download");
  await notifications(page).getByRole("button", { name: "Retry", exact: true }).click();
  expect((await saved).suggestedFilename()).toBe("acceptable-use-policy-revision-3.md");
  await expect(heading).toBeVisible();
});

test("the policy text editor previews Markdown and moves to a chosen section in either view", { tag: ["@webkit", "@narrow"] }, async ({ page }) => {
  const { revisions } = await fixture(page);
  await page.goto("/policies/49");
  await expect(page.getByRole("heading", { name: draft.title, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "More policy actions" }).press("Enter");
  await page.getByRole("menuitem", { name: "New draft revision" }).press("Enter");
  const drawer = page.getByRole("dialog", { name: "New draft revision" });
  const text = drawer.getByRole("textbox", { name: "Policy text", exact: true });
  const body = [
    "# Access policy",
    "",
    "Owner: Security lead",
    "Approver: Chief executive",
    "",
    "1. Purpose",
    "",
    ...Array.from({ length: 30 }, (_, index) => `Line ${index + 1} of the purpose.`),
    "",
    "2. Scope",
    "",
    "- Every employee",
    "- Every **contractor**",
  ].join("\n");
  await text.fill(body);
  const sections = drawer.getByRole("button", { name: "Sections", exact: true });
  await sections.click();
  await expect(page.getByRole("menuitem")).toHaveText(["Access policy", "1. Purpose", "2. Scope"]);
  await page.getByRole("menuitem", { name: "2. Scope", exact: true }).click();
  await expect(text).toBeFocused();
  await expect.poll(() => text.evaluate((field: HTMLTextAreaElement) => field.value.slice(field.selectionStart, field.selectionEnd)))
    .toBe("2. Scope");
  await expect.poll(() => text.evaluate((field: HTMLTextAreaElement) => field.scrollTop)).toBeGreaterThan(0);

  await drawer.getByRole("radio", { name: "Preview", exact: true }).click();
  const preview = drawer.getByRole("region", { name: "Preview", exact: true });
  await expect(preview.getByRole("heading", { name: "Access policy" })).toBeVisible();
  await expect(preview.getByRole("heading", { name: "2. Scope" })).toBeAttached();
  await expect(preview.getByRole("listitem")).toHaveText(["Every employee", "Every contractor"]);
  await expect(preview.locator("strong")).toHaveText("contractor");
  // A single line break stays a line break, as in the text field.
  await expect(preview.getByText(/Owner: Security lead/)).toHaveJSProperty("innerText", "Owner: Security lead\nApprover: Chief executive");
  await sections.click();
  await page.getByRole("menuitem", { name: "2. Scope", exact: true }).click();
  await expect(preview.getByRole("heading", { name: "2. Scope" })).toBeFocused();
  await expect(preview.getByRole("heading", { name: "2. Scope" })).toBeInViewport();

  await drawer.getByRole("radio", { name: "Write", exact: true }).click();
  await expect(text).toHaveValue(body);
  await drawer.getByRole("radio", { name: /^Material/ }).check();
  await drawer.getByRole("button", { name: "Save draft", exact: true }).click();
  await expect.poll(() => revisions.length).toBe(1);
  expect(revisions[0]).toMatchObject({ content: body });
});
