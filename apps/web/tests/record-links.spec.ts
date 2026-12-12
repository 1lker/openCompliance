import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { EvidenceDocument } from "../src/evidence-documents/transport";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";

/** Links between records open the record they name, and a link to a record that cannot be shown says so in place. */

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Changes to production are approved by someone other than the author.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: person("priya-shah", "Priya Shah"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  reviewIntervalMonths: 12,
  reviewDueOn: "2027-03-01",
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 2,
  revisedByMemberId: "priya-shah",
  revisedBy: person("priya-shah", "Priya Shah"),
  revisedAt: "2026-06-01T09:00:00Z",
};

async function signedIn(page: Page, access: WorkspaceAccess = operator) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access, memberIds: ["priya-shah"], nextAfter: null } }));
}

/** The control's revision history, its linked policies and its reviews, as the control page reads them. */
async function routeControl(page: Page, current: () => Control, access: WorkspaceAccess = operator) {
  const id = current().id;
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, controls: [current()], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/revisions*`, (route) => route.request().method() === "GET"
    ? route.fulfill({ json: { access, revisions: [current()], nextBefore: null } })
    : route.fallback());
  await page.route(`**/api/controls/${id}/policies*`, (route) =>
    route.fulfill({ json: { access, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/scope-links*`, (route) =>
    route.fulfill({ json: { access, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/evidence-items*`, (route) =>
    route.fulfill({ json: { access, items: [], nextAfter: null } }));
  await page.route(`**/api/controls/${id}/evidence-items/library-changes*`, (route) =>
    route.fulfill({ json: { access, version: 1, changes: [] } }));
  await page.route(`**/api/controls/${id}/evidence-links*`, (route) =>
    route.fulfill({ json: { access, links: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/evidence-requests*`, (route) =>
    route.fulfill({ json: { access, requests: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/manual-evidence*`, (route) =>
    route.fulfill({ json: { access, evidence: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/document-pins*`, (route) =>
    route.fulfill({ json: { access, pins: [], nextBefore: null } }));
  await page.route(`**/api/controls/${id}/prowler-evidence*`, (route) =>
    route.fulfill({ json: { access, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route(`**/api/controls/${id}/prowler-findings*`, (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "12";
    return route.fulfill({
      json: {
        access: access, controlId, catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [], findings: [], nextAfter: null,
      },
    });
  });
  await page.route(`**/api/controls/${id}/reviews`, (route) => route.fulfill({ json: {
    access, reviews: [], nextBefore: null,
    schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: current().revision, intervalMonthsMax: 12 },
  } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
}

/** Opens the edit drawer on the control page and changes the title, so the drawer holds an unsaved edit. */
async function editTitle(page: Page, title: string) {
  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill(title);
  return form;
}

test("a control link that names no revision opens the control's current revision", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);

  // Frameworks, Policies, Tests and Connector coverage link a control by its ID alone.
  await page.goto("/controls?control=12");
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toBeVisible();
  await expect(page.getByRole("region", { name: control.title, exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveCount(0);
});

test("a control link with a revision that is not a revision number still says the control is unavailable", async ({ page }) => {
  await signedIn(page);
  const reads: string[] = [];
  await page.route("**/api/controls/12/revisions*", (route) => {
    reads.push(route.request().url());
    return route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } });
  });

  await page.goto("/controls?control=12&revision=first");
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveAttribute("href", "/controls");
  await expect(page.getByRole("region", { name: control.title, exact: true })).toHaveCount(0);
  expect(reads).toEqual([]);
});

test("a control that does not exist says so with the way back, and a refused first load does not say it", async ({ page }) => {
  await signedIn(page);
  let status = 404;
  await page.route("**/api/controls/999999/revisions*", (route) =>
    route.fulfill({ status, json: { error: "refused" } }));
  const notFound = page.getByRole("heading", { level: 2, name: "Control not found", exact: true });

  for (const missing of [404, 400]) {
    status = missing;
    await page.goto("/controls/999999?from=q%3Drelease");
    await expect(notFound, String(missing)).toBeVisible();
    await expect(page.getByRole("heading", { level: 1, name: "Control", exact: true }), String(missing)).toBeVisible();
    await expect(page.getByRole("link", { name: "Back to controls", exact: true }), String(missing))
      .toHaveAttribute("href", "/controls?q=release");
    await expect(page.getByText("Control unavailable"), String(missing)).toHaveCount(0);
  }

  // A refused first load goes to sign-in (401) or to the refusal (403); neither claims the control does not exist.
  for (const [refused, heading] of [[401, "Sign in to view controls"], [403, "View unavailable"]] as const) {
    status = refused;
    await page.goto("/controls/999999");
    await expect(page.getByRole("heading", { name: heading, exact: true }), String(refused)).toBeVisible();
    await expect(notFound, String(refused)).toHaveCount(0);
  }
});

test("the control page is titled by the control under a Controls breadcrumb, and its primary action edits it", async ({ page }) => {
  await signedIn(page);
  let current = control;
  await routeControl(page, () => current);
  const posted: components["schemas"]["ReviseControl"][] = [];
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    posted.push(body);
    current = { ...control, title: body.title, revision: 3, revisedAt: "2026-12-06T09:00:00Z" };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });

  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  const crumbs = page.getByRole("navigation", { name: "Control navigation" });
  await expect(crumbs.getByRole("link", { name: "Controls" })).toHaveAttribute("href", "/controls");
  // The control's sections sit one level under its title.
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByRole("heading", { level: 2, name: "Reviews", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill("Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  await expect(form).toHaveCount(0);
  expect(posted).toHaveLength(1);
  expect(posted[0]).toMatchObject({ expectedRevision: 2, title: "Approve production releases twice" });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
  // Focus returns to the title once the drawer has gone, not to the button that opened it.
  await expect(page.getByRole("heading", { level: 1 })).toBeFocused();
});

test("a save on a page opened from a revision link follows the saved revision, with no changed-revision warning now or after a reload", async ({ page }) => {
  await signedIn(page);
  let current = control;
  await routeControl(page, () => current);
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    current = { ...control, title: "Approve production releases twice", revision: 3, revisedAt: "2026-12-06T09:00:00Z" };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });
  const changedWarning = page.getByRole("alert").filter({ hasText: "revision changed" });

  // My work, scoped evidence and Tests link a control at the revision they were made from.
  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  const form = await editTitle(page, "Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
  await expect(page).toHaveURL((url) => url.searchParams.get("revision") === "3");
  await expect(changedWarning).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
  await expect(changedWarning).toHaveCount(0);
});

type RecordedReview = components["schemas"]["RecordControlReview"];

/** The server's answer to a review that saves the control's next revision: the review, and the schedule it left. */
async function routeReviewSave(page: Page, saved: (review: RecordedReview) => Control) {
  await page.route("**/api/controls/12/reviews", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const review = route.request().postDataJSON() as RecordedReview;
    const next = saved(review);
    return route.fulfill({ status: 201, json: {
      access: operator,
      review: {
        id: "11", revision: control.revision, outcome: review.outcome, note: review.note, resultRevision: next.revision,
        remediationTaskId: null, reviewedAt: "2026-12-06T09:00:00Z", reviewedBy: person("priya-shah", "Priya Shah"),
      },
      schedule: { intervalMonths: 12, dueOn: "2027-03-01", state: null, revision: next.revision, intervalMonthsMax: 12 },
    } });
  });
}

test("a not applicable review on a page opened from a revision link follows the revision it saved, with no changed-revision warning now or after a reload", async ({ page }) => {
  await signedIn(page);
  let current = control;
  await routeControl(page, () => current);
  await routeReviewSave(page, (review) => {
    current = { ...control, applicability: "excluded", applicabilityRationale: review.note, revision: 3, revisedAt: "2026-12-06T09:00:00Z" };
    return current;
  });
  const changedWarning = page.getByRole("alert").filter({ hasText: "revision changed" });

  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await page.getByRole("region", { name: "Reviews", exact: true }).getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Exclude control/ }).check();
  await drawer.getByLabel("Reason").fill("Releases moved to the vendor's platform, which approves them.");
  await drawer.getByRole("button", { name: "Record review" }).click();

  await expect(drawer).toHaveCount(0);
  await expect(page).toHaveURL((url) => url.searchParams.get("revision") === "3");
  await expect(changedWarning).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  await expect(changedWarning).toHaveCount(0);
});

test("a changed review on a page opened from a revision link follows the revision it saved, with no changed-revision warning now or after a reload", async ({ page }) => {
  await signedIn(page);
  let current = control;
  await routeControl(page, () => current);
  await routeReviewSave(page, (review) => {
    current = { ...control, ...review.definition!, revision: 3, revisedAt: "2026-12-06T09:00:00Z" };
    return current;
  });
  const changedWarning = page.getByRole("alert").filter({ hasText: "revision changed" });

  await page.goto("/controls?control=12&revision=2");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await page.getByRole("region", { name: "Reviews", exact: true }).getByRole("button", { name: "Record review" }).click();
  const drawer = page.getByRole("dialog", { name: "Record review" });
  await drawer.getByRole("radio", { name: /Changed/ }).check();
  await drawer.getByLabel("Note").fill("Releases now need two approvers from different teams.");
  await drawer.getByRole("button", { name: "Continue" }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByLabel("Title").fill("Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();

  await expect(form).toHaveCount(0);
  await expect(page).toHaveURL((url) => url.searchParams.get("revision") === "3");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
  await expect(changedWarning).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Approve production releases twice");
  await expect(changedWarning).toHaveCount(0);
});

test("a save the server answers 404 on the control page names the unavailable owner while the control reads, and withdraws the control once it does not", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);
  let readable = true;
  let scopeReads = 0;
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "POST") return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (!readable) return route.fulfill({ status: 404, json: { error: "not_found" } });
    scopeReads += 1;
    return route.fallback();
  });

  await page.goto("/controls?control=12");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  const readsOnOpen = scopeReads;
  const form = await editTitle(page, "Approve production releases twice");
  const save = form.getByRole("button", { name: "Save revision" });
  await save.click();
  // The control still reads, so the 404 was about the chosen owner: the drawer stays with the unsaved edit.
  await expect(form.getByRole("alert").filter({ hasText: "owner" })).toBeVisible();
  expect(scopeReads).toBe(readsOnOpen + 1);
  await expect(form.getByLabel("Title")).toHaveValue("Approve production releases twice");
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveCount(0);

  readable = false;
  await save.click();
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveAttribute("href", "/controls");
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toHaveCount(0);
});

test("loading the latest revision on the control page withdraws a control that can no longer be read, instead of offering a retry", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);
  let readable = true;
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "POST") return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    return readable ? route.fallback() : route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/controls?control=12");
  const form = await editTitle(page, "Approve production releases twice");
  await form.getByRole("button", { name: "Save revision" }).click();
  const loadLatest = form.getByRole("button", { name: "Load latest revision" });
  await expect(loadLatest).toBeVisible();

  readable = false;
  await loadLatest.click();
  await expect(page.getByRole("link", { name: "Back to controls" })).toHaveAttribute("href", "/controls");
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: control.title })).toHaveCount(0);
});

test("a replayed save on the control page shows the control's current revision, not the revision the first request saved", async ({ page }) => {
  await signedIn(page);
  const receipt: Control = { ...control, title: "Approve production releases twice", revision: 3 };
  const concurrent: Control = { ...receipt, title: "Approve production releases by two people", revision: 4, revisedByMemberId: "omar", revisedBy: person("omar", "Omar Haddad") };
  let current = control;
  const writes: components["schemas"]["ReviseControl"][] = [];
  await routeControl(page, () => current);
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    writes.push(route.request().postDataJSON() as components["schemas"]["ReviseControl"]);
    if (writes.length === 1) {
      // The first request saved revision 3, but its answer was lost; another operator then saved revision 4.
      current = concurrent;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({ status: 200, json: { access: operator, control: receipt } });
  });

  await page.goto("/controls?control=12");
  const form = await editTitle(page, receipt.title);
  const save = form.getByRole("button", { name: "Save revision" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save" })).toBeVisible();
  await save.click();

  await expect(page.getByRole("heading", { level: 1 })).toHaveText(concurrent.title);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  await page.getByRole("button", { name: "Edit control", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Edit control definition" }).getByLabel("Title")).toHaveValue(concurrent.title);
});

test("the control page shows a companion loading skeleton while loading, then one level-1 heading with the control's title", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/controls/12/revisions*", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    await held;
    return route.fallback();
  });

  await page.goto("/controls?control=12");
  await expect(page.locator('[aria-busy="true"]')).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Control navigation" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toHaveCount(0);
  release();
  await expect(page.getByRole("navigation", { name: "Control navigation" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
});

test("while a replayed save reads the current revision, and when that read fails, the control page keeps one level-1 heading and shows no control it no longer holds", async ({ page }) => {
  await signedIn(page);
  const receipt: Control = { ...control, title: "Approve production releases twice", revision: 3 };
  let current = control;
  let writes = 0;
  await routeControl(page, () => current);
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    writes += 1;
    if (writes === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    // The second request replays one the server already saved: it answers 200 with that save's receipt.
    current = receipt;
    return route.fulfill({ status: 200, json: { access: operator, control: receipt } });
  });
  let release = () => {};
  let gate = Promise.resolve();
  let failing = false;
  await page.route("**/api/controls/12/revisions*", async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    await gate;
    return failing ? route.fulfill({ status: 503, json: { error: "unavailable" } }) : route.fallback();
  });

  await page.goto("/controls?control=12");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  const form = await editTitle(page, receipt.title);
  const save = form.getByRole("button", { name: "Save revision" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save" })).toBeVisible();
  gate = new Promise<void>((resolve) => { release = resolve; });
  failing = true;
  await save.click();

  // The read is pending: the page holds no control, so it offers no edit and names none, yet it has its one title.
  const edit = page.getByRole("button", { name: "Edit control", exact: true });
  await expect(form).toHaveCount(0);
  await expect(edit).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("navigation", { name: "Control navigation" })).not.toContainText(control.title);

  // The read fails: the page offers to read again, with the same one title.
  release();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(edit).toHaveCount(0);

  failing = false;
  await retry.click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(receipt.title);
  await expect(edit).toBeVisible();
});

test("on the control page a control owner edits only a control they own", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    workspaceId: "northwind", memberId: "omar", role: "operator", presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  const own: Control = { ...control, id: "14", title: "Review privileged access", ownerMemberId: "omar", owner: person("omar", "Omar Haddad") };
  await signedIn(page, controlOwner);
  await routeControl(page, () => control, controlOwner);
  await routeControl(page, () => own, controlOwner);

  await page.goto("/controls?control=12");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(control.title);
  await expect(page.getByRole("button", { name: "Edit control", exact: true })).toHaveCount(0);

  await page.goto("/controls?control=14");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(own.title);
  await expect(page.getByRole("button", { name: "Edit control", exact: true })).toBeVisible();
});

test("on the control page section forms open in drawers from level-2 sections", async ({ page }) => {
  await signedIn(page);
  await routeControl(page, () => control);
  await page.route(/\/api\/controls\/12\/framework-references(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));

  await page.goto("/controls?control=12");
  const evidenceItems = page.getByRole("region", { name: "Evidence items", exact: true });
  await expect(evidenceItems.getByRole("heading", { level: 2, name: "Evidence items" })).toBeVisible();
  await evidenceItems.getByRole("button", { name: "Add evidence", exact: true }).click();
  await page.getByRole("menuitem", { name: "Record manual evidence", exact: true }).click();
  const manualDrawer = page.getByRole("dialog", { name: "Record manual evidence", exact: true });
  await expect(manualDrawer).toBeVisible();
  await manualDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(manualDrawer).toHaveCount(0);

  await page.getByRole("button", { name: "Mappings", exact: true }).click();
  const references = page.getByRole("region", { name: "Framework requirements", exact: true });
  await expect(references.getByRole("heading", { level: 2, name: "Framework requirements" })).toBeVisible();
  await references.getByRole("button", { name: "More framework actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add external reference", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Add external reference", exact: true })).toBeVisible();
});

test("an unknown check keeps the Evidence sections and offers no upload", async ({ page }) => {
  await signedIn(page);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));

  await page.goto("/evidence?check=not-a-check");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Checks", exact: true })).toHaveAttribute("aria-current", "page");
  await expect(page.getByRole("link", { name: "Documents", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
});

test("a vendor link with a malformed or empty ID reads as not found, with a heading and a way back, and is never sent", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await signedIn(page);
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, vendors: [], total: 0, nextBefore: null,
    tiering: { formatVersion: 1, note: "", dataShared: { source: "", tiers: {} }, questions: [], tiers: [] },
  } }));
  const detailReads: string[] = [];
  await page.route(/\/api\/vendors\/[^?]+/, (route) => {
    detailReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: 400, json: { error: "invalid_request" } });
  });
  const notFound = page.getByRole("heading", { name: "Vendor not found", level: 1 });

  for (const link of ["/vendors?vendor=not-a-vendor", "/vendors?vendor=00000000-0000-0000-0000-000000000000", "/vendors?vendor="]) {
    await page.goto(link);
    await expect(notFound, link).toBeVisible();
    await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  }
  expect(detailReads).toEqual([]);
  const back = page.getByRole("link", { name: "Back to vendors", exact: true });
  await expect(back).toHaveAttribute("href", "/vendors");
  await back.click();
  await expect(page).toHaveURL("/vendors");

  // A well-formed ID the server refuses still reads as not found, not as a failure to retry.
  await page.goto("/vendors?vendor=12");
  await expect(notFound).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  expect(detailReads).toEqual(["/api/vendors/12"]);
});

test("a framework link that cannot name a framework says so instead of showing the list", async ({ page }) => {
  await signedIn(page);
  const packReads: string[] = [];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [] } }),
  );
  await page.route(/\/api\/framework-packs\//, (route) => {
    packReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: { access: operator, packs: [] } });
  });

  await page.goto("/frameworks?pack=not-a-framework");
  await expect(page.getByRole("heading", { name: "Framework unavailable" })).toBeVisible();
  await expect(page.getByRole("link", { name: "All frameworks" })).toHaveAttribute("href", "/frameworks");
  await expect(page.getByRole("button", { name: "Import custom pack" })).toHaveCount(0);
  expect(packReads).toEqual([]);
});

const evidenceDocument: EvidenceDocument = {
  id: "1", title: "Access review", classification: "confidential",
  ownerMemberId: operator.memberId, owner: person(operator.memberId, "Priya Shah"),
  createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
  createdAt: "2026-12-01T09:00:00Z",
  versionCount: 1,
  currentVersion: {
    version: 1, digest: `sha256:${"a".repeat(64)}`, sizeBytes: 2048, contentType: "application/pdf",
    fileName: "Access review.pdf", uploadedByMemberId: operator.memberId, uploadedBy: person(operator.memberId, "Priya Shah"),
    uploadedAt: "2026-12-01T09:00:00Z",
  },
};
const storageLimits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf"] };

/** The documents list, and every document read, which the server answers with `detailStatus`; returns the paths read. */
async function routeDocuments(page: Page, documents: EvidenceDocument[], limits: typeof storageLimits | null, detailStatus = 404) {
  const detailReads: string[] = [];
  await page.route(/\/api\/documents(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, limits, documents, total: documents.length, nextBefore: null } }));
  await page.route(/\/api\/documents\/[^/?]+(?:\?|$)/, (route) => {
    detailReads.push(new URL(route.request().url()).pathname);
    return route.fulfill({ status: detailStatus, json: { error: detailStatus === 400 ? "invalid_request" : "not_found" } });
  });
  return detailReads;
}

test("a document link with a malformed ID replaces the list with Document unavailable and links back to documents", async ({ page }) => {
  await signedIn(page);
  const detailReads = await routeDocuments(page, [evidenceDocument], null);

  await page.goto("/evidence?section=documents&document=not-a-document");
  await expect(page.getByRole("heading", { name: "Document unavailable" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Upload document" })).toHaveCount(0);
  expect(detailReads).toEqual([]);
  const back = page.getByRole("link", { name: "Back to documents", exact: true });
  await expect(back).toHaveAttribute("href", "/evidence?section=documents");
  await back.click();
  await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
  await expect(page.getByRole("link", { name: "Access review" })).toBeVisible();
});

test("a document ID past the largest record ID is never sent, and an ID the server refuses reads as not found, not as a failure to retry", async ({ page }) => {
  await signedIn(page);
  const detailReads = await routeDocuments(page, [evidenceDocument], storageLimits, 400);
  const unavailable = page.getByRole("heading", { name: "Document unavailable" });

  await page.goto("/evidence?section=documents&document=9999999999999999999");
  await expect(unavailable).toBeVisible();
  expect(detailReads).toEqual([]);

  await page.goto("/evidence?section=documents&document=12");
  await expect(unavailable).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  expect(detailReads).toEqual(["/api/documents/12"]);
});

test("a document link in a workspace with no documents still says the document is unavailable, with storage set up or not", async ({ page }) => {
  for (const limits of [storageLimits, null]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await signedIn(page);
    await routeDocuments(page, [], limits);
    await page.goto("/evidence?section=documents&document=not-a-document");
    await expect(page.getByRole("heading", { name: "Document unavailable" }), String(limits)).toBeVisible();
    await expect(page.getByRole("button", { name: "Upload document" }), String(limits)).toHaveCount(0);
    const back = page.getByRole("link", { name: "Back to documents", exact: true });
    await expect(back, String(limits)).toHaveAttribute("href", "/evidence?section=documents");
    await back.click();
    await expect(page).toHaveURL((url) => url.searchParams.get("section") === "documents" && !url.searchParams.has("document"));
    await expect(page.getByRole("heading", { name: "Document unavailable" })).toHaveCount(0);
  }
});

test("an empty document link shows the same selected state as any other link that names no document", async ({ page }) => {
  await signedIn(page);
  await routeDocuments(page, [evidenceDocument], storageLimits);

  for (const link of ["/evidence?section=documents&document=not-a-document", "/evidence?section=documents&document="]) {
    await page.goto(link);
    await expect(page.getByRole("heading", { name: "Document unavailable" }), link).toBeVisible();
    await expect(page.getByRole("button", { name: "Upload document" }), link).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Back to documents", exact: true }), link)
      .toHaveAttribute("href", "/evidence?section=documents");
    await expect(page.getByRole("table", { name: "Documents" }), link).toHaveCount(0);
  }
});
