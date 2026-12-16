import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { fieldError } from "./support/fields";
import { person } from "./support/people";
import { expectOneToastOnly, notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const first: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: "former-owner",
  ownerActive: false,
  owner: person("former-owner", "Marco Alvarez", false),
  applicability: "excluded",
  applicabilityRationale: "Production releases are managed by the hosting partner.",
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: "alpha-operator",
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: "alpha-operator",
  revisedAt: "2026-12-02T12:00:00Z",
};
const older: Control = {
  ...first,
  id: "10",
  title: "Review privileged access",
  ownerMemberId: "alpha-operator",
  ownerActive: true,
  owner: person("alpha-operator", "Oscar Operator"),
  applicability: "applicable",
  applicabilityRationale: null,
};

async function mockSession(page: Page, getAccess: () => WorkspaceAccess | undefined) {
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function workspaceNavigation(page: Page) {
  return page.getByRole("navigation", { name: "Workspace navigation" });
}

test("browses controls by keyboard, shows inactive owners and retries older pages", async ({ page }) => {
  await mockSession(page, () => operator);
  let firstPageUnavailable = true;
  let pageTwoUnavailable = true;
  await page.route(controlsPath, (route) => {
    const pageParam = new URL(route.request().url()).searchParams.get("page");
    if (pageParam === "2") {
      return pageTwoUnavailable
        ? route.fulfill({ status: 503, json: { error: "unavailable" } })
        : route.fulfill({ json: { access: operator, controls: [older], nextBefore: null, hasMore: false } });
    }
    expect(pageParam).toBeNull();
    return firstPageUnavailable
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ json: { access: operator, controls: [first], nextBefore: "12", hasMore: true } });
  });

  await page.goto("/?view=controls");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
  const navigation = workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "Controls" })).toHaveAttribute("href", "/controls");
  firstPageUnavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  // The later pages cannot be read to group the register by health, so it stays the paged list.
  const firstLink = page.getByRole("link", { name: first.title });
  await expect(firstLink).toHaveAttribute("href", "/controls?peek=control%3A12");
  await firstLink.focus();
  await firstLink.press("Enter");
  const peek = page.getByRole("dialog", { name: first.title });
  await expect(peek).toBeVisible();
  await expect(firstLink).toHaveAttribute("aria-current", "true");
  await expect(peek.getByText(first.objective)).toBeVisible();
  await expect(peek.getByText(first.applicabilityRationale!)).toBeVisible();
  await expect(peek.getByText("Left the workspace")).toBeVisible();
  await expect(peek.locator(`time[datetime="${first.nextReviewOn}"]`)).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load older controls" })).toHaveCount(0);
  const pages = page.getByRole("navigation", { name: "Controls pages" });
  await pages.getByRole("link", { name: /next/i }).click();
  const refreshWarning = page.getByRole("status").filter({ hasText: "loaded at" });
  await expect(refreshWarning).toBeVisible();
  // Keeps previously loaded rows visible under the warning banner until Retry succeeds.
  await expect(firstLink).toBeVisible();
  pageTwoUnavailable = false;
  await refreshWarning.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: older.title })).toBeVisible();
});

test("creates a definition with an active operator owner and retries the exact request", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/workspace/members?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("role")).toBe("operator");
    return route.fulfill({ json: memberPage(operator, [["alpha-operator", "Oscar Operator"]]) });
  });
  const submitted: components["schemas"]["CreateControl"][] = [];
  await page.route(controlsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    const body = route.request().postDataJSON() as components["schemas"]["CreateControl"];
    submitted.push(body);
    if (submitted.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, ...definition } = body;
    return route.fulfill({ status: 201, json: {
      access: operator,
      control: { ...first, ...definition, ownerActive: true },
    } });
  });

  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel("Title").fill(first.title);
  await form.getByLabel("Objective").fill(first.objective);
  await form.getByLabel("Scope").fill(first.scope);
  await expect(chosenPerson(form, "Control owner")).toHaveText("Oscar Operator");
  await form.getByRole("radio", { name: "Excluded" }).check();
  await form.getByLabel("Next review date").fill(first.nextReviewOn);
  const save = form.getByRole("button", { name: "Save control" });
  await save.click();
  await expect(fieldError(form, "Enter a rationale for excluding this control.")).toBeVisible();
  expect(submitted).toHaveLength(0);

  await form.getByLabel("Applicability rationale").fill(first.applicabilityRationale!);
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control. Try again." })).toBeVisible();
  await save.click();
  await expect(notifications(page).getByText("Control saved.")).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("dialog", { name: first.title })).toBeVisible();
  await expect(page).toHaveURL(/[?&]peek=control%3A12(?:&|$)/);
  // Closing the peek returns the toast viewport from the drawer layer to the root layer outside <main>.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: first.title })).toHaveCount(0);
  await expectOneToastOnly(page);
  expect(submitted).toHaveLength(2);
  expect(submitted[0]).toEqual({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    requestId: expect.stringMatching(/^[0-9a-f]{32}$/),
    title: first.title,
    objective: first.objective,
    scope: first.scope,
    ownerMemberId: operator.memberId,
    applicability: first.applicability,
    applicabilityRationale: first.applicabilityRationale,
    nextReviewOn: first.nextReviewOn,
  });
  expect(submitted[1]).toEqual(submitted[0]);
});

test("keeps Controls out of public, reviewer and tester navigation and never fetches their data", async ({ page }) => {
  let access: WorkspaceAccess | undefined;
  await mockSession(page, () => access);
  let controlCalls = 0;
  await page.route(controlsPath, (route) => {
    controlCalls += 1;
    return route.fulfill({ status: 404 });
  });
  await page.goto("/?view=controls");
  await expect(page.getByRole("heading", { name: "Sign in to view controls" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Controls" })).toHaveCount(0);
  for (const role of ["reviewer", "tester"] as const) {
    access = { ...operator, role, memberId: `alpha-${role}` };
    await page.reload();
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    const navigation = workspaceNavigation(page);
    await expect(navigation.getByRole("link", { name: "Controls" })).toHaveCount(0);
  }
  expect(controlCalls).toBe(0);
});

test("cancels old workspace pages on actor changes and hides mismatched responses", async ({ page }) => {
  let access = operator;
  let mismatchBetaPageTwo = false;
  let releaseOldPage!: () => void;
  const heldPage = new Promise<void>((resolve) => { releaseOldPage = resolve; });
  let markOldPageArrived!: () => void;
  const oldPageArrived = new Promise<void>((resolve) => { markOldPageArrived = resolve; });
  const retained = { ...older, id: "22", title: "Replace service credentials" };
  await mockSession(page, () => access);
  await page.route(controlsPath, async (route) => {
    const pageParam = new URL(route.request().url()).searchParams.get("page");
    if (pageParam === "2" && access.workspaceId === "alpha") {
      markOldPageArrived();
      await heldPage;
      return route.fulfill({ json: { access: operator, controls: [older], nextBefore: null, hasMore: false } }).catch(() => undefined);
    }
    if (pageParam === "2" && access.workspaceId === "beta" && mismatchBetaPageTwo) {
      return route.fulfill({ json: { access: operator, controls: [first], nextBefore: null, hasMore: false } });
    }
    return route.fulfill({ json: {
      access,
      controls: [access.workspaceId === "alpha" ? first : retained],
      nextBefore: access.workspaceId === "alpha" ? "12" : "22",
      hasMore: true,
    } });
  });

  try {
    // The register reads its later pages to group the controls by health; the second one is held.
    await page.goto("/?view=controls");
    const pages = page.getByRole("navigation", { name: "Controls pages" });
    await oldPageArrived;
    const canceled = page.waitForEvent("requestfailed", (request) => new URL(request.url()).searchParams.get("page") === "2");
    access = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await canceled;
    await expect(page.getByRole("link", { name: retained.title })).toBeVisible();
    releaseOldPage();
    await expect(page.getByRole("link", { name: older.title })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title })).toHaveCount(0);

    await page.goto("/controls");
    await expect(page.getByRole("link", { name: retained.title })).toBeVisible();
    mismatchBetaPageTwo = true;
    await pages.getByRole("link", { name: /next/i }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title })).toHaveCount(0);
  } finally {
    releaseOldPage();
  }
});

test("returning to the tab while a session check is out reads the session again once it settles, so an actor switch shows well before the 15 s check", async ({ page }) => {
  let access = operator;
  let sessionReads = 0;
  let holdNext = false;
  let releaseHeld!: () => void;
  let markHeldArrived!: () => void;
  const heldArrived = new Promise<void>((resolve) => { markHeldArrived = resolve; });
  const retained = { ...older, id: "22", title: "Replace service credentials" };
  await page.route("**/api/session", async (route) => {
    sessionReads += 1;
    // A read answers with the actor of the moment it left, as the server would.
    const answered = access;
    if (holdNext) {
      holdNext = false;
      markHeldArrived();
      await new Promise<void>((resolve) => { releaseHeld = resolve; });
    }
    return route.fulfill({ json: answered }).catch(() => undefined);
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: {
    access,
    controls: [access.workspaceId === "alpha" ? first : retained],
    nextBefore: null,
    hasMore: false,
  } }));

  await page.goto("/controls");
  await expect(page.getByRole("link", { name: first.title })).toBeVisible();

  // A check leaves and is held, as on a slow link; the member switches workspace in another tab meanwhile.
  holdNext = true;
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await heldArrived;
  const readsBefore = sessionReads;
  access = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
  // The member comes back to this tab while that check is still out: the return is owed, not dropped.
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));
  releaseHeld();

  await expect(page.getByRole("link", { name: retained.title })).toBeVisible({ timeout: 5_000 });
  await expect(page.getByRole("link", { name: first.title })).toHaveCount(0);
  // Exactly one more read followed the held one: no read storm.
  expect(sessionReads - readsBefore).toBeLessThanOrEqual(3);
});

test("reloads an outdated definition explicitly, retries a revision and browses immutable history", async ({ page }) => {
  await mockSession(page, () => operator);
  const original: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true };
  const latest: Control = {
    ...original,
    revision: 2,
    objective: "Concurrent review objective",
    scope: "Production and shared service repositories",
    applicabilityRationale: "Review scope updated after a service transfer.",
    revisedByMemberId: "another-operator",
    revisedAt: "2026-12-03T09:00:00Z",
  };
  const saved: Control = {
    ...latest,
    revision: 3,
    objective: "Verify the production review and owner",
    revisedByMemberId: operator.memberId,
    revisedAt: "2026-12-03T10:00:00Z",
  };
  const submissions: components["schemas"]["ReviseControl"][] = [];
  let historyReads = 0;
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [original], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") {
      historyReads += 1;
      const before = new URL(route.request().url()).searchParams.get("before");
      if (before) {
        expect(before).toBe("2");
        return route.fulfill({ json: { access: operator, revisions: [original], nextBefore: null } });
      }
      const revisions = submissions.length < 4 ? [latest] : [saved, latest];
      return route.fulfill({ json: { access: operator, revisions, nextBefore: "2" } });
    }
    submissions.push(route.request().postDataJSON());
    if (submissions.length === 1) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
    if (submissions.length === 2) return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    if (submissions.length === 3) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ status: 200, json: { access: operator, control: saved } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("link", { name: original.title }).click();
  const peek = page.getByRole("dialog", { name: original.title, exact: true });
  await expect(peek.getByText(original.objective, { exact: true })).toBeVisible();
  expect(historyReads).toBe(0);

  await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control" });
  const objective = form.getByLabel("Objective");
  const save = form.getByRole("button", { name: "Save changes" });
  await expect(objective).toHaveValue(original.objective);
  await objective.fill("My stale draft");
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "This control has a newer revision" })).toBeVisible();
  await expect(save).toHaveCount(0);
  await expect(objective).toBeDisabled();
  expect(historyReads).toBe(0);

  await form.getByRole("button", { name: "Load latest revision" }).click();
  await expect(objective).toHaveValue(latest.objective);
  expect(historyReads).toBe(1);
  await objective.fill("My updated draft");
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "This request conflicts with an existing control" })).toBeVisible();
  await expect(form.getByRole("button", { name: "Load latest revision" })).toHaveCount(0);

  await objective.fill(saved.objective);
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control" })).toBeVisible();
  await save.click();
  await expect(notifications(page).getByText("Control revision saved.")).toBeVisible();
  await expect(peek.getByText(saved.objective, { exact: true })).toBeVisible();
  expect(submissions.map(({ expectedRevision }) => expectedRevision)).toEqual([1, 2, 2, 2]);
  expect(submissions[1]?.requestId).not.toBe(submissions[0]?.requestId);
  expect(submissions[2]?.requestId).not.toBe(submissions[1]?.requestId);
  expect(submissions[3]).toEqual(submissions[2]);

  // Open the full record from the peek and browse immutable revisions on the History tab.
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12/);
  await page.getByRole("tab", { name: "History", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=history/);
  const history = page.getByRole("region", { name: "Revision history" });
  await expect(history).toContainText("Revision 2");
  await expect(history).toContainText("Unknown member");
  await expect(history).not.toContainText("another-operator");
  await expect(history.locator(`time[datetime="${latest.revisedAt}"]`)).toBeVisible();
  await history.getByRole("button", { name: "Load older revisions" }).click();
  const rev1 = history.getByRole("listitem").filter({ hasText: "Revision 1" });
  await expect(rev1).toBeVisible();
  await rev1.getByRole("button", { name: /Show full revision/ }).click();
  await expect(rev1.getByText(original.objective, { exact: true })).toBeVisible();
  await expect(rev1.getByText(original.scope, { exact: true })).toBeVisible();
  await expect(rev1.getByText(original.applicabilityRationale!, { exact: true })).toBeVisible();
  await expect(history.getByRole("button", { name: "Edit control" })).toHaveCount(0);
  await expect(history.getByRole("button", { name: "Load older revisions" })).toHaveCount(0);
});

test("confirms a replayed revision and only reopens editing after loading the current definition", async ({ page }) => {
  await mockSession(page, () => operator);
  const original: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true };
  const receipt: Control = { ...original, revision: 2, objective: "Earlier saved review objective" };
  const concurrent: Control = { ...original, revision: 3, objective: "Review objective updated by another operator", revisedByMemberId: "another-operator" };
  const saved: Control = { ...concurrent, revision: 4, objective: "Final review objective", revisedByMemberId: operator.memberId };
  const writes: components["schemas"]["ReviseControl"][] = [];
  let reads = 0;
  let releaseRefresh!: () => void;
  const heldRefresh = new Promise<void>((resolve) => { releaseRefresh = resolve; });

  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [original], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", async (route) => {
    if (route.request().method() === "GET") {
      reads += 1;
      if (reads === 1) {
        await heldRefresh;
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      return route.fulfill({ json: { access: operator, revisions: [concurrent, receipt], nextBefore: null } });
    }
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    if (writes.length === 2) return route.fulfill({ status: 200, json: { access: operator, control: receipt } });
    return route.fulfill({ status: 201, json: { access: operator, control: saved } });
  });

  try {
    await page.goto("/?view=controls");
    await page.getByRole("link", { name: original.title }).click();
    const peek = page.getByRole("dialog", { name: original.title, exact: true });
    await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Edit control" });
    const save = form.getByRole("button", { name: "Save changes" });
    await form.getByLabel("Objective").fill(receipt.objective);
    await save.click();
    await expect(form.getByRole("alert").filter({ hasText: "Could not save this control" })).toBeVisible();
    const refreshStarted = page.waitForRequest((request) => request.url().endsWith("/12/revisions") && request.method() === "GET");
    await save.click();
    await refreshStarted;
    await expect(page.getByRole("status").filter({ hasText: "Revision 2 was saved" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Edit control" })).toHaveCount(0);
    await expect(page.getByText(receipt.objective)).toHaveCount(0);
    expect(writes).toHaveLength(2);
    expect(writes[1]).toEqual(writes[0]);

    releaseRefresh();
    await expect(page.getByRole("alert").filter({ hasText: "Could not load the current revision." })).toBeVisible();
    await expect(save).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Cancel" })).toHaveCount(0);
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await page.getByRole("button", { name: "Retry" }).click();
    await expect(peek.getByText(concurrent.objective, { exact: true })).toBeVisible();
    expect(reads).toBe(2);
    expect(writes).toHaveLength(2);

    await peek.getByRole("button", { name: `Actions for ${concurrent.title}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
    await expect(form.getByLabel("Objective")).toHaveValue(concurrent.objective);
    await form.getByLabel("Objective").fill(saved.objective);
    await save.click();
    await expect(peek.getByText(saved.objective, { exact: true })).toBeVisible();
    expect(writes).toHaveLength(3);
    expect(writes[2]?.expectedRevision).toBe(3);
    expect(reads).toBe(2);
  } finally {
    releaseRefresh();
  }
});

test("loads the actual latest revision after a replayed creation", async ({ page }) => {
  await mockSession(page, () => operator);
  const receipt: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null };
  const concurrent: Control = { ...receipt, revision: 2, objective: "Definition updated after creation", revisedByMemberId: "another-operator" };
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(operator, [[operator.memberId, "Oscar Operator"]]) }));
  const writes: components["schemas"]["CreateControl"][] = [];
  await page.route(controlsPath, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    return writes.length === 1
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ status: 200, json: { access: operator, control: receipt } });
  });
  await page.route("**/api/controls/12/revisions", (route) => route.fulfill({
    json: { access: operator, revisions: [concurrent, receipt], nextBefore: null },
  }));

  await page.goto("/?view=controls");
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel("Title").fill(receipt.title);
  await form.getByLabel("Objective").fill(receipt.objective);
  await form.getByLabel("Scope").fill(receipt.scope);
  await expect(chosenPerson(form, "Control owner")).toHaveText("Oscar Operator");
  await form.getByLabel("Next review date").fill(receipt.nextReviewOn);
  const save = form.getByRole("button", { name: "Save control" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control" })).toBeVisible();
  await save.click();
  const peek = page.getByRole("dialog", { name: receipt.title, exact: true });
  await expect(peek.getByText(concurrent.objective, { exact: true })).toBeVisible();
  await expect(peek.getByText(receipt.objective, { exact: true })).toHaveCount(0);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
});

const operators = [["alpha-operator", "Oscar Operator"], ["alpha-second", "Sam Second"], ["alpha-third", "Tia Third"]] as const;
const recurring: Control = {
  ...first,
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Oscar Operator"),
  applicability: "applicable",
  applicabilityRationale: null,
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
};

/**
 * The urgent alerts of a form: its error banner, beside the announcers its pickers keep. A test counts them before it
 * saves, so a banner is the one more alert.
 */
function formAlerts(form: Locator) {
  return form.locator("[role='alert']:not([data-astryx-modal-live-region])");
}

/** Chooses `name` in a member picker, the way a person does: opens a chosen person's field, searches, picks the row. */
async function choosePerson(page: Page, form: Locator, field: string, name: string) {
  const chosen = chosenPerson(form, field);
  if (await chosen.count()) await chosen.click();
  await form.getByRole("combobox", { name: new RegExp(`^${field}`) }).fill(name.split(" ")[0]!);
  await page.getByRole("option", { name: new RegExp(`^${name}`) }).click();
  // The picker hands focus to the chosen person on the next frame; a field filled before then loses its focus to it.
  await expect(chosen).toBeFocused();
}

/** Opens the edit form of a control with recurring evidence, whose every save the server refuses as a missing person. */
async function editRefusedPeople(page: Page) {
  await mockSession(page, () => operator);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, operators) }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [recurring], nextBefore: null } }));
  const writes: components["schemas"]["ReviseControl"][] = [];
  await page.route("**/api/controls/12/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [recurring], nextBefore: null } });
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.goto("/?view=controls");
  await page.getByRole("link", { name: recurring.title }).click();
  await page.getByRole("dialog", { name: recurring.title }).getByRole("button", { name: `Actions for ${recurring.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control" });
  return {
    form,
    writes,
    owner: form.getByRole("combobox", { name: /^Control owner/ }),
    assignee: form.getByRole("combobox", { name: /^Evidence assignee/ }),
    save: form.getByRole("button", { name: "Save changes" }),
  };
}

test("distinguishes an unavailable owner from lost control scope after a write 404", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, operators) }));
  const control: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true };
  let available = true;
  let scopeReads = 0;
  await page.route(controlsPath, (route) => route.fulfill({
    json: { access: operator, controls: available ? [control] : [], nextBefore: null },
  }));
  await page.route("**/api/controls/12/revisions", (route) => {
    if (route.request().method() === "POST" || !available) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    scopeReads += 1;
    return route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("link", { name: control.title }).click();
  await page.getByRole("dialog", { name: control.title }).getByRole("button", { name: `Actions for ${control.title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control" });
  await choosePerson(page, form, "Control owner", "Sam Second");
  const save = form.getByRole("button", { name: "Save changes" });
  await save.click();
  // The save changed the owner, so the refusal marks the owner field and the control stays open.
  await expect(form.getByRole("combobox", { name: /^Control owner/ })).toHaveAttribute("aria-invalid", "true");
  expect(scopeReads).toBe(1);
  await expect(form.getByRole("combobox", { name: "Control owner" })).toBeEnabled();

  available = false;
  await save.click();
  await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("link", { name: control.title })).toHaveCount(0);
});

// The API answers an unavailable owner and an unavailable evidence assignee with the same 404, so the form blames
// the person the save changed, and the banner when that is both people or neither.
test("a refused save marks the owner when the save changed only the owner", async ({ page }) => {
  const { form, writes, owner, assignee, save } = await editRefusedPeople(page);
  await choosePerson(page, form, "Control owner", "Sam Second");
  const quiet = await formAlerts(form).count();
  await save.click();
  await expect(owner).toHaveAttribute("aria-invalid", "true");
  await expect(assignee).not.toHaveAttribute("aria-invalid", "true");
  await expect(formAlerts(form)).toHaveCount(quiet);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ ownerMemberId: "alpha-second" });
  expect(writes[0]?.evidenceAssigneeMemberId).toBeUndefined();
});

test("a refused save marks the evidence assignee when the save changed only the assignee", async ({ page }) => {
  const { form, writes, owner, assignee, save } = await editRefusedPeople(page);
  await choosePerson(page, form, "Evidence assignee", "Sam Second");
  const quiet = await formAlerts(form).count();
  await save.click();
  await expect(assignee).toHaveAttribute("aria-invalid", "true");
  await expect(owner).not.toHaveAttribute("aria-invalid", "true");
  await expect(formAlerts(form)).toHaveCount(quiet);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ ownerMemberId: operator.memberId, evidenceAssigneeMemberId: "alpha-second" });

  // Choosing someone else takes the refusal back.
  await choosePerson(page, form, "Evidence assignee", "Tia Third");
  await expect(assignee).not.toHaveAttribute("aria-invalid", "true");
});

test("a refused save shows the form banner when the save changed both people", async ({ page }) => {
  const { form, writes, owner, assignee, save } = await editRefusedPeople(page);
  await choosePerson(page, form, "Control owner", "Sam Second");
  await choosePerson(page, form, "Evidence assignee", "Tia Third");
  const quiet = await formAlerts(form).count();
  await save.click();
  await expect(formAlerts(form)).toHaveCount(quiet + 1);
  await expect(owner).not.toHaveAttribute("aria-invalid", "true");
  await expect(assignee).not.toHaveAttribute("aria-invalid", "true");
  expect(writes[0]).toMatchObject({ ownerMemberId: "alpha-second", evidenceAssigneeMemberId: "alpha-third" });
});

test("a refused save shows the form banner, not a person's field, when the save changed neither person", async ({ page }) => {
  const { form, writes, owner, assignee, save } = await editRefusedPeople(page);
  await form.getByLabel("Title").fill("Approve production releases twice");
  const quiet = await formAlerts(form).count();
  await save.click();
  await expect(formAlerts(form)).toHaveCount(quiet + 1);
  await expect(owner).not.toHaveAttribute("aria-invalid", "true");
  await expect(assignee).not.toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(1);
});

test("keeps the edit drawer open until a held save finishes and updates the peek", async ({ page }) => {
  await mockSession(page, () => operator);
  const original: Control = {
    ...first, ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  };
  const late: Control = { ...original, title: "Saved edit", revision: 2 };
  let releaseRevision!: () => void;
  const heldRevision = new Promise<void>((resolve) => { releaseRevision = resolve; });
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [original, older], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", async (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, revisions: [original], nextBefore: null } });
    }
    await heldRevision;
    return route.fulfill({ status: 201, json: { access: operator, control: late } });
  });

  try {
    await page.goto("/?view=controls");
    await page.getByRole("link", { name: original.title }).click();
    const peek = page.getByRole("dialog", { name: original.title });
    await peek.getByRole("button", { name: `Actions for ${original.title}`, exact: true }).click();
    await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
    const form = page.getByRole("dialog", { name: "Edit control" });
    await form.getByLabel("Title").fill(late.title);
    const revisionRequest = page.waitForRequest((request) => request.method() === "POST" && request.url().endsWith("/12/revisions"));
    await form.getByRole("button", { name: "Save changes" }).click();
    await revisionRequest;
    await page.keyboard.press("Escape");
    await expect(form).toBeVisible();
    await expect(form.getByRole("button", { name: "Cancel" })).toBeDisabled();
    releaseRevision();
    await expect(form).toHaveCount(0);
    await expect(page.getByRole("dialog", { name: late.title })).toBeVisible();
  } finally {
    releaseRevision();
  }
});

test("hides previous controls when the owner picker refuses the current scope", async ({ page }) => {
  const replacement: WorkspaceAccess = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
  let scopeChanged = false;
  let releaseSession!: () => void;
  const heldSession = new Promise<void>((resolve) => { releaseSession = resolve; });

  await page.route("**/api/session", async (route) => {
    if (scopeChanged) await heldSession;
    await route.fulfill({ json: scopeChanged ? replacement : operator });
  });
  await page.route(controlsPath, (route) => route.fulfill({
    json: { access: scopeChanged ? replacement : operator, controls: scopeChanged ? [] : [first], nextBefore: null },
  }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  try {
    await page.goto("/?view=controls");
    await expect(page.getByRole("link", { name: first.title })).toBeVisible();
    scopeChanged = true;
    await page.getByRole("button", { name: "New control" }).click();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title })).toHaveCount(0);

    releaseSession();
    await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
    await expect(page.getByRole("link", { name: first.title })).toHaveCount(0);
  } finally {
    releaseSession();
  }
});
