import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const first: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: "former-owner",
  ownerActive: false, reviewOverdue: false, hasEvidence: false,
  applicability: "excluded",
  applicabilityRationale: "Production releases are managed by the hosting partner.",
  nextReviewOn: "2027-02-12",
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

async function workspaceNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation" }).click();
    return page.getByRole("dialog", { name: "Navigation" });
  }
  return page.getByRole("navigation", { name: "Workspace navigation" });
}

test("browses controls by keyboard, shows inactive owners and retries older pages", async ({ page }) => {
  await mockSession(page, () => operator);
  let firstPageUnavailable = true;
  let olderCalls = 0;
  await page.route(controlsPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "12") {
      olderCalls += 1;
      return olderCalls === 1
        ? route.fulfill({ status: 503, json: { error: "unavailable" } })
        : route.fulfill({ json: { access: operator, controls: [older], nextBefore: null } });
    }
    expect(before).toBeNull();
    return firstPageUnavailable
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({ json: { access: operator, controls: [first], nextBefore: "12" } });
  });

  await page.goto("/?view=controls");
  await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
  const navigation = await workspaceNavigation(page);
  await expect(navigation.getByRole("link", { name: "Controls" })).toHaveAttribute("href", "/?view=controls");
  if ((page.viewportSize()?.width ?? 1440) < 1024) await page.keyboard.press("Escape");
  firstPageUnavailable = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  const firstButton = page.getByRole("link", { name: first.title, exact: true });
  await firstButton.focus();
  await firstButton.press("Enter");
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeFocused();
  const details = page.getByRole("region", { name: first.title });
  await expect(details.getByText(first.objective)).toBeVisible();
  await expect(details.getByText(first.applicabilityRationale!)).toBeVisible();
  await expect(details.getByText("Inactive", { exact: true })).toBeVisible();
  await expect(details.locator(`time[datetime="${first.nextReviewOn}"]`)).toBeVisible();
  for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
  await page.getByRole("button", { name: "Load older controls" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load older controls." })).toBeVisible();
  await expect(firstButton).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("link", { name: older.title, exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Load older controls" })).toHaveCount(0);
  const accessibility = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21aa"]).analyze();
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("creates a definition with an active operator owner and retries the exact request", async ({ page }) => {
  await mockSession(page, () => operator);
  await page.route("**/api/workspace/members?*", (route) => {
    expect(new URL(route.request().url()).searchParams.get("role")).toBe("operator");
    return route.fulfill({ json: { access: operator, memberIds: ["alpha-operator"], nextAfter: null } });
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
  const form = page.getByRole("dialog", { name: "New control definition" });
  await form.getByLabel("Title").fill(first.title);
  await form.getByLabel("Objective").fill(first.objective);
  await form.getByLabel("Scope").fill(first.scope);
  await form.getByRole("combobox", { name: "Control owner" }).click();
  const search = page.getByLabel("Filter operator member IDs");
  await expect(page.getByRole("option", { name: "alpha-operator" })).toBeVisible();
  await search.press("ArrowDown");
  await expect(page.getByRole("option", { name: "alpha-operator" })).toBeFocused();
  await page.keyboard.press("Enter");
  await form.getByRole("radio", { name: "Excluded" }).check();
  await form.getByLabel("Next review date").fill(first.nextReviewOn);
  const save = form.getByRole("button", { name: "Save control" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Enter a rationale for excluding this control." })).toBeVisible();
  expect(submitted).toHaveLength(0);

  await form.getByLabel("Applicability rationale").fill(first.applicabilityRationale!);
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control. Try again." })).toBeVisible();
  await save.click();
  await expect(page.getByRole("status").filter({ hasText: "Control saved." })).toBeVisible();
  await expect(form).toHaveCount(0);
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
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeFocused();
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
    const navigation = await workspaceNavigation(page);
    await expect(navigation.getByRole("link", { name: "Controls" })).toHaveCount(0);
  }
  expect(controlCalls).toBe(0);
});

test("cancels old workspace pages on actor changes and hides mismatched responses", async ({ page }) => {
  let access = operator;
  let releaseOldPage!: () => void;
  const heldPage = new Promise<void>((resolve) => { releaseOldPage = resolve; });
  const retained = { ...older, id: "22", title: "Replace service credentials" };
  await mockSession(page, () => access);
  await page.route(controlsPath, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "12") {
      await heldPage;
      return route.fulfill({ json: { access: operator, controls: [older], nextBefore: null } });
    }
    if (before === "22") {
      return route.fulfill({ json: { access: operator, controls: [first], nextBefore: null } });
    }
    return route.fulfill({ json: {
      access,
      controls: [access.workspaceId === "alpha" ? first : retained],
      nextBefore: access.workspaceId === "alpha" ? "12" : "22",
    } });
  });

  try {
    await page.goto("/?view=controls");
    await expect(page.getByRole("link", { name: first.title, exact: true })).toBeVisible();
    const olderPage = page.waitForRequest((request) => new URL(request.url()).searchParams.get("before") === "12");
    await page.getByRole("button", { name: "Load older controls" }).click();
    await olderPage;
    const canceled = page.waitForEvent("requestfailed", (request) => new URL(request.url()).searchParams.get("before") === "12");
    access = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await canceled;
    await expect(page.getByRole("link", { name: retained.title, exact: true })).toBeVisible();
    releaseOldPage();
    await expect(page.getByRole("link", { name: older.title, exact: true })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);

    await page.getByRole("button", { name: "Load older controls" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);
  } finally {
    releaseOldPage();
  }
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
  for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
  await page.getByRole("link", { name: original.title, exact: true }).click();
  const detail = page.getByRole("region", { name: original.title, exact: true });
  await expect(detail.getByText("Revision 1", { exact: true })).toBeVisible();
  expect(historyReads).toBe(0);

  await detail.getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  const objective = form.getByLabel("Objective");
  const save = form.getByRole("button", { name: "Save revision" });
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
  await expect(page.getByRole("status").filter({ hasText: "Control revision saved." })).toBeVisible();
  await expect(detail.getByText("Revision 3", { exact: true })).toBeVisible();
  await expect(detail.getByText(saved.objective, { exact: true })).toBeVisible();
  expect(submissions.map(({ expectedRevision }) => expectedRevision)).toEqual([1, 2, 2, 2]);
  expect(submissions[1]?.requestId).not.toBe(submissions[0]?.requestId);
  expect(submissions[2]?.requestId).not.toBe(submissions[1]?.requestId);
  expect(submissions[3]).toEqual(submissions[2]);

  await detail.getByRole("tab", { name: "History", exact: true }).click();
  const history = page.getByRole("region", { name: "Revision history" });
  await expect(history.getByRole("article", { name: "Revision 2" })).toContainText("another-operator");
  await expect(history.locator(`time[datetime="${latest.revisedAt}"]`)).toBeVisible();
  await history.getByRole("button", { name: "Load older revisions" }).click();
  await history.getByRole("article", { name: "Revision 1" }).getByRole("button", { name: /Show full revision/ }).press("Enter");
  const firstRevision = history.getByRole("article", { name: "Revision 1" });
  await expect(firstRevision.getByText(original.objective, { exact: true })).toBeVisible();
  await expect(firstRevision.getByText(original.scope, { exact: true })).toBeVisible();
  await expect(firstRevision.getByText(original.applicabilityRationale!, { exact: true })).toBeVisible();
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
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await page.getByRole("link", { name: original.title, exact: true }).click();
    await page.getByRole("button", { name: "Edit control" }).click();
    const form = page.getByRole("dialog", { name: "Edit control definition" });
    const save = form.getByRole("button", { name: "Save revision" });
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
    await page.getByRole("button", { name: "Retry", exact: true }).click();
    const detail = page.getByRole("region", { name: original.title, exact: true });
    await expect(detail.getByText("Revision 3", { exact: true })).toBeVisible();
    await expect(detail.getByText(concurrent.objective, { exact: true })).toBeVisible();
    expect(reads).toBe(2);
    expect(writes).toHaveLength(2);

    await detail.getByRole("button", { name: "Edit control" }).click();
    await expect(form.getByLabel("Objective")).toHaveValue(concurrent.objective);
    await form.getByLabel("Objective").fill(saved.objective);
    await save.click();
    await expect(detail.getByText("Revision 4", { exact: true })).toBeVisible();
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
    route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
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
  const form = page.getByRole("dialog", { name: "New control definition" });
  await form.getByLabel("Title").fill(receipt.title);
  await form.getByLabel("Objective").fill(receipt.objective);
  await form.getByLabel("Scope").fill(receipt.scope);
  await form.getByRole("combobox", { name: "Control owner" }).click();
  await page.getByRole("option", { name: operator.memberId, exact: true }).click();
  await form.getByLabel("Next review date").fill(receipt.nextReviewOn);
  const save = form.getByRole("button", { name: "Save control" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not save this control" })).toBeVisible();
  await save.click();
  const detail = page.getByRole("region", { name: receipt.title, exact: true });
  await expect(detail.getByText("Revision 2", { exact: true })).toBeVisible();
  await expect(detail.getByText(concurrent.objective, { exact: true })).toBeVisible();
  await expect(detail.getByText(receipt.objective, { exact: true })).toHaveCount(0);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
});

test("distinguishes an unavailable owner from lost control scope after a write 404", async ({ page }) => {
  await mockSession(page, () => operator);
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
  for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("button", { name: "Edit control" }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  const save = form.getByRole("button", { name: "Save revision" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "The selected owner is unavailable" })).toBeVisible();
  expect(scopeReads).toBe(1);
  await expect(form.getByRole("combobox", { name: "Control owner" })).toBeEnabled();

  available = false;
  await save.click();
  await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("link", { name: control.title, exact: true })).toHaveCount(0);
  await expect(page.getByText("The selected owner is unavailable.", { exact: false })).toHaveCount(0);
});

test("discards held history and edit responses when another control is selected", async ({ page }) => {
  await mockSession(page, () => operator);
  const original: Control = { ...first, ownerMemberId: operator.memberId, ownerActive: true };
  const late: Control = { ...original, title: "Stale saved edit", revision: 2 };
  let releaseHistory!: () => void;
  let releaseRevision!: () => void;
  const heldHistory = new Promise<void>((resolve) => { releaseHistory = resolve; });
  const heldRevision = new Promise<void>((resolve) => { releaseRevision = resolve; });
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [original, older], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", async (route) => {
    if (route.request().method() === "GET") {
      await heldHistory;
      return route.fulfill({ json: {
        access: operator, revisions: [{ ...original, title: "Stale historical response" }], nextBefore: null,
      } });
    }
    await heldRevision;
    return route.fulfill({ status: 201, json: { access: operator, control: late } });
  });

  try {
    await page.goto("/?view=controls");
    const firstButton = page.getByRole("link", { name: original.title, exact: true });
    const otherButton = page.getByRole("link", { name: older.title, exact: true });
    const otherHeading = page.getByRole("heading", { name: older.title, exact: true });
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await firstButton.click();
    const historyRequest = page.waitForRequest("**/api/controls/12/revisions");
    await page.getByRole("tab", { name: "History", exact: true }).click();
    await historyRequest;
    const canceledHistory = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/12/revisions"));
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await otherButton.click();
    await canceledHistory;
    releaseHistory();
    await expect(otherHeading).toBeVisible();
    await expect(page.getByRole("region", { name: "Revision history" })).toHaveCount(0);
    await expect(page.getByText("Stale historical response")).toHaveCount(0);

    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();

    await firstButton.click();
    await page.getByRole("button", { name: "Edit control" }).click();
    const form = page.getByRole("dialog", { name: "Edit control definition" });
    await form.getByLabel("Title").fill(late.title);
    const revisionRequest = page.waitForRequest((request) => request.method() === "POST" && request.url().endsWith("/12/revisions"));
    await form.getByRole("button", { name: "Save revision" }).click();
    await revisionRequest;
    const canceledRevision = page.waitForEvent("requestfailed", (request) =>
      request.method() === "POST" && request.url().endsWith("/12/revisions"));
    await page.keyboard.press("Escape");
    await canceledRevision;
    for (const back of await page.getByRole("button", { name: "Back to controls" }).all()) await back.click();
    await otherButton.click();
    releaseRevision();
    await expect(otherHeading).toBeVisible();
    await expect(form).toHaveCount(0);
    await expect(page.getByText(late.title)).toHaveCount(0);
  } finally {
    releaseHistory();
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
    await expect(page.getByRole("link", { name: first.title, exact: true })).toBeVisible();
    await page.getByRole("button", { name: "New control" }).click();
    scopeChanged = true;
    await page.getByRole("combobox", { name: "Control owner" }).click();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);

    releaseSession();
    await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
    await expect(page.getByRole("link", { name: first.title, exact: true })).toHaveCount(0);
  } finally {
    releaseSession();
  }
});
