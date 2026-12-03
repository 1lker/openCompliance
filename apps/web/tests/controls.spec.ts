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
  ownerActive: false,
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
  const firstButton = page.getByRole("button", { name: first.title });
  await firstButton.focus();
  await firstButton.press("Enter");
  await expect(page.getByRole("heading", { name: first.title, exact: true })).toBeFocused();
  const details = page.getByRole("region", { name: first.title });
  await expect(details.getByText(first.objective)).toBeVisible();
  await expect(details.getByText(first.applicabilityRationale!)).toBeVisible();
  await expect(details.getByText(/inactive/)).toBeVisible();
  await expect(details.locator(`time[datetime="${first.nextReviewOn}"]`)).toBeVisible();
  await page.getByRole("button", { name: "Load older controls" }).click();
  await expect(page.getByRole("alert").filter({ hasText: "Could not load older controls." })).toBeVisible();
  await expect(firstButton).toBeVisible();
  await page.getByRole("button", { name: "Retry loading older controls" }).click();
  await expect(page.getByRole("button", { name: older.title })).toBeVisible();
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
  const form = page.getByRole("region", { name: "New control definition" });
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
    await expect(page.getByRole("button", { name: first.title })).toBeVisible();
    const olderPage = page.waitForRequest((request) => new URL(request.url()).searchParams.get("before") === "12");
    await page.getByRole("button", { name: "Load older controls" }).click();
    await olderPage;
    const canceled = page.waitForEvent("requestfailed", (request) => new URL(request.url()).searchParams.get("before") === "12");
    access = { workspaceId: "beta", memberId: "beta-operator", role: "operator" };
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await canceled;
    await expect(page.getByRole("button", { name: retained.title })).toBeVisible();
    releaseOldPage();
    await expect(page.getByRole("button", { name: older.title })).toHaveCount(0);
    await expect(page.getByRole("button", { name: first.title })).toHaveCount(0);

    await page.getByRole("button", { name: "Load older controls" }).click();
    await expect(page.getByRole("alert").filter({ hasText: "Could not load controls" })).toBeVisible();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: first.title })).toHaveCount(0);
  } finally {
    releaseOldPage();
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
    await expect(page.getByRole("button", { name: first.title })).toBeVisible();
    await page.getByRole("button", { name: "New control" }).click();
    scopeChanged = true;
    await page.getByRole("combobox", { name: "Control owner" }).click();
    await expect(page.getByRole("table", { name: "Control definitions" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: first.title })).toHaveCount(0);

    releaseSession();
    await expect(page.getByRole("heading", { name: "No controls yet" })).toBeVisible();
    await expect(page.getByRole("button", { name: first.title })).toHaveCount(0);
  } finally {
    releaseSession();
  }
});
