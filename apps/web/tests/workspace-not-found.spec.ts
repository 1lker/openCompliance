import { expect, test, type Locator, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkKind } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";

const workspaceId = "approval-example";
const operator: WorkspaceAccess = { workspaceId, memberId: "example-operator", role: "operator" };
const contributor: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "sam-patel",
  role: "operator",
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const reviewer: WorkspaceAccess = { workspaceId, memberId: "example-reviewer", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId, memberId: "example-tester", role: "tester" };
const participant: WorkspaceAccess = { workspaceId, memberId: "example-participant", role: "participant" };

const roster = {
  workspaceId,
  members: [
    { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
    { memberId: reviewer.memberId, displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: tester.memberId, displayName: "Lena Fischer", role: "tester" },
    { memberId: participant.memberId, displayName: "Marco Alvarez", role: "participant" },
  ],
};

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };
const askedByRole: Record<WorkspaceAccess["role"], WorkKind[]> = {
  operator: ["control_review"],
  reviewer: ["engagement"],
  tester: ["finding"],
  participant: ["policy_acknowledgement"],
};

function emptyWork(access: WorkspaceAccess): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    asked: askedByRole[access.role],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
  };
}

function isCompact(page: Page): boolean {
  return (page.viewportSize()?.width ?? 1440) < 1024;
}

async function openNavigation(page: Page): Promise<Locator> {
  if (!isCompact(page)) {
    const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(rail).toBeVisible();
    return rail;
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function closeNavigation(page: Page) {
  if (!isCompact(page)) return;
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: "Navigation", exact: true })).toBeHidden();
}

async function routeWorkspace(
  page: Page,
  initialAccess?: WorkspaceAccess,
  options: { oidc?: boolean; signInAs?: WorkspaceAccess } = {},
) {
  const state = { access: initialAccess, overviewReads: 0, myWorkReads: 0 };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: options.oidc === true } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));
  await page.route("**/api/session", (route) => {
    if (route.request().method() === "POST") {
      state.access = options.signInAs ?? operator;
      return route.fulfill({ status: 204 });
    }
    return route.fulfill(state.access ? { json: state.access } : { status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/overview", (route) => {
    state.overviewReads += 1;
    return route.fulfill(state.access ? { json: overviewFor(state.access) } : { status: 401, json: { error: "sign_in_required" } });
  });
  await routeChecks(page, (route) =>
    route.fulfill(state.access ? { json: { access: state.access, checks: [] } } : { status: 401, json: { error: "sign_in_required" } }));
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    state.myWorkReads += 1;
    return route.fulfill(state.access ? { json: emptyWork(state.access) } : { status: 401, json: { error: "sign_in_required" } });
  });
  return state;
}

test.describe("unknown workspace addresses (IAN-345)", () => {
  test(
    "a signed-in member on an unknown address sees Page not found in the shell with no current navigation item and a link to their start screen",
    { tag: "@narrow" },
    async ({ page }) => {
      const workspace = await routeWorkspace(page, operator);

      await page.goto("/does-not-exist");
      await expect(page).toHaveURL(/\/does-not-exist$/);
      await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
      await expect(page).toHaveTitle(/^Page not found · /);
      expect(workspace.overviewReads).toBe(0);

      const nav = await openNavigation(page);
      await expect(nav.getByRole("link", { name: "Home", exact: true })).toBeVisible();
      await expect(nav.locator('a[aria-current="page"]')).toHaveCount(0);
      await expect(nav.getByRole("button", { name: /Priya Shah/ })).toBeVisible();
      await closeNavigation(page);

      const startLink = page.getByRole("main").locator('a[href="/"]');
      await expect(startLink).toBeVisible();
      await startLink.click();

      await expect(page).toHaveURL(/\/$/);
      await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
      await expect.poll(() => workspace.overviewReads).toBeGreaterThan(0);

      await page.goBack();
      await expect(page).toHaveURL(/\/does-not-exist$/);
      await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
      await expect(page).toHaveTitle(/^Page not found · /);

      const navAfterBack = await openNavigation(page);
      await expect(navAfterBack.locator('a[aria-current="page"]')).toHaveCount(0);
    },
  );

  for (const [label, access] of [
    ["participant", participant],
    ["tester", tester],
    ["reviewer", reviewer],
    ["capability-restricted operator", contributor],
  ] as const) {
    test(`a signed-in ${label} on an unknown address stays on Page not found and never triggers the start-screen redirect`, async ({ page }) => {
      const workspace = await routeWorkspace(page, access);

      for (const path of ["/does-not-exist", "/?view=unknown-view"]) {
        await page.goto(path);
        await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
        expect(`${new URL(page.url()).pathname}${new URL(page.url()).search}`).toBe(path);
        await expect(page).toHaveTitle(/^Page not found · /);
        const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
        await expect(nav).toBeVisible();
        await expect(nav.locator('a[aria-current="page"]')).toHaveCount(0);
      }

      expect(workspace.overviewReads).toBe(0);
      expect(workspace.myWorkReads).toBe(0);

      const startLink = page.getByRole("main").locator('a[href="/my-work"]');
      await expect(startLink).toBeVisible();
      await startLink.click();
      await expect(page).toHaveURL(/\/my-work$/);
      await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
    });
  }

  for (const [label, access] of [
    ["operator", operator],
    ["participant", participant],
  ] as const) {
    test(`a signed-out visitor to an unknown address signs in with a code as ${label} and sees Page not found`, async ({ page }) => {
      const workspace = await routeWorkspace(page, undefined, { signInAs: access });

      await page.goto("/does-not-exist");
      await expect(page.getByLabel("Access code")).toBeVisible();
      await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
      await expect(page.getByRole("heading", { name: "Page not found", exact: true })).toHaveCount(0);

      await page.getByLabel("Access code").fill("a".repeat(64));
      await page.getByRole("button", { name: "Sign in", exact: true }).click();

      await expect(page).toHaveURL(/\/does-not-exist$/);
      await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
      await expect(page).toHaveTitle(/^Page not found · /);
      const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
      await expect(nav).toBeVisible();
      await expect(nav.locator('a[aria-current="page"]')).toHaveCount(0);
      expect(workspace.overviewReads).toBe(0);
      expect(workspace.myWorkReads).toBe(0);
    });
  }

  test("a signed-out visitor to an unknown address stays on Page not found after example role sign-in", async ({ page }) => {
    const workspace = await routeWorkspace(page, undefined);
    await page.route("**/api/example/session", (route) => {
      workspace.access = participant;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/does-not-exist?ref=check");
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Marco Alvarez · Participant/ }).click();

    await expect(page).toHaveURL(/\/does-not-exist\?ref=check$/);
    await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
    await expect(page).toHaveTitle(/^Page not found · /);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav).toBeVisible();
    await expect(nav.locator('a[aria-current="page"]')).toHaveCount(0);
    expect(workspace.overviewReads).toBe(0);
    expect(workspace.myWorkReads).toBe(0);
  });

  test("a signed-out visitor to an unknown address passes returnTo through OIDC and sees Page not found on return", async ({ page }) => {
    const workspace = await routeWorkspace(page, undefined, { oidc: true });
    const postedReturnTo: (string | null)[] = [];
    await page.route("**/api/oidc/start", (route) => {
      const params = new URLSearchParams(route.request().postData() ?? "");
      const returnTo = params.get("returnTo");
      postedReturnTo.push(returnTo);
      workspace.access = reviewer;
      const destination = new URL(returnTo ?? "/", route.request().url()).toString();
      return route.fulfill({ status: 303, headers: { location: destination } });
    });

    await page.goto("/does-not-exist?ref=oidc");
    await page.getByLabel("Workspace ID").fill(workspaceId);
    await page.getByRole("button", { name: "Continue with SSO", exact: true }).click();

    await expect(page).toHaveURL(/\/does-not-exist\?ref=oidc$/);
    expect(postedReturnTo).toEqual(["/does-not-exist?ref=oidc"]);
    await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
    await expect(page).toHaveTitle(/^Page not found · /);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav).toBeVisible();
    await expect(nav.locator('a[aria-current="page"]')).toHaveCount(0);
    expect(workspace.overviewReads).toBe(0);
    expect(workspace.myWorkReads).toBe(0);
  });
});
