import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type ExampleRoster = components["schemas"]["ExampleRoster"];

const workspaceId = "approval-example";
const roster = {
  workspaceId,
  members: [
    { memberId: "example-operator", role: "operator" },
    { memberId: "example-reviewer", role: "reviewer" },
    { memberId: "example-tester", role: "tester" },
    { memberId: "example-participant", role: "participant" },
  ],
} satisfies ExampleRoster;
const operator = { workspaceId, memberId: "example-operator", role: "operator" } satisfies WorkspaceAccess;

async function mockWorkspace(page: Page, { access, rosterStatus = 200 }: {
  access?: WorkspaceAccess;
  rosterStatus?: number;
}) {
  await page.route("**/api/session", (route) => access
    ? route.fulfill({ json: access })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => rosterStatus === 200
    ? route.fulfill({ json: roster })
    : route.fulfill({ status: rosterStatus, json: { error: "not_found" } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access, total: 0, passed: 0, failed: 0, insufficientEvidence: 0,
      repositoryCount: 0, latestCheckedAt: null, recentChecks: [],
    },
  }));
}

async function accountArea(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) < 1024) {
    await page.getByRole("button", { name: "Open navigation" }).click();
    return page.getByRole("dialog", { name: "Navigation" });
  }
  return page.getByRole("navigation", { name: "Workspace navigation" });
}

test("enters a roster role from the sign-in page and lands on its start screen", async ({ page }) => {
  await mockWorkspace(page, {});
  const switched: unknown[] = [];
  await page.route("**/api/example/session", (route) => {
    switched.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });

  await page.goto("/");
  const chooser = page.getByRole("region", { name: "Example workspace" });
  await expect(chooser.getByRole("button")).toHaveCount(roster.members.length);
  await expect(page.getByLabel("Access code")).toBeVisible();

  const navigation = page.waitForURL(/\?view=engagements$/);
  await chooser.getByRole("button", { name: "Continue as Reviewer" }).click();
  await navigation;
  expect(switched).toEqual([{ memberId: "example-reviewer" }]);
});

test("keeps the current session and reports a refused switch", async ({ page }) => {
  await mockWorkspace(page, {});
  await page.route("**/api/example/session", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.goto("/");
  const chooser = page.getByRole("region", { name: "Example workspace" });
  await chooser.getByRole("button", { name: "Continue as Tester" }).click();
  await expect(chooser.getByRole("alert")).toBeVisible();
  await expect(page).toHaveURL(/\/$/);
  await expect(chooser.getByRole("button", { name: "Continue as Tester" })).toBeEnabled();
});

test("shows no role switch or example marker outside the example mode", async ({ page }) => {
  await mockWorkspace(page, { rosterStatus: 404 });
  await page.goto("/");
  await expect(page.getByLabel("Access code")).toBeVisible();
  await expect(page.getByRole("region", { name: "Example workspace" })).toHaveCount(0);

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockWorkspace(page, { access: operator, rosterStatus: 404 });
  await page.goto("/");
  const area = await accountArea(page);
  await expect(area.getByRole("button", { name: "Appearance" })).toBeVisible();
  await expect(area.getByRole("button", { name: "Switch role" })).toHaveCount(0);
  await expect(area.getByText("Example workspace", { exact: true })).toHaveCount(0);
});

test("switches role from the account area with keyboard dismissal and focus return", async ({ page }) => {
  await mockWorkspace(page, { access: operator });
  const switched: unknown[] = [];
  await page.route("**/api/example/session", (route) => {
    switched.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });

  await page.goto("/");
  const area = await accountArea(page);
  await expect(area.getByText("Example workspace", { exact: true })).toBeVisible();
  const trigger = area.getByRole("button", { name: "Switch role" });
  await trigger.click();
  const menu = page.getByRole("menu");
  await expect(menu.getByRole("menuitemradio")).toHaveCount(roster.members.length);
  await expect(menu.getByRole("menuitemradio", { checked: true })).toContainText("Operator");
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(trigger).toBeFocused();
  expect(switched).toEqual([]);

  await trigger.click();
  const navigation = page.waitForURL(/\?view=assigned-policies$/);
  await page.getByRole("menuitemradio", { name: /Participant/ }).click();
  await navigation;
  expect(switched).toEqual([{ memberId: "example-participant" }]);
});
