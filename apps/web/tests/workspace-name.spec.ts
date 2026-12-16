import { expect, test, type Locator, type Page } from "@playwright/test";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { navigationToggle } from "./support/workspaceNavigation";

type Names = { displayName?: string; workspaceName?: string };

/** Signs in `operator` with the names the session answers with; the rename route changes the workspace's. */
async function routeWorkspace(page: Page, names: Names) {
  const saves: unknown[] = [];
  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...operator, ...names } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/name", (route) => {
    const body = route.request().postDataJSON() as { displayName: string };
    saves.push(body);
    names.workspaceName = body.displayName;
    return route.fulfill({ json: { access: { ...operator, ...names }, displayName: body.displayName } });
  });
  return { saves };
}

/** The account row's container: the rail from 1024 px, the navigation dialog or sheet below it. */
async function openAccountArea(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await navigationToggle(page).click();
  const navDialog = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(navDialog).toBeVisible();
  return navDialog;
}

test("the account row names the signed-in member and the workspace, and never the workspace ID", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page, { displayName: "Priya Shah", workspaceName: "Northwind Labs" });
  await page.goto("/my-work");

  const area = await openAccountArea(page);
  const trigger = area.getByRole("button", { name: /Priya Shah/ });
  await expect(trigger).toBeVisible();
  // From 1024 px the rail shows the avatar alone: the name and the facts are the trigger's name and tooltip.
  await expect(trigger).toHaveAccessibleName(/\bOperator\b/);
  await expect(trigger).toHaveAccessibleName(/Northwind Labs/);
  await expect(area.getByText(operator.workspaceId, { exact: true })).toHaveCount(0);
  await expect(area.getByText(operator.memberId, { exact: true })).toHaveCount(0);
});

test("a member with no display name reads Name not set, and a workspace with no name adds nothing to the row", { tag: "@narrow" }, async ({ page }) => {
  await routeWorkspace(page, {});
  await page.goto("/my-work");

  const area = await openAccountArea(page);
  const trigger = area.getByRole("button", { name: /Name not set/ });
  await expect(trigger).toBeVisible();
  await expect(trigger).toHaveAccessibleName(/\bOperator\b/);
  await expect(area.getByText(operator.workspaceId, { exact: true })).toHaveCount(0);
  await expect(area.getByText(operator.memberId, { exact: true })).toHaveCount(0);
});

test("an administrator names the workspace in Settings, and the account row then shows the name", async ({ page }) => {
  const { saves } = await routeWorkspace(page, { displayName: "Priya Shah" });
  await page.goto("/settings/workspace");

  const settings = page.getByRole("dialog", { name: "Settings", exact: true });
  const identity = settings.getByRole("list", { name: "Workspace identity", exact: true });
  const nameRow = identity.getByRole("listitem").filter({ hasText: "Name" }).first();
  await expect(nameRow).toBeVisible();
  await expect(identity.getByText(operator.workspaceId, { exact: true })).toHaveCount(0);

  await nameRow.getByRole("button", { name: "Name workspace", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Workspace name", exact: true });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("  Northwind Labs  ");
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(saves).toEqual([{ displayName: "Northwind Labs" }]);
  await expect(nameRow).toContainText("Northwind Labs");
  await expect(nameRow.getByRole("button", { name: "Change name", exact: true })).toBeVisible();

  // The account row sits behind Settings, so Settings closes first.
  await page.getByRole("button", { name: "Close settings", exact: true }).click();
  const area = await openAccountArea(page);
  await expect(area.getByRole("button", { name: /Priya Shah/ })).toHaveAccessibleName(/Northwind Labs/);
});

test("a name the server refuses keeps the dialog open with what was typed", async ({ page }) => {
  await routeWorkspace(page, {});
  await page.route("**/api/workspace/name", (route) => route.fulfill({ status: 400, json: { error: "invalid_request" } }));
  await page.goto("/settings/workspace");

  await page.getByRole("button", { name: "Name workspace", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Workspace name", exact: true });
  const field = dialog.getByRole("textbox", { name: /^Name/ });
  await field.fill("Northwind Labs");
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();

  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog).toBeVisible();
  await expect(field).toHaveValue("Northwind Labs");
});

test("an empty name is not sent", async ({ page }) => {
  const { saves } = await routeWorkspace(page, { workspaceName: "Northwind Labs" });
  await page.goto("/settings/workspace");

  await page.getByRole("button", { name: "Change name", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Workspace name", exact: true });
  const field = dialog.getByRole("textbox", { name: /^Name/ });
  await expect(field).toHaveValue("Northwind Labs");
  await field.fill("   ");
  await dialog.getByRole("button", { name: "Save name", exact: true }).click();

  await expect(field).toHaveAttribute("aria-invalid", "true");
  expect(saves).toEqual([]);
});
