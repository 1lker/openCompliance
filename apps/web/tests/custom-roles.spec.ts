import { expect, test } from "@playwright/test";
import { mockOperatorWorkspace, operator } from "./support/headerViews";

const grant = { capability: "workspace_administration", reach: "workspace" };
const access = { ...operator, presets: ["administrator"], capabilities: [grant] };
const role = { name: "Operations", id: "operations", grants: [grant] };
const catalog = { access, options: [grant], assigned: [], roles: [], members: [], nextAfter: null };

test.beforeEach(async ({ page }) => {
  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
});

test("a retry keeps the same request and shows the saved role", { tag: "@matrix" }, async ({ page }) => {
  const writes: unknown[] = [];
  await page.route("**/api/workspace/roles*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: catalog });
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.abort();
    return route.fulfill({ json: { ...catalog, roles: [role] } });
  });
  await page.goto("/settings/workspace");
  await page.getByRole("button", { name: "Create role", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Create role", exact: true });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill(role.name);
  await dialog.getByText("Workspace administration · workspace", { exact: true }).click();
  const save = dialog.getByRole("button", { name: "Create role", exact: true });
  await save.click();
  await expect(dialog.getByText(/Could not save/)).toBeVisible();
  await save.click();
  await expect(dialog).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[0]).toEqual({
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^[a-z0-9_-]{1,64}$/),
    change: { action: "create", name: role.name, grants: [grant] },
  });
  expect(writes[1]).toEqual(writes[0]);
  await expect(page.getByText(role.name, { exact: true })).toBeVisible();
});

test("roles retry in the page banner and page through assignments without offering a used role for deletion", async ({ page }) => {
  let failed = true;
  await page.route("**/api/workspace/roles*", (route) => {
    if (failed) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    const second = new URL(route.request().url()).searchParams.get("after") === "alex";
    const person = second ? { id: "dana", displayName: "Dana Miles" } : { id: "alex", displayName: "Alex Lin" };
    return route.fulfill({ json: {
      ...catalog, assigned: [role.id], roles: [role], nextAfter: second ? null : "alex",
      members: [{ person, roleId: second ? role.id : null, readOnly: !second }],
    } });
  });
  await page.goto("/settings/workspace");
  const banner = page.getByRole("alert").filter({ hasText: /custom roles/i });
  await expect(banner).toBeVisible();
  failed = false;
  await banner.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByText("Alex Lin")).toBeVisible();
  await expect(page.getByRole("button", { name: /Delete role|Assign role/ })).toHaveCount(0);
  await page.getByRole("button", { name: "Next operators" }).click();
  await expect(page.getByText("Dana Miles")).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove role" })).toBeVisible();
  await page.getByRole("button", { name: "Previous operators" }).click();
  await expect(page.getByText("Alex Lin")).toBeVisible();
});
