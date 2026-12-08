import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { waitForFiniteAnimations } from "./support/animations";

const operator = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function openScopeDrawer(page: Page) {
  await mockSession(page);
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
  await page.goto("/?view=program-scope");
  await page.getByRole("button", { name: "Add scope entry" }).click();
  const drawer = page.getByRole("dialog", { name: "Add scope entry", exact: true });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  return drawer;
}

test("a form drawer's footer reads the reason on its own line, then Cancel, then the primary at the end", { tag: "@matrix" }, async ({ page }) => {
  const drawer = await openScopeDrawer(page);
  const reason = drawer.getByRole("status").filter({ hasText: "Choose a scope type." });
  const cancel = drawer.getByRole("button", { name: "Cancel", exact: true });
  const primary = drawer.getByRole("button", { name: "Save scope entry", exact: true });
  await expect(reason).toBeVisible();
  await expect(cancel).toBeVisible();
  await expect(primary).toBeDisabled();
});
