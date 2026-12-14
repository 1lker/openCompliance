import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function openTrustCenter(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/trust-center$/, (route) => route.fulfill({
    json: {
      access: operator,
      documentStorageAvailable: true,
      settings: {
        slug: operator.workspaceId,
        publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
        title: "Trust Center",
        summary: null,
        subprocessorsEnabled: false,
        updatedAt: null,
        updatedBy: null,
      },
      documents: [],
      publishedCount: 0,
      withdrawnCount: 0,
      subprocessors: [],
    },
  }));
  await page.goto("/trust-center");
  await expect(page.getByRole("heading", { name: "Trust Center", level: 1 })).toBeVisible();
}

test.describe("command menu", () => {
  test("opens with the shortcut, goes to the first matching page on Enter, and lists only pages the rail offers", async ({ page }) => {
    await openTrustCenter(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByRole("button", { name: "Search", exact: true })).toBeVisible();

    await page.keyboard.press("ControlOrMeta+k");
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    const query = menu.getByRole("combobox", { name: "Search pages and commands" });
    await expect(query).toBeFocused();

    // An operator's rail has Controls; a page outside the rail (a connector's own screen) is not a command.
    await query.fill("github");
    await expect(menu.getByRole("option")).toHaveCount(0);

    await query.fill("contr");
    await expect(menu.getByRole("option", { name: /Controls/ })).toBeVisible();
    await page.keyboard.press("Enter");
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
  });

  test("opens from the Search button, switches the theme, and closes with Escape back to the button", { tag: "@webkit" }, async ({ page }) => {
    await openTrustCenter(page);
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    const search = nav.getByRole("button", { name: "Search", exact: true });
    await search.click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await menu.getByRole("combobox", { name: "Search pages and commands" }).fill("dark");
    await menu.getByRole("option", { name: /Dark theme/ }).click();
    await expect(menu).toBeHidden();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    expect(
      await page.evaluate(() => JSON.parse(window.localStorage.getItem("open-compliance.appearance") ?? "null")),
    ).toEqual({ mode: "dark", accent: "monochrome" });

    await search.click();
    await expect(menu).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(menu).toBeHidden();
    await expect(search).toBeFocused();
  });

  test("does not open over a modal dialog", async ({ page }) => {
    await openTrustCenter(page);
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Operator" }).click();
    await page.getByRole("menuitem", { name: "About", exact: true }).click();
    const about = page.getByRole("dialog", { name: "About Open Compliance" });
    await expect(about).toBeVisible();

    await page.keyboard.press("ControlOrMeta+k");
    await expect(page.getByRole("dialog", { name: "Search and go to" })).toHaveCount(0);
    await expect(about).toBeVisible();
  });
});

test.describe("command menu on a narrow screen", () => {
  test.skip(({ viewport }) => (viewport?.width ?? 0) >= 640, "The navigation sheet exists below 640 px only.");

  test("opens from the navigation sheet's Search row and goes to the chosen page", { tag: "@narrow" }, async ({ page }) => {
    await openTrustCenter(page);
    await page.getByRole("navigation", { name: "Primary navigation" }).getByRole("button", { name: /More/ }).click();
    await page.getByRole("button", { name: "Search", exact: true }).click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    await menu.getByRole("combobox", { name: "Search pages and commands" }).fill("controls");
    await menu.getByRole("option", { name: /Controls/ }).click();
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
  });
});

test.describe("command menu on a tablet", () => {
  test.skip(({ viewport }) => {
    const width = viewport?.width ?? 0;
    return width < 640 || width >= 1024;
  }, "The navigation drawer exists from 640 to 1023 px only.");

  test("closes the navigation drawer it was opened from and goes to the chosen page", { tag: "@tablet" }, async ({ page }) => {
    await openTrustCenter(page);
    await page.getByRole("button", { name: "Open navigation" }).click();
    const drawerSearch = page.getByRole("button", { name: "Search", exact: true });
    await drawerSearch.click();
    const menu = page.getByRole("dialog", { name: "Search and go to" });
    await expect(menu).toBeVisible();
    await expect(drawerSearch).toBeHidden();
    await menu.getByRole("combobox", { name: "Search pages and commands" }).fill("controls");
    await page.keyboard.press("Enter");
    await expect(menu).toBeHidden();
    await expect(page).toHaveURL(/\/controls$/);
    await expect(page.getByRole("button", { name: "Search", exact: true })).toBeHidden();
  });
});
