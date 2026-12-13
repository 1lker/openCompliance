import { expect, test, type Page } from "@playwright/test";
import { mockOperatorWorkspace } from "./support/headerViews";

function railSettings(page: Page) {
  return page.getByRole("navigation", { name: "Workspace navigation", exact: true }).getByRole("link", { name: "Settings", exact: true });
}

function settingsDialog(page: Page) {
  return page.getByRole("dialog", { name: "Settings", exact: true });
}

/** The still copy of the page Settings opened over, drawn behind the dialog. */
function pageBehind(page: Page) {
  return page.locator("[inert][aria-hidden=\"true\"]");
}

async function openControls(page: Page) {
  await mockOperatorWorkspace(page);
  await page.goto("/controls");
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
}

test.describe("Settings dialog on a wide screen", () => {
  test.skip(({ viewport }) => (viewport?.width ?? 0) < 640, "The dialog form; the sheet below 640 px has its own test.");

  test("Settings opens over the page the person was on, at its own address, and the × returns to that page", async ({ page }) => {
    await openControls(page);
    await page.goto("/controls?q=access");
    await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();

    await railSettings(page).click();
    const dialog = settingsDialog(page);
    await expect(dialog).toBeVisible();
    await expect(page).toHaveURL(/\/settings\/workspace$/);
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    // The page behind is the one the person left, not a new one.
    await expect(pageBehind(page).getByText("Controls", { exact: true }).first()).toBeVisible();

    await dialog.getByRole("navigation", { name: "Settings sections" }).getByRole("link", { name: "Members", exact: true }).click();
    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
    await expect(pageBehind(page).getByText("Controls", { exact: true }).first()).toBeVisible();

    await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page).toHaveURL(/\/controls\?q=access$/);
    await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
    await expect(railSettings(page)).toBeFocused();
  });

  test("Escape and a press on the dimmed area close Settings, and focus goes back to the Settings item", async ({ page }) => {
    await openControls(page);
    await railSettings(page).click();
    const dialog = settingsDialog(page);
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(page).toHaveURL(/\/controls$/);
    await expect(railSettings(page)).toBeFocused();

    await railSettings(page).click();
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    await page.mouse.click(4, 4);
    await expect(dialog).toHaveCount(0);
    await expect(page).toHaveURL(/\/controls$/);
  });

  test("Tab stays inside Settings while it is open", async ({ page }) => {
    await openControls(page);
    await railSettings(page).click();
    const dialog = settingsDialog(page);
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();
    const focusInside = () => dialog.evaluate((node) => node.contains(document.activeElement));
    for (let press = 0; press < 30; press += 1) {
      await page.keyboard.press("Tab");
      expect(await focusInside()).toBe(true);
    }
    for (let press = 0; press < 30; press += 1) {
      await page.keyboard.press("Shift+Tab");
      expect(await focusInside()).toBe(true);
    }
  });

  test("an address loaded directly opens Settings, and closing goes to the workspace's start page", async ({ page }) => {
    await mockOperatorWorkspace(page);
    await page.goto("/settings/members");
    const dialog = settingsDialog(page);
    await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
    await expect(dialog.getByRole("navigation", { name: "Settings sections" }).getByRole("link", { name: "Members", exact: true }))
      .toHaveAttribute("aria-current", "page");

    await dialog.getByRole("searchbox", { name: "Search settings" }).fill("tok");
    const sections = dialog.getByRole("navigation", { name: "Settings sections" }).getByRole("link");
    await expect(sections).toHaveText(["API tokens"]);

    await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page).not.toHaveURL(/\/settings/);
  });
});

test("on a phone Settings is a sheet: the list first, then the section with a back row", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) >= 640, "The sheet applies below 640 px.");
  await openControls(page);
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  await railSettings(page).click();
  const dialog = settingsDialog(page);
  const sections = dialog.getByRole("navigation", { name: "Settings sections" });
  await expect(sections.getByRole("link", { name: "Members", exact: true })).toBeVisible();
  await expect(dialog.getByRole("heading", { level: 1 })).toBeHidden();

  await sections.getByRole("link", { name: "Members", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  await expect(sections).toHaveCount(0);

  await dialog.getByRole("button", { name: "Settings", exact: true }).click();
  await expect(sections.getByRole("link", { name: "Workspace", exact: true })).toBeVisible();
  await expect(dialog.getByRole("heading", { level: 1 })).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/members$/);

  await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page).toHaveURL(/\/controls$/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
