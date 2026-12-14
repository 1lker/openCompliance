import { expect, test, type Page } from "@playwright/test";
import type { components } from "../src/generated/schema";
import { evidenceChecks, mockOperatorWorkspace, operator, routeOpenedCheck } from "./support/headerViews";

type MemberRow = components["schemas"]["MemberRow"];

const priya: MemberRow = {
  memberId: operator.memberId, displayName: "Priya Shah", contactEmail: "priya@example.test", role: "operator",
  deactivatedAt: null, identityLinked: false, codeExpiresAt: null, lastSignedInAt: "2026-12-02T09:15:00Z",
  exampleRoster: false,
};
const marcus: MemberRow = { ...priya, memberId: "marcus", displayName: "Marcus Lee", role: "reviewer" };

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

async function openMembers(page: Page) {
  await mockOperatorWorkspace(page);
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", members: [priya, marcus], nextAfter: null },
  }));
  await page.goto("/settings/members");
  await expect(settingsDialog(page).getByRole("table", { name: "Workspace members" })).toBeVisible();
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

  test("an address loaded directly opens Settings over the start page, and closing goes to that page", async ({ page }) => {
    await mockOperatorWorkspace(page);
    await page.goto("/settings/members");
    const dialog = settingsDialog(page);
    await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
    // The member's start page is drawn behind the dialog, not an empty frame.
    await expect(pageBehind(page).locator("h1")).toHaveText("Home");
    await expect(dialog.getByRole("navigation", { name: "Settings sections" }).getByRole("link", { name: "Members", exact: true }))
      .toHaveAttribute("aria-current", "page");

    await dialog.getByRole("searchbox", { name: "Search settings" }).fill("tok");
    const sections = dialog.getByRole("navigation", { name: "Settings sections" }).getByRole("link");
    await expect(sections).toHaveText(["API tokens"]);

    await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
    await expect(dialog).toHaveCount(0);
    await expect(page).not.toHaveURL(/\/settings/);
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  });

  test("a section's record opens inside the pane with a back row, leaving the list and the × uncovered", async ({ page }) => {
    await openMembers(page);
    const dialog = settingsDialog(page);
    await dialog.getByRole("table", { name: "Workspace members" }).getByRole("link", { name: /Marcus Lee/ }).click();
    await expect(page).toHaveURL(/peek=member%3Amarcus/);
    const back = page.getByRole("button", { name: "Back to Members", exact: true });
    await expect(back).toBeVisible();

    const peek = page.getByRole("dialog", { name: /Marcus Lee/ });
    const peekBox = (await peek.boundingBox())!;
    const navBox = (await dialog.getByRole("navigation", { name: "Settings sections" }).boundingBox())!;
    const dialogBox = (await dialog.boundingBox())!;
    const close = dialog.getByRole("button", { name: "Close settings", exact: true });
    const closeBox = (await close.boundingBox())!;
    expect(peekBox.x).toBeGreaterThanOrEqual(navBox.x + navBox.width - 1);
    expect(peekBox.x + peekBox.width).toBeLessThanOrEqual(dialogBox.x + dialogBox.width + 1);
    expect(peekBox.y).toBeGreaterThanOrEqual(closeBox.y + closeBox.height);
    expect(peekBox.y + peekBox.height).toBeLessThanOrEqual(dialogBox.y + dialogBox.height + 1);

    await back.click();
    await expect(back).toHaveCount(0);
    await expect(page).toHaveURL(/\/settings\/members$/);
    await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  });

  test("nothing on the page behind draws over Settings, not even a split view's resize handle", async ({ page }) => {
    await mockOperatorWorkspace(page);
    await routeOpenedCheck(page, evidenceChecks.plain);
    await page.goto(`/evidence?check=${evidenceChecks.plain.id}`);
    await expect(page.getByRole("separator", { name: /^Resize/ })).toBeVisible();

    await railSettings(page).click();
    const dialog = settingsDialog(page);
    await expect(dialog.getByRole("heading", { level: 1, name: "Workspace", exact: true })).toBeVisible();

    // Every point of the dialog inside its rounded corners belongs to the dialog: the page behind never shows
    // through it. One pixel apart across, so a one-pixel line cannot slip between two samples.
    // The page behind is inert, and an inert element is never hit, so it is hit-tested as a live page would be.
    const strays = await dialog.evaluate((element) => {
      const behind = Array.from(document.querySelectorAll("[inert]"));
      for (const node of behind) node.removeAttribute("inert");
      const box = element.getBoundingClientRect();
      const found: string[] = [];
      for (let x = Math.ceil(box.left + 16); x < box.right - 16; x += 1) {
        for (let y = box.top + 16; y < box.bottom - 16; y += 48) {
          const hit = document.elementFromPoint(x, y);
          if (hit && !element.contains(hit)) found.push(`${Math.round(x)},${Math.round(y)} ${hit.getAttribute("role") ?? hit.tagName}`);
        }
      }
      for (const node of behind) node.setAttribute("inert", "");
      return found;
    });
    expect(strays).toEqual([]);
  });

  test("a drawer opened over Settings draws no second scrim", async ({ page }) => {
    await openMembers(page);
    await settingsDialog(page).getByRole("button", { name: "Add member", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Add member" });
    await expect(drawer).toBeVisible();
    const scrim = await drawer.evaluate((element) => getComputedStyle(element, "::backdrop").backgroundColor);
    expect(scrim).toBe("rgba(0, 0, 0, 0)");
  });
});

test("on a phone Settings is a sheet: the list first, then the section with a back row", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) >= 640, "The sheet applies below 640 px.");
  await openControls(page);
  await page.route(/\/api\/members(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, signInMethod: "accessCode", members: [priya, marcus], nextAfter: null },
  }));
  await page.getByRole("button", { name: "More", exact: true }).click();
  await page.getByRole("link", { name: "Settings", exact: true }).last().click();
  const dialog = settingsDialog(page);
  const sections = dialog.getByRole("navigation", { name: "Settings sections" });
  await expect(sections.getByRole("link", { name: "Members", exact: true })).toBeVisible();
  await expect(dialog.getByRole("heading", { level: 1 })).toBeHidden();

  await sections.getByRole("link", { name: "Members", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/members$/);
  await expect(dialog.getByRole("heading", { level: 1, name: "Members", exact: true })).toBeVisible();
  await expect(sections).toHaveCount(0);

  // A member's record pushes in the sheet with one back row, to Members; the sheet's own back row waits behind it.
  const toList = dialog.getByRole("button", { name: "Settings", exact: true });
  await dialog.getByRole("table", { name: "Workspace members" }).getByRole("link", { name: /Marcus Lee/ }).click();
  const toMembers = page.getByRole("button", { name: "Back to Members", exact: true });
  await expect(toMembers).toBeVisible();
  await expect(toList).toHaveCount(0);
  await toMembers.click();
  await expect(toMembers).toHaveCount(0);
  await expect(toList).toBeVisible();

  await toList.click();
  await expect(sections.getByRole("link", { name: "Workspace", exact: true })).toBeVisible();
  await expect(dialog.getByRole("heading", { level: 1 })).toBeHidden();
  await expect(page).toHaveURL(/\/settings\/members$/);

  await dialog.getByRole("button", { name: "Close settings", exact: true }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page).toHaveURL(/\/controls$/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});
