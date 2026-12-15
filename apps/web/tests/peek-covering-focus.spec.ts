import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";

const operator: WorkspaceAccess = { workspaceId: "alpha", memberId: "alpha-operator", role: "operator" };
const control: Control = {
  id: "12",
  title: "Approve production releases",
  objective: "Record a review before production changes are released.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: person(operator.memberId, "Oscar Operator"),
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-12",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-01" },
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedAt: "2026-12-02T12:00:00Z",
};

/** Presses `key` once per Tab stop in the peek and two more, and returns whether focus stayed inside after each press. */
async function pressThrough(page: Page, peek: Locator, key: "Tab" | "Shift+Tab"): Promise<boolean[]> {
  const stops = await peek.evaluate((dialog) =>
    dialog.querySelectorAll("a[href], button:not([disabled]), input, select, textarea, [tabindex='0']").length);
  expect(stops, "the peek has Tab stops").toBeGreaterThan(0);
  const inside: boolean[] = [];
  for (let press = 0; press < stops + 2; press += 1) {
    await page.keyboard.press(key);
    inside.push(await peek.evaluate((dialog) => dialog.contains(document.activeElement)));
  }
  return inside;
}

test("Tab stays inside a peek while it covers the list below 1024 px, and closing it returns focus to the row", { tag: "@tablet" }, async ({ page }) => {
  const covering = (page.viewportSize()?.width ?? 1440) < 1024;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));

  await page.goto("/controls");
  const row = page.getByRole("main").getByRole("link", { name: control.title, exact: true });
  await row.focus();
  await page.keyboard.press("Enter");
  const peek = page.getByRole("dialog", { name: control.title, exact: true });
  await expect(peek).toBeVisible();
  await waitForFiniteAnimations(page);
  await expect.poll(() => peek.evaluate((dialog) => dialog.contains(document.activeElement))).toBe(true);

  if (!covering) {
    // Beside the list the peek does not hold focus: Shift+Tab reaches the list.
    expect(await pressThrough(page, peek, "Shift+Tab"), "Shift+Tab leaves the peek from 1024 px up").toContain(false);
    return;
  }

  expect(await pressThrough(page, peek, "Tab"), "Tab stays inside the covering peek").not.toContain(false);
  expect(await pressThrough(page, peek, "Shift+Tab"), "Shift+Tab stays inside the covering peek").not.toContain(false);

  await peek.getByRole("button", { name: "Close", exact: true }).press("Enter");
  await expect(peek).toHaveCount(0);
  await expect(row).toBeFocused();
});

test("a covering peek's own menu takes Tab and arrow keys, and closing it returns focus inside the peek", { tag: "@tablet" }, async ({ page }) => {
  const covering = (page.viewportSize()?.width ?? 1440) < 1024;
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));

  await page.goto("/controls");
  await page.getByRole("main").getByRole("link", { name: control.title, exact: true }).click();
  const peek = page.getByRole("dialog", { name: control.title, exact: true });
  await expect(peek).toBeVisible();
  await waitForFiniteAnimations(page);

  const menuButton = peek.getByRole("button", { name: `Actions for ${control.title}`, exact: true });
  await menuButton.focus();
  await page.keyboard.press("Enter");
  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  const items = menu.getByRole("menuitem");
  await expect(items).toHaveCount(2);

  // The trap that holds a covering peek yields to the peek's own menu: arrow keys move between its items.
  await expect.poll(() => menu.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  await page.keyboard.press("ArrowDown");
  await expect.poll(() => menu.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  await expect(items.nth(1)).toBeFocused();

  // Escape closes only the menu; focus goes back to its button inside the peek, and the peek stays open.
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(peek).toBeVisible();
  await expect(menuButton).toBeFocused();

  // Tab from an open menu closes it and leaves focus inside the peek while the peek covers the list.
  await page.keyboard.press("Enter");
  await expect(menu).toBeVisible();
  // The reopened menu takes focus before Tab is pressed, so Tab acts on the menu and not on its button.
  await expect.poll(() => menu.evaluate((node) => node.contains(document.activeElement))).toBe(true);
  await page.keyboard.press("Tab");
  await expect(menu).toBeHidden();
  await expect(peek).toBeVisible();
  if (covering) {
    await expect.poll(() => peek.evaluate((dialog) => dialog.contains(document.activeElement))).toBe(true);
    expect(await pressThrough(page, peek, "Tab"), "Tab stays inside the covering peek after its menu closed").not.toContain(false);
  }
});
