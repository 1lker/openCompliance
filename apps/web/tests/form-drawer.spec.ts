import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { WIDE_DRAWER_MIN_WIDTH_REM } from "../src/ui/overlay/widths";
import { waitForFiniteAnimations } from "./support/animations";
import { person } from "./support/people";

type Policy = components["schemas"]["PolicySummary"];
const operator = { workspaceId: "northwind", memberId: "marcus-lee", role: "operator" } satisfies WorkspaceAccess;
const policy: Policy = {
  id: "49", title: "Deployment access policy", currentRevision: 1, currentState: "in_force", latestPublishedRevision: 1,
  lastPublishedAt: "2026-11-02T09:12:21Z", createdAt: "2026-11-02T08:31:12Z", createdByMemberId: "priya-shah",
  createdBy: person("priya-shah", "Priya Shah"), ownerMemberId: "priya-shah", owner: person("priya-shah", "Priya Shah"),
  reviewIntervalMonths: 12, inForceRevision: 1, effectiveFrom: "2026-11-02", nextReviewOn: "2027-11-02", reviewDue: false, retiredAt: null,
};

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

async function openPolicyDrawer(page: Page) {
  await mockSession(page);
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [policy], nextBefore: null } }));
  await page.goto("/?view=policies");
  const create = page.getByRole("button", { name: "New policy", exact: true });
  await expect(create).toBeEnabled();
  await create.click();
  const drawer = page.getByRole("dialog", { name: "New policy", exact: true });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  return drawer;
}

async function box(locator: Locator) {
  const found = await locator.boundingBox();
  expect(found).not.toBeNull();
  return found!;
}

const fillOf = (button: Locator) => button.evaluate((element) => getComputedStyle(element).backgroundColor);
const TRANSPARENT = "rgba(0, 0, 0, 0)";

// DESIGN.md 1.6: the reason the primary is disabled has its own line above the buttons, so a long one never
// pushes a button onto a second row. The buttons are one end-aligned row: a ghost Cancel, then the primary.
test("a form drawer's footer reads the reason on its own line, then Cancel, then the primary at the end", { tag: "@matrix" }, async ({ page }) => {
  const drawer = await openScopeDrawer(page);
  const reason = drawer.getByRole("status").filter({ hasText: "Choose a scope type." });
  const cancel = drawer.getByRole("button", { name: "Cancel", exact: true });
  const primary = drawer.getByRole("button", { name: "Save scope entry", exact: true });
  await expect(reason).toBeVisible();
  await expect(primary).toBeDisabled();

  const names = await drawer.getByRole("button").evaluateAll((buttons) =>
    buttons.map((button) => button.getAttribute("aria-label") ?? button.textContent?.trim() ?? ""));
  expect(names.slice(-2)).toEqual(["Cancel", "Save scope entry"]);
  expect(await fillOf(cancel)).toBe(TRANSPARENT);
  expect(await fillOf(primary)).not.toBe(TRANSPARENT);

  const [panel, text, back, save] = [await box(drawer), await box(reason), await box(cancel), await box(primary)];
  expect(text.y + text.height).toBeLessThanOrEqual(back.y);
  expect(Math.abs(back.y + back.height / 2 - (save.y + save.height / 2))).toBeLessThanOrEqual(1);
  expect(back.x + back.width).toBeLessThanOrEqual(save.x);
  const inset = text.x - panel.x;
  expect(Math.abs(panel.x + panel.width - (save.x + save.width) - inset)).toBeLessThanOrEqual(1);
});

// DESIGN.md 1.6: `wide` is half the viewport but never narrower than 40rem, so on a tablet a wide form keeps room
// for a record picker's tabs, and it is never narrower than a default drawer. Below the drawer's mobile
// breakpoint every drawer fills the width.
test("a wide form drawer is half the viewport, never narrower than 40rem or a default one", { tag: "@matrix" }, async ({ page }) => {
  const viewport = page.viewportSize()!.width;
  const fixed = await openScopeDrawer(page);
  // The boxes are fractional (400.00003), so the widths are compared in whole pixels.
  const standard = Math.round((await box(fixed)).width);
  await page.unroute(/\/api\/program\/scope(?:\?|$)/);
  const wide = Math.round((await box(await openPolicyDrawer(page))).width);

  expect(wide).toBeGreaterThanOrEqual(standard);
  const mobileBreakpoint = 640;
  if (viewport > mobileBreakpoint) {
    const rem = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize));
    expect(wide).toBe(Math.round(Math.max(viewport / 2, WIDE_DRAWER_MIN_WIDTH_REM * rem)));
  } else {
    expect(wide).toBe(viewport);
  }
});
