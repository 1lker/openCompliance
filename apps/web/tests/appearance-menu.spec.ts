import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { waitForFiniteAnimations } from "./support/animations";

type ExampleRoster = components["schemas"]["ExampleRoster"];

const exampleWorkspaceId = "approval-example";
const exampleOperator: WorkspaceAccess = {
  workspaceId: exampleWorkspaceId,
  memberId: "example-operator",
  role: "operator",
};
const exampleRoster: ExampleRoster = {
  workspaceId: exampleWorkspaceId,
  members: [
    { memberId: "example-operator", displayName: "Priya Shah", role: "operator" },
    { memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: "example-tester", displayName: "Lena Fischer", role: "tester" },
    { memberId: "example-participant", displayName: "Marco Alvarez", role: "participant" },
  ],
};

const expectedModes = ["Light", "Dark", "System"] as const;
const expectedAccents = [
  "Monochrome",
  "Blue",
  "Violet",
  "Teal",
  "Cyan",
  "Pink",
  "Orange",
  "Amber",
] as const;

async function routeExampleWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: exampleOperator }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access: exampleOperator,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        tenantCount: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await page.route("**/api/my-work", (route) =>
    route.fulfill({
      json: {
        access: exampleOperator,
        asOf: "2026-12-10T09:15:00Z",
        dueSoonDays: 7,
        groups: Object.fromEntries(
          ["overdue", "dueSoon", "upcoming", "waiting", "noDate"].map((key) => [
            key,
            { total: 0, items: [], nextCursor: null },
          ]),
        ),
      },
    }),
  );
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: exampleRoster }));
}

function isCompact(page: Page): boolean {
  return (page.viewportSize()?.width ?? 1440) < 1024;
}

async function openAccountArea(page: Page): Promise<Locator> {
  if (!isCompact(page)) {
    const rail = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(rail).toBeVisible();
    return rail;
  }
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  if (!(await drawer.isVisible())) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);
  }
  return drawer;
}

async function openAppearanceSubmenu(page: Page): Promise<{ trigger: Locator; menu: Locator }> {
  const area = await openAccountArea(page);
  const trigger = area.getByRole("button", { name: /Priya Shah/ });
  await expect(trigger).toBeVisible();
  await trigger.click();
  const appearanceItem = page.getByRole("menuitem", { name: "Appearance", exact: true });
  await expect(appearanceItem).toBeVisible();
  await appearanceItem.click();
  const menu = page.getByRole("menu", { name: "Appearance", exact: true });
  await expect(menu).toBeVisible();
  await waitForFiniteAnimations(page);
  return { trigger, menu };
}

async function expectEveryAppearanceOptionVisibleAndUnclipped(menu: Locator) {
  const expectedNames = [...expectedModes, ...expectedAccents];
  const radios = menu.getByRole("menuitemradio");
  await expect(radios).toHaveCount(expectedNames.length);

  for (const name of expectedNames) {
    const option = menu.getByRole("menuitemradio", { name, exact: true });
    await expect(option, `${name} radio option visible`).toBeVisible();

    const geometry = await option.evaluate((el) => {
      const rect = el.getBoundingClientRect();
      const inViewport =
        rect.width > 0
        && rect.height > 0
        && rect.left >= -1
        && rect.top >= -1
        && rect.right <= window.innerWidth + 1
        && rect.bottom <= window.innerHeight + 1;

      let clippedBy: string | null = null;
      let ancestor = el.parentElement;
      while (ancestor && ancestor !== document.documentElement) {
        const style = getComputedStyle(ancestor);
        const clipsY = /hidden|clip|auto|scroll/.test(style.overflowY);
        const clipsX = /hidden|clip|auto|scroll/.test(style.overflowX);
        if (clipsX || clipsY) {
          const bounds = ancestor.getBoundingClientRect();
          if (
            (clipsY && (rect.top < bounds.top - 1 || rect.bottom > bounds.bottom + 1))
            || (clipsX && (rect.left < bounds.left - 1 || rect.right > bounds.right + 1))
          ) {
            clippedBy = `${ancestor.tagName.toLowerCase()}[role=${ancestor.getAttribute("role") ?? "none"}]`;
            break;
          }
        }
        if (ancestor.hasAttribute("popover") || ancestor.tagName === "DIALOG") break;
        ancestor = ancestor.parentElement;
      }

      const cx = rect.left + rect.width / 2;
      const cy = rect.top + rect.height / 2;
      const hit = document.elementFromPoint(cx, cy);
      const hitSelf = hit !== null && (el === hit || el.contains(hit));

      return { inViewport, clippedBy, hitSelf };
    });

    expect(geometry, `${name} must sit inside the viewport without clipping`).toEqual({
      inViewport: true,
      clippedBy: null,
      hitSelf: true,
    });
  }
}

test.describe("Account -> Appearance menu (IAN-649)", () => {
  test(
    "shows every mode and all eight accents without clipping, keeps mobile Back untruncated, and applies choices via pointer and keyboard",
    { tag: "@matrix" },
    async ({ page }) => {
      await routeExampleWorkspace(page);
      await page.goto("/");
      await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

      const { trigger, menu } = await openAppearanceSubmenu(page);
      await expectEveryAppearanceOptionVisibleAndUnclipped(menu);

      // Verify zero WCAG 2.2 AA accessibility violations inside the open Appearance menu.
      const menuId = await menu.getAttribute("id");
      expect(menuId).toBeTruthy();
      const a11y = await scanAccessibility(page, (axe) =>
        axe.include(`#${menuId}`).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]),
      );
      expect(a11y.violations.map(({ id }) => id)).toEqual([]);

      // On compact layouts (< 1024 px), the drilled-in Back row must never truncate and must return to the root menu.
      if (isCompact(page)) {
        const backRow = menu.getByRole("menuitem").first();
        await expect(backRow).toBeVisible();
        const truncated = await backRow.evaluate((row) => {
          const candidates = [row, ...row.querySelectorAll<HTMLElement>("span, div")];
          return candidates.some((node) => node.clientWidth > 0 && node.scrollWidth > node.clientWidth + 1);
        });
        expect(truncated, "mobile Back row must not truncate").toBe(false);

        await backRow.click();
        await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
        await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
        await expect(menu).toBeVisible();
        await waitForFiniteAnimations(page);
      }

      // Select the last accent (Amber — previously clipped at every viewport) by pointer and verify it applies.
      await menu.getByRole("menuitemradio", { name: "Amber", exact: true }).click();
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

      // Re-open with keyboard and select Dark mode and Teal accent using arrow keys + Enter.
      await page.mouse.move(1, 1);
      await trigger.focus();
      await page.keyboard.press("Enter");
      const appearanceRow = page.getByRole("menuitem", { name: "Appearance", exact: true });
      for (let step = 0; step < 6; step += 1) {
        if (await appearanceRow.evaluate((el) => document.activeElement === el)) break;
        await page.keyboard.press("ArrowDown");
      }
      await expect(appearanceRow).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(menu).toBeVisible();
      await waitForFiniteAnimations(page);

      // Amber is announced as the checked accent.
      await expect(menu.getByRole("menuitemradio", { name: "Amber", exact: true })).toHaveAttribute(
        "aria-checked",
        "true",
      );

      // Arrow keys reach Dark and apply it.
      const darkItem = menu.getByRole("menuitemradio", { name: "Dark", exact: true });
      for (let step = 0; step < 12; step += 1) {
        if (await darkItem.evaluate((el) => document.activeElement === el)) break;
        await page.keyboard.press("ArrowDown");
      }
      await expect(darkItem).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

      // Re-open in dark mode via keyboard, verify all 11 options remain unclipped, and arrow to Teal.
      await trigger.focus();
      await page.keyboard.press("Enter");
      for (let step = 0; step < 6; step += 1) {
        if (await appearanceRow.evaluate((el) => document.activeElement === el)) break;
        await page.keyboard.press("ArrowDown");
      }
      await page.keyboard.press("Enter");
      await expect(menu).toBeVisible();
      await waitForFiniteAnimations(page);
      await expectEveryAppearanceOptionVisibleAndUnclipped(menu);

      const tealItem = menu.getByRole("menuitemradio", { name: "Teal", exact: true });
      for (let step = 0; step < 12; step += 1) {
        if (await tealItem.evaluate((el) => document.activeElement === el)) break;
        await page.keyboard.press("ArrowDown");
      }
      await expect(tealItem).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-teal");

      // Reload and confirm both choices are remembered.
      await page.reload();
      await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-teal");
    },
  );
});
