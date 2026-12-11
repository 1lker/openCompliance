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

async function openAppearanceSubmenuByKeyboard(page: Page, trigger: Locator): Promise<Locator> {
  await trigger.focus();
  await page.keyboard.press("Enter");
  const switchRoleRow = page.getByRole("menuitem", { name: "Switch role", exact: true });
  await expect(switchRoleRow).toBeFocused();
  const appearanceRow = page.getByRole("menuitem", { name: "Appearance", exact: true });
  for (let step = 0; step < 6; step += 1) {
    if (await appearanceRow.evaluate((el) => document.activeElement === el)) break;
    await page.keyboard.press("ArrowDown");
  }
  await expect(appearanceRow).toBeFocused();
  await page.keyboard.press("Enter");
  const menu = page.getByRole("menu", { name: "Appearance", exact: true });
  await expect(menu).toBeVisible();
  await expect(menu.getByRole("menuitemradio").first()).toBeFocused();
  await waitForFiniteAnimations(page);
  return menu;
}

async function highlightedItemNames(menu: Locator): Promise<string[]> {
  return menu.locator('[role="menuitem"], [role="menuitemradio"]').evaluateAll((nodes) =>
    nodes
      .filter((node) => {
        const bg = getComputedStyle(node).backgroundColor;
        const match = bg.match(/rgba?\(\s*[\d.]+\s*,\s*[\d.]+\s*,\s*[\d.]+(?:\s*,\s*([\d.]+))?\s*\)/);
        if (!match) return bg !== "transparent" && bg !== "";
        const alpha = match[1] === undefined ? 1 : Number(match[1]);
        return alpha > 0;
      })
      .map((node) => node.textContent?.trim() ?? ""),
  );
}

async function visibleAccentHeaderName(menu: Locator): Promise<string | null> {
  return menu.evaluate((root) => {
    const group = root.querySelector('[role="group"][aria-label="Accent"]');
    const parent = group?.parentElement;
    if (!parent) return null;
    const header = Array.from(parent.children).find((child) => child !== group);
    if (!header) return null;
    const labels = Array.from(header.querySelectorAll("span"))
      .map((node) => node.textContent?.trim() ?? "")
      .filter(Boolean);
    return labels.at(-1) ?? null;
  });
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

      // On compact layouts (< 1024 px), drilled-in Back rows (Appearance and Switch role) must never truncate and must return to the root menu.
      if (isCompact(page)) {
        const expectUntruncatedBackAndReturn = async (submenu: Locator, label: string) => {
          const backRow = submenu.getByRole("menuitem").first();
          await expect(backRow).toBeVisible();
          const truncated = await backRow.evaluate((row) => {
            const candidates = [row, ...row.querySelectorAll<HTMLElement>("span, div")];
            return candidates.some((node) => node.clientWidth > 0 && node.scrollWidth > node.clientWidth + 1);
          });
          expect(truncated, `${label} mobile Back row must not truncate`).toBe(false);

          await backRow.click();
          await expect(page.getByRole("menuitem", { name: "Appearance", exact: true })).toBeVisible();
        };

        await expectUntruncatedBackAndReturn(menu, "Appearance");

        await page.getByRole("menuitem", { name: "Switch role", exact: true }).click();
        const switchRoleMenu = page.getByRole("menu", { name: "Switch role", exact: true });
        await expect(switchRoleMenu).toBeVisible();
        await waitForFiniteAnimations(page);
        await expectUntruncatedBackAndReturn(switchRoleMenu, "Switch role");

        await page.getByRole("menuitem", { name: "Appearance", exact: true }).click();
        await expect(menu).toBeVisible();
        await waitForFiniteAnimations(page);
      }

      // Select the last accent (Amber — previously clipped at every viewport) by pointer and verify it applies.
      await menu.getByRole("menuitemradio", { name: "Amber", exact: true }).click();
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-amber");

      // Re-open with keyboard and select Dark mode and Teal accent using arrow keys + Enter.
      await page.mouse.move(1, 1);
      await openAppearanceSubmenuByKeyboard(page, trigger);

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
      await openAppearanceSubmenuByKeyboard(page, trigger);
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

  test(
    "keeps a single active highlight across pointer hover and keyboard navigation without stale hover or header mismatch",
    { tag: "@webkit" },
    async ({ page }) => {
      await routeExampleWorkspace(page);
      await page.goto("/");
      await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

      const area = await openAccountArea(page);
      const trigger = area.getByRole("button", { name: /Priya Shah/ });
      await expect(trigger).toBeVisible();

      const menu = await openAppearanceSubmenuByKeyboard(page, trigger);
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Light"]);

      // Pointer hover moves the sole focus highlight to Blue without inheriting a keyboard focus ring.
      const blueOption = menu.getByRole("menuitemradio", { name: "Blue", exact: true });
      await blueOption.hover();
      await expect(blueOption).toBeFocused();
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Blue"]);
      expect(await blueOption.evaluate((el) => el.matches(":focus-visible"))).toBe(false);
      expect(await visibleAccentHeaderName(menu)).toBe("Blue");

      // Pressing ArrowDown while the mouse stays parked over Blue moves the sole highlight to Violet (no double highlight).
      await page.keyboard.press("ArrowDown");
      const violetOption = menu.getByRole("menuitemradio", { name: "Violet", exact: true });
      await expect(violetOption).toBeFocused();
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Violet"]);
      expect(await visibleAccentHeaderName(menu)).toBe("Violet");

      // Moving the mouse to a Theme row leaves zero swatches highlighted and resets the header to the checked accent.
      const darkOption = menu.getByRole("menuitemradio", { name: "Dark", exact: true });
      await darkOption.hover();
      await expect(darkOption).toBeFocused();
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Dark"]);
      expect(await visibleAccentHeaderName(menu)).toBe("Monochrome");

      // Hovering Teal then leaving the swatch grid keeps DOM focus, highlight, and header synchronized for Enter.
      const tealOption = menu.getByRole("menuitemradio", { name: "Teal", exact: true });
      await tealOption.hover();
      await expect(tealOption).toBeFocused();
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Teal"]);
      expect(await visibleAccentHeaderName(menu)).toBe("Teal");

      await page.mouse.move(1, 1);
      await expect(tealOption).toBeFocused();
      await expect.poll(() => highlightedItemNames(menu)).toEqual(["Teal"]);
      expect(await visibleAccentHeaderName(menu)).toBe("Teal");

      await page.keyboard.press("Enter");
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-teal");
    },
  );

  test(
    "moves across each accent swatch row with Left and Right Arrow, closes only from the first column or Escape, and picks with Enter and Space",
    { tag: "@matrix" },
    async ({ page }) => {
      await routeExampleWorkspace(page);
      await page.goto("/");
      await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

      const area = await openAccountArea(page);
      const trigger = area.getByRole("button", { name: /Priya Shah/ });
      await expect(trigger).toBeVisible();

      const stepDownTo = async (target: Locator) => {
        for (let step = 0; step < 12; step += 1) {
          if (await target.evaluate((el) => document.activeElement === el)) break;
          await page.keyboard.press("ArrowDown");
        }
        await expect(target).toBeFocused();
      };

      await page.mouse.move(1, 1);
      const menu = await openAppearanceSubmenuByKeyboard(page, trigger);
      const appearanceRow = page.getByRole("menuitem", { name: "Appearance", exact: true });
      const swatch = (name: (typeof expectedAccents)[number]) =>
        menu.getByRole("menuitemradio", { name, exact: true });

      const reopenSubmenuFromAppearance = async () => {
        await page.keyboard.press("Enter");
        await expect(menu).toBeVisible();
        await expect(menu.getByRole("menuitemradio").first()).toBeFocused();
        await waitForFiniteAnimations(page);
      };

      // Row 1: Right Arrow steps across all four swatches and wraps at the row edge,
      // matching the menu's wrap behaviour.
      await stepDownTo(swatch("Monochrome"));
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Blue")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Violet")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Teal")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Monochrome")).toBeFocused();

      // Row 1: Left Arrow from columns 2-4 steps left without closing the submenu;
      // Left Arrow from column 1 closes the submenu and returns focus to Appearance.
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Violet")).toBeFocused();
      await page.keyboard.press("ArrowLeft");
      await expect(swatch("Blue")).toBeFocused();
      await expect(menu).toBeVisible();
      await page.keyboard.press("ArrowLeft");
      await expect(swatch("Monochrome")).toBeFocused();
      await expect(menu).toBeVisible();
      await page.keyboard.press("ArrowLeft");
      await expect(menu).toBeHidden();
      await expect(appearanceRow).toBeFocused();

      // Row 2: Right Arrow steps across all four swatches and wraps at the row edge;
      // Left Arrow steps left from columns 2-4 and closes the submenu from column 1.
      await reopenSubmenuFromAppearance();
      await stepDownTo(swatch("Cyan"));
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Pink")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Orange")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Amber")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Cyan")).toBeFocused();

      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Orange")).toBeFocused();
      await page.keyboard.press("ArrowLeft");
      await expect(swatch("Pink")).toBeFocused();
      await expect(menu).toBeVisible();
      await page.keyboard.press("ArrowLeft");
      await expect(swatch("Cyan")).toBeFocused();
      await expect(menu).toBeVisible();
      await page.keyboard.press("ArrowLeft");
      await expect(menu).toBeHidden();
      await expect(appearanceRow).toBeFocused();

      // Escape still closes the submenu from a swatch outside column 1.
      await reopenSubmenuFromAppearance();
      await stepDownTo(swatch("Monochrome"));
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Blue")).toBeFocused();
      await page.keyboard.press("Escape");
      await expect(menu).toBeHidden();
      await expect(appearanceRow).toBeFocused();

      // Up and Down keep working, and Enter picks the focused colour reached with Right Arrow.
      await reopenSubmenuFromAppearance();
      await stepDownTo(swatch("Monochrome"));
      await page.keyboard.press("ArrowUp");
      await expect(menu.getByRole("menuitemradio", { name: "System", exact: true })).toBeFocused();
      await page.keyboard.press("ArrowDown");
      await expect(swatch("Monochrome")).toBeFocused();
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Violet")).toBeFocused();
      await page.keyboard.press("Enter");
      await expect(menu).toBeHidden();
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-violet");

      // Switch to Dark mode via keyboard, then verify Space picks a row-2 colour navigated with Left/Right Arrow.
      await openAppearanceSubmenuByKeyboard(page, trigger);
      await stepDownTo(menu.getByRole("menuitemradio", { name: "Dark", exact: true }));
      await page.keyboard.press("Enter");
      await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");

      await openAppearanceSubmenuByKeyboard(page, trigger);
      await stepDownTo(swatch("Cyan"));
      await page.keyboard.press("ArrowRight");
      await page.keyboard.press("ArrowRight");
      await expect(swatch("Orange")).toBeFocused();
      await page.keyboard.press("ArrowLeft");
      await expect(swatch("Pink")).toBeFocused();
      await page.keyboard.press("Space");
      await expect(menu).toBeHidden();
      await expect(page.locator("html")).toHaveAttribute("data-astryx-theme", "open-compliance-pink");
    },
  );
});
