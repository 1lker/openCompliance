import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { resolvePinnedSettingsItem, resolveWorkflowNavGroups } from "../src/workspace-nav";
import { mockOperatorWorkspace, operator } from "./support/headerViews";
import { mockReadiness } from "./support/readiness";
import { doubleTextSize, splitWords } from "./support/textZoom";
import { followRailLink, railLink, readRailLinks, readRailPages, type RailPageLink } from "./support/workspaceNavigation";

const tester: WorkspaceAccess = {
  workspaceId: operator.workspaceId,
  memberId: "lena-novak",
  role: "tester",
};

/** Page links in label order, so two lists of the same pages compare equal whatever order each reads them in. */
function byLabel(links: readonly RailPageLink[]): RailPageLink[] {
  return [...links].sort((a, b) => a.label.localeCompare(b.label));
}

function tabBar(page: Page) {
  return page.getByRole("navigation", { name: "Primary navigation", exact: true });
}

function railItems(access: WorkspaceAccess, view: "overview" | "my-work") {
  const items = resolveWorkflowNavGroups(access, view, { privacyActive: false, hasPrivacyRecords: false })
    .flatMap((group) => group.items);
  const settings = resolvePinnedSettingsItem(access, view);
  return settings ? [...items, settings] : items;
}

/** How far the end of the page content sits above the bar once the page is scrolled to its end. */
async function clearanceAboveBar(page: Page): Promise<number> {
  return page.evaluate(() => {
    const main = document.querySelector<HTMLElement>('[role="main"]');
    const bar = document.querySelector<HTMLElement>('nav[aria-label="Primary navigation"]');
    if (!main || !bar) return Number.NaN;
    main.scrollTop = main.scrollHeight;
    const bottoms = [...main.querySelectorAll<HTMLElement>("*")]
      .map((element) => element.getBoundingClientRect())
      .filter((rect) => rect.height > 0 && rect.width > 0)
      .map((rect) => rect.bottom);
    return bar.getBoundingClientRect().top - Math.max(...bottoms);
  });
}

test(
  "below 640 px the bottom bar keeps Inbox, Home and My work one tap away and More opens every rail destination in a sheet",
  { tag: "@matrix" },
  async ({ page, browserName }) => {
    await mockOperatorWorkspace(page);
    await mockReadiness(page, operator);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

    const width = page.viewportSize()?.width ?? 1440;
    if (width >= 640) {
      await expect(tabBar(page)).toHaveCount(0);
      if (width < 1024) {
        await expect(page.getByRole("button", { name: "Open navigation", exact: true })).toBeVisible();
      } else {
        await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toBeVisible();
      }
      return;
    }

    await expect(page.getByRole("button", { name: "Open navigation", exact: true })).toHaveCount(0);
    const bar = tabBar(page);
    await expect(bar.getByRole("link")).toHaveText(["Inbox", "Home", "My work"]);
    await expect(bar.getByRole("link", { name: "Home", exact: true })).toHaveAttribute("aria-current", "page");
    const more = bar.getByRole("button", { name: "More", exact: true });
    await expect(more).toHaveAttribute("aria-expanded", "false");

    // The bar never covers the end of the page.
    expect(await clearanceAboveBar(page)).toBeGreaterThanOrEqual(-1);

    await more.click();
    const sheet = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(sheet).toBeVisible();
    await expect(more).toHaveAttribute("aria-expanded", "true");

    // The sheet lists one section's pages at a time under the section tabs; across the tabs it offers every rail page.
    const expected = railItems(operator, "overview");
    expect(byLabel(await readRailLinks(sheet))).toEqual(byLabel(expected.map(({ label, href }) => ({ label, href }))));
    for (const item of expected) {
      const link = await railLink(sheet, item.label);
      await expect(link).toHaveAttribute("href", item.href);
      await link.scrollIntoViewIfNeeded();
      await link.click({ trial: true });
    }
    await expect(await railLink(sheet, "Home")).toHaveAttribute("aria-current", "page");
    await expect(sheet.locator(".workspace-rail-dock").getByRole("button").first()).toBeVisible();

    if (browserName === "chromium") {
      // Keyboard focus moves through every control of the sheet and never leaves it while it is open.
      for (let press = 0; press <= expected.length; press += 1) {
        await page.keyboard.press("Tab");
        expect(await sheet.evaluate((element) => element.contains(document.activeElement))).toBe(true);
      }
    }

    await page.keyboard.press("Escape");
    await expect(sheet).toBeHidden();
    await expect(more).toBeFocused();
    await expect(more).toHaveAttribute("aria-expanded", "false");

    await more.click();
    await expect(sheet).toBeVisible();
    await followRailLink(sheet, "Controls");
    await expect(page).toHaveURL(/\/controls$/);
    await expect(sheet).toBeHidden();
    await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();

    await bar.getByRole("link", { name: "My work", exact: true }).click();
    await expect(page).toHaveURL(/\/my-work$/);
    await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
    await expect(bar.getByRole("link", { name: "My work", exact: true })).toHaveAttribute("aria-current", "page");
  },
);

test("below 640 px the bar holds only the places the member's rail holds", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "The bottom bar exists only below 640 px.");
  await mockOperatorWorkspace(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: tester }));
  await page.route("**/api/my-work*", (route) =>
    route.fulfill({
      json: {
        access: tester,
        asOf: "2026-12-03T09:00:00Z",
        dueSoonDays: 7,
        asked: [],
        groups: {
          overdue: { total: 0, items: [], nextCursor: null },
          dueSoon: { total: 0, items: [], nextCursor: null },
          upcoming: { total: 0, items: [], nextCursor: null },
          waiting: { total: 0, items: [], nextCursor: null },
          noDate: { total: 0, items: [], nextCursor: null },
        },
      },
    }),
  );

  await page.goto("/my-work");
  await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
  const bar = tabBar(page);
  await expect(bar.getByRole("link")).toHaveText(["Inbox", "My work"]);
  await bar.getByRole("button", { name: "More", exact: true }).click();
  const sheet = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(sheet).toBeVisible();
  const pages = await readRailPages(sheet);
  expect([...pages].sort()).toEqual(railItems(tester, "my-work").map((item) => item.label).sort());
  await expect(sheet.getByRole("link", { name: "Settings", exact: true })).toHaveCount(1);
  // The list above comes from the same rule the sheet uses, so name one operator-only place outright.
  expect(pages).not.toContain("Controls");
});

test("with text at 200%, the bottom bar keeps each word whole and inside its item", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "The bottom bar is a phone layout");
  await mockOperatorWorkspace(page);
  await mockReadiness(page, operator);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
  await doubleTextSize(page);

  const bar = tabBar(page);
  await expect(bar.getByRole("link")).toHaveText(["Inbox", "Home", "My work"]);
  // Nothing an item draws reaches past its own box, so no word sits on top of an icon or a neighbour.
  await expect.poll(() => bar.locator("a, button").evaluateAll((items) => items
    .filter((item) => {
      const box = item.getBoundingClientRect();
      return [...item.querySelectorAll("*")].some((part) => {
        const rect = part.getBoundingClientRect();
        return rect.width > 0 && (rect.left < box.left - 1 || rect.right > box.right + 1 || rect.top < box.top - 1 || rect.bottom > box.bottom + 1);
      });
    })
    .map((item) => item.textContent ?? ""))).toEqual([]);
  await expect.poll(() => splitWords(bar)).toEqual([]);
});
