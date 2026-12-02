import { expect, test, type Page } from "@playwright/test";

import type { Check, WorkspaceAccess } from "../src/api";

const checksPath = "**/api/checks";
const access = { workspaceId: "transition-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const check = {
  id: "change-approval",
  title: "Fixture change approval",
  description: "Recorded result for an approved change.",
  repository: "example/transition-fixture",
  checkedAt: "2026-10-15T14:20:32Z",
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [],
} satisfies Check;

async function expectNoHorizontalOverflow(page: Page) {
  const dimensions = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(dimensions.content).toBeLessThanOrEqual(dimensions.viewport);
}

test("keeps navigation and protected data hidden during initial session loading", async ({ page }) => {
  let releaseChecks!: () => void;
  const pendingChecks = new Promise<void>((resolve) => { releaseChecks = resolve; });
  await page.route(checksPath, async (route) => {
    await pendingChecks;
    await route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace" })).toHaveText("Loading workspace");
    await expect(page.getByRole("navigation")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Open navigation", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Overview", exact: true })).toHaveCount(0);
    await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
    await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toHaveCount(0);
    await expectNoHorizontalOverflow(page);
  } finally {
    releaseChecks();
  }

  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance", exact: true })).toBeVisible();
  await expect(page.getByLabel("Access code")).toBeVisible();
  await expect(page.getByRole("navigation")).toHaveCount(0);
  await expectNoHorizontalOverflow(page);
});

test("retains the authenticated workspace shell across native navigation links", async ({ page }) => {
  await page.route(checksPath, (route) => route.fulfill({ json: { access, checks: [check] } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/roadmap.json", (route) => route.fulfill({
    json: { milestones: [{
      id: "fixture", title: "Evidence sharing", description: "Share records with a reviewer.",
      items: [{ id: "review", title: "Review an evidence bundle", description: "Verify the received file.", status: "planned" }],
    }] },
  }));
  await page.route("**/roadmap-live/progress.json", (route) => route.fulfill({ status: 404 }));
  await page.goto("/");

  const heading = (name: string) => page.getByRole("heading", { name, exact: true, level: 1 });
  const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  const viewport = page.viewportSize()?.width ?? 1440;
  const compact = viewport < 1024;
  const openNavigation = async () => {
    if (!compact) {
      await expect(sidebar).toBeVisible();
      return sidebar;
    }
    await toggle.press("Enter");
    await expect(drawer).toBeVisible();
    return drawer;
  };

  await expect(heading("Overview")).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent checks", exact: true })
    .getByRole("link", { name: `${check.title} ${check.repository}`, exact: true })).toBeVisible();
  await expectNoHorizontalOverflow(page);
  const timeOrigin = await page.evaluate(() => performance.timeOrigin);
  const originalSidebar = compact ? undefined : await sidebar.elementHandle();
  if (compact) {
    await openNavigation();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await expect(toggle).toBeFocused();
  }

  let active = "Overview";
  for (const [name, path] of [["Evidence", "/?view=evidence"], ["Roadmap", "/?view=roadmap"], ["Overview", "/"]] as const) {
    const navigation = await openNavigation();
    await expect(navigation.getByRole("link", { name: active, exact: true })).toHaveAttribute("aria-current", "page");
    const link = navigation.getByRole("link", { name, exact: true });
    await expect(link).toHaveAttribute("href", path);
    await link.press("Enter");
    await expect(page).toHaveURL(path);
    await expect(heading(name)).toBeVisible();
    expect(await page.evaluate(() => performance.timeOrigin)).toBe(timeOrigin);
    if (compact) await expect(drawer).toBeHidden();
    if (originalSidebar) {
      expect(await sidebar.evaluate((element, original) => element === original, originalSidebar)).toBe(true);
    }
    if (name === "Evidence") await expect(page.getByRole("table", { name: "Checks", exact: true })).toBeVisible();
    if (name === "Roadmap") await expect(page.getByRole("progressbar", { name: "Roadmap completion", exact: true })).toBeVisible();
    await expectNoHorizontalOverflow(page);
    active = name;
  }
});
