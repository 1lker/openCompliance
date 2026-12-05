import { expect, test } from "@playwright/test";
import { scanAccessibility } from "./support/accessibility";

const planPath = "**/roadmap.json";
const progressPath = "**/roadmap-live/progress.json";
const roadmapURL = "/roadmap";
const linkedTitle = "Verify exported evidence";
const repository = "1lker/openCompliance";
const pullRequestURL = `https://github.com/${repository}/pull/42`;
const secondPullRequestURL = `https://github.com/${repository}/pull/43`;
const plan = {
  repository,
  milestones: [
    {
      id: "portable",
      title: "Portable evidence",
      description: "Collect and verify an evidence package.",
      items: [
        {
          id: "foundation",
          title: "Start the self-hosted preview",
          description: "Boot a clean installation.",
          status: "done",
        },
        {
          id: "verification",
          title: linkedTitle,
          description: "Reproduce a control result without network access.",
          status: "planned",
          pullRequest: 42,
        },
        {
          id: "review",
          title: "Share findings with a reviewer",
          description: "Transfer the evidence for independent review.",
          status: "in_progress",
          pullRequest: 43,
        },
      ],
    },
  ],
};

test("shows the roadmap plan when the live feed is unavailable", async ({ page, browserName }) => {
  const resizeText = page.viewportSize()?.width === 360;
  if (resizeText) await page.setViewportSize({ width: 320, height: 800 });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  await page.route(progressPath, (route) => route.fulfill({ status: 404 }));
  await page.goto(roadmapURL);
  if (resizeText) {
    await page.addStyleTag({ content: "html { font-size: 200% !important; }" });
    await expect(page.locator("html")).toHaveCSS("font-size", "32px");
  }

  await expect(page.getByRole("heading", { name: "Roadmap", exact: true })).toBeVisible();
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  if (!compact) {
    await expect(page.getByRole("link", { name: "Roadmap", exact: true })).toHaveAttribute("aria-current", "page");
  } else if (!resizeText) {
    await toggle.click();
    await expect(drawer.getByRole("link", { name: "Roadmap", exact: true })).toHaveAttribute("aria-current", "page");
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
  }

  const completion = page.getByRole("progressbar", { name: "Roadmap completion", exact: true });
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  await expect(page.getByText("GitHub status unavailable. Showing the roadmap plan.", { exact: true })).toBeVisible();

  const milestone = page.getByRole("region", { name: "Portable evidence", exact: true });
  await expect(milestone.getByText("1 of 3 complete", { exact: true })).toBeVisible();
  await expect(milestone.getByRole("listitem")).toHaveCount(3);
  const linked = milestone.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();

  if (resizeText) {
    const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
    await page.keyboard.press(focusNext);
    await expect(page.getByRole("link", { name: "Skip to content", exact: true })).toBeFocused();
    await toggle.focus();
    await page.keyboard.press("Enter");
    await expect(drawer).toBeVisible();
    // The drawer slides in; outlines are measured where it comes to rest.
    await expect.poll(() => drawer.evaluate((node) =>
      node.getAnimations({ subtree: true }).filter((animation) => animation.playState === "running").length)).toBe(0);
    await expect(drawer.getByRole("link", { name: "Roadmap", exact: true })).toHaveAttribute("aria-current", "page");
    const overview = drawer.getByRole("link", { name: "Overview", exact: true });
    const stops = await drawer.locator("a[href], button").count();
    for (let step = 0; step < stops && !(await overview.evaluate((element) => element === document.activeElement)); step += 1) {
      await page.keyboard.press(focusNext);
    }
    for (const [index, name] of ["Overview", "Evidence", "Roadmap"].entries()) {
      if (index > 0) await page.keyboard.press(focusNext);
      const link = drawer.getByRole("link", { name, exact: true });
      await expect(link).toBeFocused();
      const outlineFits = await link.evaluate((element) => {
        const style = getComputedStyle(element);
        const width = parseFloat(style.outlineWidth);
        if (style.outlineStyle === "none" || width < 2) return false;
        const margin = Math.max(0, width + parseFloat(style.outlineOffset));
        const { top, right, bottom, left } = element.getBoundingClientRect();
        const { clientWidth, clientHeight } = document.documentElement;
        if (left < margin || right + margin > clientWidth || top < margin || bottom + margin > clientHeight) return false;
        for (let parent = element.parentElement; parent; parent = parent.parentElement) {
          const { overflowX, overflowY } = getComputedStyle(parent);
          const bounds = parent.getBoundingClientRect();
          if (overflowX !== "visible" && (left - margin < bounds.left || right + margin > bounds.right)) return false;
          if (overflowY !== "visible" && (top - margin < bounds.top || bottom + margin > bounds.bottom)) return false;
        }
        return true;
      });
      expect(outlineFits, `${name} focus outline fits at 320 px with 200% text`).toBe(true);
    }
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
  }

  const horizontalOverflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(horizontalOverflow).toBe(false);
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
});

test("refreshes GitHub coverage without counting a merge as roadmap completion", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  let state = "OPEN";
  let syncedAt = now.toISOString();
  await page.route(progressPath, (route) => route.fulfill({
    json: {
      syncedAt,
      pullRequests: {
        42: { state, draft: false, url: pullRequestURL, checks: "failing" },
        ...(state === "MERGED" && {
          43: { state: "OPEN", draft: true, url: secondPullRequestURL, checks: "pending" },
        }),
      },
    },
  }));
  let documentNavigations = 0;
  page.on("load", () => {
    documentNavigations += 1;
  });
  await page.goto(roadmapURL);

  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(linked.getByText("Open", { exact: true })).toBeVisible();
  await expect(linked.getByRole("link", { name: "PR #42", exact: true })).toHaveAttribute("href", pullRequestURL);
  await expect(linked.getByText(/Checks failing/)).toBeVisible();
  const completion = page.getByRole("progressbar", { name: "Roadmap completion", exact: true });
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  await expect(page.getByText("GitHub status covers 1 of 2 tracked pull requests.", { exact: true })).toBeVisible();
  await expect(page.getByText("GitHub status is current.", { exact: true })).toHaveCount(0);
  await expect(page.getByText("Last successful GitHub sync 28 Nov 2026, 12:00 UTC", { exact: true })).toBeVisible();

  state = "MERGED";
  syncedAt = new Date(now.getTime() + 45_000).toISOString();
  await page.clock.fastForward(45_000);
  await expect(linked.getByText("Merged", { exact: true })).toBeVisible();
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  await expect(page.getByRole("link", { name: "PR #43", exact: true })).toHaveAttribute("href", secondPullRequestURL);
  await expect(page.getByText("GitHub status is current.", { exact: true })).toBeVisible();
  expect(documentNavigations).toBe(1);
});

test("shows related drafts on one roadmap item without counting the item twice", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  const relatedURL = `https://github.com/${repository}/pull/44`;
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: {
    ...plan,
    milestones: plan.milestones.map((milestone) => ({
      ...milestone,
      items: milestone.items.map((item) => item.id === "verification"
        ? { ...item, relatedPullRequests: [42, 44, 44] }
        : item),
    })),
  } }));
  await page.route(progressPath, (route) => route.fulfill({ json: {
    syncedAt: now.toISOString(),
    pullRequests: {
      42: { state: "OPEN", draft: true, url: pullRequestURL, checks: "passing" },
      43: { state: "OPEN", draft: false, url: secondPullRequestURL, checks: "none" },
      44: { state: "OPEN", draft: true, url: relatedURL, checks: "pending" },
    },
  } }));
  await page.goto(roadmapURL);
  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByRole("link", { name: "PR #42", exact: true })).toHaveAttribute("href", pullRequestURL);
  await expect(linked.getByRole("link", { name: "PR #44", exact: true })).toHaveAttribute("href", relatedURL);
  await expect(linked.getByRole("link")).toHaveCount(2);
  await expect(page.getByText("GitHub status is current.", { exact: true })).toBeVisible();
  await expect(page.getByRole("progressbar", { name: "Roadmap completion", exact: true }))
    .toHaveAttribute("aria-valuetext", "1 of 3 complete");
});

test("retains the last usable snapshot and focused link when the feed becomes empty", async ({ page }) => {
  const refreshInterval = 45_000;
  const now = new Date("2026-11-28T12:00:00Z");
  const mergedAt = now.toISOString();
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  const merged = { 42: { state: "MERGED", draft: false, url: pullRequestURL, checks: "passing" } };
  let snapshot: { syncedAt: string; pullRequests: Partial<typeof merged> } = { syncedAt: mergedAt, pullRequests: merged };
  await page.route(progressPath, (route) => route.fulfill({ json: snapshot }));
  await page.goto(roadmapURL);

  const completion = page.getByRole("progressbar", { name: "Roadmap completion", exact: true });
  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByText("Merged", { exact: true })).toBeVisible();
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  const prLink = linked.getByRole("link", { name: "PR #42", exact: true });
  await prLink.focus();
  await expect(prLink).toBeFocused();

  snapshot = { syncedAt: new Date(now.getTime() + refreshInterval).toISOString(), pullRequests: {} };
  await page.clock.fastForward(refreshInterval);
  await expect(page.getByText("GitHub status unavailable. Showing the last successful snapshot.", { exact: true })).toBeVisible();
  await expect(page.getByText(/Last successful GitHub sync/).locator("time")).toHaveAttribute("datetime", mergedAt);
  await expect(linked.getByText("Merged", { exact: true })).toBeVisible();
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  await expect(prLink).toBeFocused();

  await page.reload();
  await expect(page.getByText("GitHub status unavailable. Showing the roadmap plan.", { exact: true })).toBeVisible();
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
});
