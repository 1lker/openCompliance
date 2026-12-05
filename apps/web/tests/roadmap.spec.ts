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
  await expect(page.getByRole("link", { name: "Roadmap", exact: true })).toHaveAttribute("aria-current", "page");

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
    for (const name of ["Overview", "Evidence", "Roadmap"]) {
      await page.keyboard.press(focusNext);
      const link = page.getByRole("link", { name, exact: true });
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

test("shows bundled pull request links and stops polling when the live feed returns HTML", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  const relatedURL = `https://github.com/${repository}/pull/44`;
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({
    json: {
      ...plan,
      milestones: plan.milestones.map((milestone) => ({
        ...milestone,
        items: milestone.items.map((item) => item.id === "verification"
          ? { ...item, relatedPullRequests: [42, 44] }
          : item),
      })),
    },
  }));
  let progressRequests = 0;
  await page.route(progressPath, (route) => {
    progressRequests += 1;
    return route.fulfill({
      status: 200,
      contentType: "text/html; charset=utf-8",
      body: "<!doctype html><html><body><div id='root'></div></body></html>",
    });
  });

  await page.goto(roadmapURL);
  await expect(page.getByText("GitHub status unavailable. Showing the roadmap plan.", { exact: true })).toBeVisible();

  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  const pr42 = linked.getByRole("link", { name: "PR #42", exact: true });
  const pr44 = linked.getByRole("link", { name: "PR #44", exact: true });
  await expect(pr42).toHaveAttribute("href", pullRequestURL);
  await expect(pr42).toHaveAttribute("target", "_blank");
  await expect(pr42).toHaveAttribute("rel", "noopener noreferrer");
  await expect(pr44).toHaveAttribute("href", relatedURL);
  await expect(pr44).toHaveAttribute("target", "_blank");
  await expect(pr44).toHaveAttribute("rel", "noopener noreferrer");

  const reviewItem = page.getByRole("listitem").filter({ hasText: "Share findings with a reviewer" });
  const pr43 = reviewItem.getByRole("link", { name: "PR #43", exact: true });
  await expect(pr43).toHaveAttribute("href", secondPullRequestURL);
  await expect(pr43).toHaveAttribute("target", "_blank");
  await expect(pr43).toHaveAttribute("rel", "noopener noreferrer");

  expect(progressRequests).toBe(1);
  await page.clock.fastForward(45_000 * 3);
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, get: () => true });
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
    Object.defineProperty(document, "hidden", { configurable: true, get: () => false });
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.clock.fastForward(45_000);
  expect(progressRequests).toBe(1);
});

test("pauses live polling while the page is hidden and opens live pull request links in a new tab", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  let state: "OPEN" | "MERGED" = "OPEN";
  let syncedAt = now.toISOString();
  let progressRequests = 0;
  await page.route(progressPath, (route) => {
    progressRequests += 1;
    return route.fulfill({
      json: {
        syncedAt,
        pullRequests: {
          42: { state, draft: false, url: pullRequestURL, checks: "passing" },
          43: { state: "MERGED", draft: false, url: secondPullRequestURL, checks: "passing" },
        },
      },
    });
  });

  await page.goto(roadmapURL);
  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  const pr42 = linked.getByRole("link", { name: "PR #42", exact: true });
  await expect(pr42).toHaveAttribute("href", pullRequestURL);
  await expect(pr42).toHaveAttribute("target", "_blank");
  await expect(pr42).toHaveAttribute("rel", "noopener noreferrer");
  await expect(linked.getByText("Open", { exact: true })).toBeVisible();
  expect(progressRequests).toBe(1);

  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, get: () => true });
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "hidden" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await page.clock.fastForward(45_000 * 3);
  expect(progressRequests).toBe(1);

  state = "MERGED";
  syncedAt = new Date(now.getTime() + 45_000 * 3).toISOString();
  await page.evaluate(() => {
    Object.defineProperty(document, "hidden", { configurable: true, get: () => false });
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange"));
  });
  await expect(linked.getByText("Merged", { exact: true })).toBeVisible();
  expect(progressRequests).toBe(2);

  await page.clock.fastForward(45_000);
  await expect.poll(() => progressRequests).toBe(3);
});

test("matches PR link text and inline status metadata to the supporting type size", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  await page.route(progressPath, (route) => route.fulfill({
    json: {
      syncedAt: now.toISOString(),
      pullRequests: {
        42: { state: "OPEN", draft: false, url: pullRequestURL, checks: "passing" },
        43: { state: "MERGED", draft: false, url: secondPullRequestURL, checks: "passing" },
      },
    },
  }));

  await page.goto(roadmapURL);
  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByRole("link", { name: "PR #42", exact: true })).toBeVisible();
  await expect(linked.getByText("Open", { exact: true })).toBeVisible();

  const typography = await linked.evaluate((row) => {
    const probe = document.createElement("span");
    probe.style.fontSize = getComputedStyle(document.documentElement).getPropertyValue("--text-supporting-size").trim();
    document.body.append(probe);
    const supportingPx = Number.parseFloat(getComputedStyle(probe).fontSize);
    probe.remove();

    const textFontSizes = (root: Element | null) => {
      if (!root) return [];
      const found: number[] = [];
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (node.textContent?.trim() && node.parentElement) {
          found.push(Number.parseFloat(getComputedStyle(node.parentElement).fontSize));
        }
      }
      return found;
    };

    const link = row.querySelector("a");
    return {
      supportingPx,
      linkSizes: textFontSizes(link),
      lineSizes: textFontSizes(link?.parentElement ?? null),
    };
  });
  expect(typography.linkSizes.length).toBeGreaterThan(0);
  expect(typography.lineSizes.length).toBeGreaterThan(1);
  expect(typography.linkSizes).toEqual(typography.linkSizes.map(() => typography.supportingPx));
  expect(typography.lineSizes).toEqual(typography.lineSizes.map(() => typography.supportingPx));
});

test("wraps item status under the title on narrow 360 px rows instead of squeezing the description", async ({ page }) => {
  const connectorTitle = "Read-only GitHub connector";
  const connectorDescription = "Collect reviews and dismissals from a scoped GitHub App installation. Verify expiry, missing scopes, pagination, retries, and date-window checkpoints.";
  await page.route(planPath, (route) => route.fulfill({
    json: {
      repository,
      milestones: [
        {
          id: "github-check",
          title: "Sprint 2 · GitHub connector and first check",
          description: "Collect a complete source window and verify independent change approval.",
          items: [
            {
              id: "IAN-20",
              title: connectorTitle,
              description: connectorDescription,
              status: "in_progress",
              pullRequest: 42,
            },
          ],
        },
      ],
    },
  }));
  await page.route(progressPath, (route) => route.fulfill({
    status: 200,
    contentType: "text/html; charset=utf-8",
    body: "<!doctype html><html><body></body></html>",
  }));

  await page.goto(roadmapURL);
  const item = page.getByRole("listitem").filter({ hasText: connectorTitle });
  await expect(item.getByText("In progress", { exact: true })).toBeVisible();

  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    await page.setViewportSize({ width: 360, height: 900 });
  }

  await expect.poll(async () => item.evaluate((row) => {
    const findTextRect = (pattern: RegExp) => {
      const walker = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
      for (let node = walker.nextNode(); node; node = walker.nextNode()) {
        if (pattern.test(node.textContent ?? "") && node.parentElement) {
          return node.parentElement.getBoundingClientRect().toJSON();
        }
      }
      return null;
    };
    const statusMark = row.querySelector(".oc-status-text");
    const rowRect = row.getBoundingClientRect();
    const titleRect = findTextRect(/Read-only GitHub connector/);
    const statusRect = statusMark?.getBoundingClientRect() ?? null;
    const descRect = findTextRect(/Collect reviews and dismissals/);
    if (!titleRect || !statusRect || !descRect) return null;
    return {
      overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      statusBelowTitle: statusRect.top >= titleRect.bottom - 1,
      descBelowStatus: descRect.top >= statusRect.bottom - 1,
      statusAlignedLeft: Math.abs(statusRect.left - titleRect.left) <= 2,
      descUsesFullWidth: descRect.width >= rowRect.width - 16,
    };
  })).toEqual({
    overflow: false,
    statusBelowTitle: true,
    descBelowStatus: true,
    statusAlignedLeft: true,
    descUsesFullWidth: true,
  });
});
