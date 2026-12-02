import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const planPath = "**/roadmap.json";
const progressPath = "**/roadmap-live/progress.json";
const roadmapURL = "/?view=roadmap";
const linkedTitle = "Verify exported evidence";
const repository = "1lker/portable-compliance";
const pullRequestURL = `https://github.com/${repository}/pull/42`;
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
        },
      ],
    },
  ],
};

test("shows the roadmap plan when the live feed is unavailable", async ({ page }) => {
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  await page.route(progressPath, (route) => route.fulfill({ status: 404 }));
  await page.goto(roadmapURL);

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

  const horizontalOverflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(horizontalOverflow).toBe(false);
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"])
    .analyze();
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
});

test("refreshes pull request status and completion without reloading the roadmap", async ({ page }) => {
  const now = new Date("2026-11-28T12:00:00Z");
  await page.clock.install({ time: now });
  await page.route(planPath, (route) => route.fulfill({ json: plan }));
  let state = "OPEN";
  let syncedAt = now.toISOString();
  await page.route(progressPath, (route) => route.fulfill({
    json: { syncedAt, pullRequests: { 42: { state, draft: false, url: pullRequestURL, checks: "failing" } } },
  }));
  let documentNavigations = 0;
  page.on("framenavigated", (frame) => {
    if (frame === page.mainFrame()) documentNavigations += 1;
  });
  await page.goto(roadmapURL);

  const linked = page.getByRole("listitem").filter({ hasText: linkedTitle });
  await expect(linked.getByText("In review", { exact: true })).toBeVisible();
  await expect(linked.getByRole("link", { name: "PR #42", exact: true })).toHaveAttribute("href", pullRequestURL);
  await expect(linked.getByText(/Checks failing/)).toBeVisible();
  const completion = page.getByRole("progressbar", { name: "Roadmap completion", exact: true });
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
  await expect(page.getByText("GitHub status is current.", { exact: true })).toBeVisible();

  state = "MERGED";
  syncedAt = new Date(now.getTime() + 45_000).toISOString();
  await page.clock.fastForward(45_000);
  await expect(linked.getByText("Done", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "2 of 3 complete");
  expect(documentNavigations).toBe(1);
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
  await expect(linked.getByText("Done", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "2 of 3 complete");
  const prLink = linked.getByRole("link", { name: "PR #42", exact: true });
  await prLink.focus();
  await expect(prLink).toBeFocused();

  snapshot = { syncedAt: new Date(now.getTime() + refreshInterval).toISOString(), pullRequests: {} };
  await page.clock.fastForward(refreshInterval);
  await expect(page.getByText("GitHub status unavailable. Showing the last successful snapshot.", { exact: true })).toBeVisible();
  await expect(page.getByText(/Last successful GitHub sync/).locator("time")).toHaveAttribute("datetime", mergedAt);
  await expect(linked.getByText("Done", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "2 of 3 complete");
  await expect(prLink).toBeFocused();

  await page.reload();
  await expect(page.getByText("GitHub status unavailable. Showing the roadmap plan.", { exact: true })).toBeVisible();
  await expect(linked.getByText("Planned", { exact: true })).toBeVisible();
  await expect(completion).toHaveAttribute("aria-valuetext", "1 of 3 complete");
});
