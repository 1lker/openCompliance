import { expect, test, type Page } from "@playwright/test";

import type { WorkspaceAccess } from "../src/api";
import { routeChecks } from "./support/checkRoutes";

const access: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const asOf = "2026-12-03T09:00:00Z";
const coveredThrough = "2026-11-28T09:00:00Z";

type Coverage = {
  state: "not_started" | "current" | "behind";
  coveredThrough: string | null;
  behindSince: string;
  asOf: string;
  incompleteRuns: number;
  lastIncompleteReason: string | null;
};

const behind: Coverage = {
  state: "behind",
  coveredThrough,
  behindSince: coveredThrough,
  asOf,
  incompleteRuns: 5,
  lastIncompleteReason: "source_unavailable",
};

const current: Coverage = {
  state: "current",
  coveredThrough: "2026-12-03T08:00:00Z",
  behindSince: "2026-12-03T08:00:00Z",
  asOf,
  incompleteRuns: 0,
  lastIncompleteReason: null,
};

async function mockWorkspace(page: Page, coverage: () => Coverage | null, enabled: () => boolean = () => true) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/overview", (route) =>
    route.fulfill({
      json: {
        access,
        total: 0,
        passed: 0,
        failed: 0,
        insufficientEvidence: 0,
        repositoryCount: 0,
        latestCheckedAt: null,
        recentChecks: [],
      },
    }),
  );
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [], access } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/connectors/github/coverage", (route) => {
    const lag = coverage();
    return route.fulfill({
      json: {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        configured: true,
        repository: "northwind/payments-api",
        scopeStatus: "recorded",
        lastVerifiedAt: "2026-11-20T09:00:00Z",
        asOf,
        coverage: {
          checkpoint: lag?.coveredThrough ?? null,
          lastWindow: {
            from: "2026-11-28T09:00:00Z",
            until: "2026-11-29T09:00:00Z",
            recordedAt: "2026-11-29T09:00:20Z",
            complete: !lag?.incompleteRuns,
            reason: lag?.incompleteRuns ? "source_unavailable" : null,
            captured: lag?.incompleteRuns ? null : 4,
          },
        },
        cadence: enabled() ? { intervalHours: 24, nextDueAt: "2026-12-04T09:00:00Z" } : null,
        freshness: !enabled() ? "unscheduled" : lag?.state === "behind" ? "stale" : "current",
      },
    });
  });
  await page.route("**/api/connectors/github/schedule*", (route) =>
    route.fulfill({
      json: {
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        configured: true,
        requiresScopeRefresh: false,
        schedule: enabled()
          ? { enabled: true, intervalHours: 24, nextRunAt: "2026-12-04T09:00:00Z" }
          : { enabled: false, intervalHours: 24, nextRunAt: null },
        coverage: enabled() ? coverage() : null,
        runs: [],
        nextBefore: null,
      },
    }),
  );
}

test("shows how far collection is behind, why the last run stopped, and when it is current again", async ({
  page,
}) => {
  let coverage: Coverage | null = behind;
  await mockWorkspace(page, () => coverage);
  await page.goto("/");

  const panel = page.getByRole("region", { name: "GitHub schedule" });
  const indicator = panel.locator('[data-coverage-state="behind"]');
  await expect(indicator).toContainText("Behind");
  await expect(indicator).toContainText("5 days behind");
  await expect(indicator.locator(`time[datetime="${coveredThrough}"]`)).toContainText("28 Nov 2026, 09:00 UTC");
  await expect(panel.getByText("GitHub was unavailable during collection.")).toBeVisible();

  const strip = page.getByRole("list", { name: "Operator workflow path" });
  await expect(strip.getByText("Collection behind", { exact: true })).toBeVisible();
  await expect(strip.getByRole("link", { name: "Review GitHub schedule" })).toHaveAttribute(
    "href",
    "#github-schedule-heading",
  );
  const layout = await page.evaluate(() => ({
    visible: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(layout.content).toBeLessThanOrEqual(layout.visible);

  coverage = current;
  await page.reload();
  await expect(panel.locator('[data-coverage-state="current"]')).toContainText("Current");
  await expect(panel.locator('[data-coverage-state="behind"]')).toHaveCount(0);
  await expect(strip.getByText("Collection behind", { exact: true })).toHaveCount(0);

  coverage = null;
  await page.reload();
  await expect(panel.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(panel.locator("[data-coverage-state]")).toHaveCount(0);
});

test("a disabled schedule shows as unscheduled, not behind", async ({ page }) => {
  // The last run completed a week ago; the operator then disabled the schedule.
  const idle: Coverage = { ...behind, incompleteRuns: 0, lastIncompleteReason: null };
  await mockWorkspace(page, () => idle, () => false);
  await page.goto("/");

  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByText("Disabled", { exact: true })).toBeVisible();
  await expect(panel.locator("[data-coverage-state]")).toHaveCount(0);
  const strip = page.getByRole("list", { name: "Operator workflow path" });
  await expect(strip.getByText("Unscheduled", { exact: true })).toBeVisible();
  await expect(strip.getByRole("link", { name: "Enable collection schedule" })).toHaveAttribute(
    "href",
    "#github-schedule-heading",
  );
  await expect(strip.getByText("Collection behind", { exact: true })).toHaveCount(0);
});
