import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

type Coverage = components["schemas"]["RecordedConnectionCoverage"];
type Window = components["schemas"]["RecordedCoverageWindow"];
const actor = { workspaceId: "coverage-fixture", memberId: "coverage-operator", role: "operator" } satisfies WorkspaceAccess;
const path = "**/api/connectors/github/coverage";
const verifiedAt = "2026-12-03T08:09:12.123456Z";
const from = "2026-12-03T04:00:00Z";
const horizon = "2026-12-03T05:15:00Z";
const recordedAt = "2026-12-03T05:16:00Z";
const asOf = "2026-12-03T09:00:00Z";
const nextDueAt = "2026-12-03T10:00:00Z";
const completeWindow: Window = { from, until: horizon, recordedAt, complete: true, captured: 0, reason: null };
const recorded: Coverage = {
  workspaceId: actor.workspaceId, memberId: actor.memberId, configured: true, repository: "example/production",
  scopeStatus: "recorded", lastVerifiedAt: verifiedAt, asOf, coverage: { checkpoint: horizon, lastWindow: completeWindow },
  cadence: { intervalHours: 24, nextDueAt }, freshness: "current",
};
const unverified: Coverage = { ...recorded, scopeStatus: "unverified", lastVerifiedAt: null, coverage: null, cadence: null, freshness: "unknown" };
const absent: Coverage = { ...unverified, scopeStatus: "not_configured", configured: false, repository: null };

async function workspace(page: Page, getAccess: () => WorkspaceAccess | undefined = () => actor) {
  // Every read the test does not name is withdrawn, so only the coverage read can fail the page.
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => {
    const access = getAccess();
    return access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { access: getAccess(), total: 0, passed: 0,
    failed: 0, insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null, recentChecks: [] } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({ json: { workspaceId: actor.workspaceId, memberId: actor.memberId,
    configured: true, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({ json: { access: getAccess(),
    scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null } }));
}

function coveragePanel(page: Page) {
  return page.getByRole("region", { name: "Recorded GitHub coverage", exact: true });
}

/** The panel's alert banner, found by its role and the title it carries as a heading. */
function titled(page: Page, panel: Locator, title: string) {
  return panel.getByRole("alert").filter({ has: page.getByRole("heading", { name: title, level: 3, exact: true }) });
}

/** Home's one failure banner: an alert while a part has nothing to show, a status while each failed part keeps its earlier result. */
function pageBanner(page: Page, role: "alert" | "status", title: string) {
  return page.getByRole(role).filter({ hasText: title });
}

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>((resolve) => { release = resolve; });
  return { promise, release };
}

test("shows an exact complete zero or positive count, separate from freshness and scheduling", { tag: "@narrow" }, async ({ page }) => {
  await workspace(page);
  const forbidden: string[] = [];
  page.on("request", (request) => {
    const pathname = new URL(request.url()).pathname;
    if (pathname.startsWith("/api/connectors/github/") && !["/api/connectors/github/coverage", "/api/connectors/github/schedule"].includes(pathname)) {
      forbidden.push(pathname);
    }
  });
  let current = recorded;
  await page.route(path, (route) => {
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { ...current, installationId: "private-installation-id", repositoryId: "private-provider-id" } });
  });
  await page.goto("/");
  const panel = coveragePanel(page);
  await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
  await expect(panel.getByText("Current", { exact: true })).toBeVisible();
  await expect(panel.getByText("Every 24 hours", { exact: true })).toBeVisible();
  await expect(panel).toContainText("example/production");
  for (const time of [verifiedAt, from, horizon, recordedAt, nextDueAt, asOf]) {
    expect(await panel.locator(`time[datetime="${time}"]`).count()).toBeGreaterThan(0);
  }
  await expect(panel.getByText(/private-(installation|provider)-id/)).toHaveCount(0);
  await expect(panel.getByText(/^(Passed|Failed|Insufficient evidence)$/)).toHaveCount(0);
  await expect(panel.getByRole("link", { name: "GitHub connection", exact: true })).toHaveAttribute("href", "/github");
  const schedule = panel.getByRole("link", { name: "GitHub schedule", exact: true });
  await expect(schedule).toHaveAttribute("href", "#github-schedule-heading");
  await schedule.press("Enter");
  await expect(page.getByRole("heading", { name: "GitHub schedule", exact: true })).toBeFocused();
  current = { ...recorded, coverage: { checkpoint: horizon, lastWindow: { ...completeWindow, captured: 1 } } };
  const refresh = panel.getByRole("button", { name: "Refresh recorded coverage", exact: true });
  await refresh.press("Enter");
  await expect(panel.getByText("1 pull request captured", { exact: true })).toBeVisible();
  await expect(refresh).toBeFocused();
  expect(forbidden).toEqual([]);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("keeps the last complete horizon separate from a newer incomplete window", async ({ page }) => {
  await workspace(page);
  const until = "2026-12-03T08:00:00Z";
  const partial = { ...completeWindow, from: horizon, until, recordedAt: "2026-12-03T08:01:00Z", complete: false, captured: null,
    reason: "source_rate_limited" };
  let result: Coverage = { ...recorded, freshness: "stale", coverage: { checkpoint: horizon, lastWindow: partial },
    cadence: { intervalHours: 1, nextDueAt } };
  await page.route(path, (route) => route.fulfill({ json: result }));
  await page.goto("/");
  const panel = coveragePanel(page);
  await expect(panel.getByText("Incomplete", { exact: true })).toBeVisible();
  await expect(panel.getByText("Stale", { exact: true })).toBeVisible();
  await expect(panel.getByText("Every 1 hour", { exact: true })).toBeVisible();
  await expect(panel).toContainText("GitHub rate limited the request.");
  await expect(panel.locator(`time[datetime="${until}"]`)).toHaveCount(1);
  await expect(panel.locator(`time[datetime="${horizon}"]`)).toHaveCount(2);
  await expect(panel.getByText(/pull requests? captured/)).toHaveCount(0);
  result = { ...result, coverage: { checkpoint: horizon, lastWindow: { ...partial, reason: "private-provider-error-text" } } };
  await panel.getByRole("button", { name: "Refresh recorded coverage", exact: true }).press("Enter");
  await expect(panel).toContainText("The collector did not record a recognized reason.");
  await expect(panel.getByText("private-provider-error-text", { exact: true })).toHaveCount(0);
});

test("leaves out a connection that is not set up and distinguishes unverified from verified with no collection", async ({ page }) => {
  await workspace(page);
  let result = absent;
  await page.route(path, (route) => route.fulfill({ json: result }));
  const absentRead = page.waitForResponse(path);
  await page.goto("/");
  await absentRead;
  await expect(page.getByRole("heading", { name: "Home", level: 1, exact: true })).toBeVisible();
  const panel = coveragePanel(page);
  await expect(panel).toHaveCount(0);
  await expect(page.getByText("Not configured", { exact: true })).toHaveCount(0);
  result = unverified;
  await page.reload();
  const refresh = panel.getByRole("button", { name: "Refresh recorded coverage", exact: true });
  await expect(panel.getByText("Unverified", { exact: true })).toBeVisible();
  await expect(panel).toContainText("No verification recorded.");
  await expect(panel.getByText("Latest collection window", { exact: true })).toHaveCount(0);
  result = { ...recorded, coverage: { checkpoint: null, lastWindow: null }, freshness: "unknown", cadence: null };
  await refresh.press("Enter");
  await expect(panel).toContainText("No collection window recorded.");
  await expect(panel).toContainText("No complete horizon recorded.");
  await expect(panel.getByText("Unknown", { exact: true })).toBeVisible();
  await expect(panel).toContainText("No enabled schedule for this scope.");
  await expect(panel.getByText("Next scheduled delivery", { exact: true })).toHaveCount(0);
});

test("keeps recorded coverage during a manual refresh and ignores a superseded response", async ({ page }) => {
  await workspace(page);
  const held = deferred();
  const settled = deferred();
  let reads = 0;
  await page.route(path, async (route) => {
    if (++reads === 1) return route.fulfill({ json: recorded });
    if (reads > 2) return route.fulfill({ json: { ...unverified, repository: "example/replacement" } });
    await held.promise;
    try {
      await route.fulfill({ json: { ...recorded, memberId: "old-operator" } });
    } catch {
      // The focus refresh replaced the previous request.
    } finally {
      settled.release();
    }
  });
  await page.goto("/");
  const panel = coveragePanel(page);
  await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
  const read = page.waitForRequest(path);
  try {
    await panel.getByRole("button", { name: "Refresh recorded coverage", exact: true }).press("Enter");
    await read;
    await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await expect(panel.getByText("example/replacement", { exact: true })).toBeVisible();
  } finally {
    held.release();
    await settled.promise;
  }
  await expect(panel.getByText("Unverified", { exact: true })).toBeVisible();
  await expect(panel.getByText("example/production", { exact: true })).toHaveCount(0);
});

test("retries a transport error and rejects a current successful response for another operator", async ({ page }) => {
  await workspace(page);
  let reads = 0;
  await page.route(path, (route) => {
    if (++reads === 1) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: reads === 2 ? recorded : { ...recorded, memberId: "different-operator", repository: "example/private" } });
  });
  await page.goto("/");
  const panel = coveragePanel(page);
  await expect(pageBanner(page, "alert", "Could not load the recorded GitHub coverage")).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).press("Enter");
  await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
  await panel.getByRole("button", { name: "Refresh recorded coverage", exact: true }).press("Enter");
  await expect(titled(page, panel, "Recorded GitHub coverage unavailable")).toBeVisible();
  await expect(panel.getByText("example/production", { exact: true })).toHaveCount(0);
  await expect(panel.getByText("example/private", { exact: true })).toHaveCount(0);
});

test("reports a load failure in Home's one banner with Retry, says Not available in the section and keeps Refresh in its header", async ({ page }) => {
  await workspace(page);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    if (reads === 1) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: recorded });
  });
  await page.goto("/");
  const panel = coveragePanel(page);
  const banner = pageBanner(page, "alert", "Could not load the recorded GitHub coverage");
  await expect(banner).toHaveCount(1);
  await expect(page.getByRole("alert").filter({ hasText: /Could not/ })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  await expect(panel.getByRole("alert")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await expect(panel.getByText("Not available", { exact: true })).toBeVisible();
  await expect(panel.locator(".oc-region-header").getByRole("button", { name: "Refresh recorded coverage", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: /Could not/ })).toHaveCount(0);
  expect(reads).toBe(2);
});

test("keeps the verified readout and keyboard focus during a routine refresh", async ({ page }) => {
  await workspace(page);
  const held = deferred();
  let reads = 0;
  await page.route(path, async (route) => {
    if (++reads === 1) return route.fulfill({ json: recorded });
    await held.promise;
    return route.fulfill({ json: { ...recorded, coverage: { checkpoint: horizon, lastWindow: { ...completeWindow, captured: 1 } } } });
  });
  await page.goto("/");
  const panel = coveragePanel(page);
  const refresh = panel.getByRole("button", { name: "Refresh recorded coverage", exact: true });
  await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
  await refresh.focus();
  const read = page.waitForRequest(path);
  try {
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await read;
    await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
    await expect(panel.getByRole("status").filter({ hasText: "Loading recorded GitHub coverage" })).toHaveCount(0);
    await expect(refresh).toBeFocused();
  } finally {
    held.release();
  }
  await expect(panel.getByText("1 pull request captured", { exact: true })).toBeVisible();
  await expect(refresh).toBeFocused();
});

test("a reviewer or demo operator does not fetch recorded source coverage", async ({ page }) => {
  let access: WorkspaceAccess = { ...actor, role: "reviewer" };
  await workspace(page, () => access);
  let reads = 0;
  await page.route(path, (route) => { reads += 1; return route.abort(); });
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access,
      asOf: "2026-12-03T09:00:00Z",
      dueSoonDays: 7,
      asked: ["engagement"],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expect(page.getByRole("heading", { name: "My work", level: 1 })).toBeVisible();
  await expect(coveragePanel(page)).toHaveCount(0);
  access = { ...actor, workspaceId: "demo" };
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Home", level: 1 })).toBeVisible();
  await expect(coveragePanel(page)).toHaveCount(0);
  expect(reads).toBe(0);
});

test("shows a first-load skeleton, keeps the facts strip to at most five items, and separates the collection window section", async ({ page }) => {
  await workspace(page);
  const firstLoad = deferred();
  await page.route(path, async (route) => {
    await firstLoad.promise;
    return route.fulfill({ json: recorded });
  });

  await page.goto("/");
  const panel = coveragePanel(page);
  try {
    await expect(panel.locator('[aria-busy="true"]')).toBeVisible();
    await expect(panel.locator('[aria-busy="true"] [aria-hidden="true"]').first()).toBeVisible();
    await expect(panel.getByRole("status").filter({ hasText: /loading/i })).toHaveCount(1);
    await expect(panel.getByRole("progressbar")).toHaveCount(0);
  } finally {
    firstLoad.release();
  }

  await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
  await expect(panel.locator('[aria-busy="true"]')).toHaveCount(0);

  const stripTerms = panel.locator("dl").first().locator("dt");
  const termCount = await stripTerms.count();
  expect(termCount).toBeGreaterThan(0);
  expect(termCount).toBeLessThanOrEqual(5);

  const windowSection = panel.getByRole("region", { name: "Latest collection window", exact: true });
  await expect(windowSection.getByRole("heading", { level: 3, name: "Latest collection window", exact: true })).toBeVisible();
  await expect(windowSection.getByText("0 pull requests captured", { exact: true })).toBeVisible();
  await expect(windowSection.locator(`time[datetime="${horizon}"]`)).toHaveCount(2);
});

test("keeps the last good coverage and its loaded time when a manual refresh fails, and Retry recovers", async ({ page }) => {
  await workspace(page);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    if (reads === 1) return route.fulfill({ json: recorded });
    if (reads === 2) return route.fulfill({ status: 503, json: { error: "access_unavailable" } });
    return route.fulfill({ json: { ...recorded, coverage: { checkpoint: horizon, lastWindow: { ...completeWindow, captured: 2 } } } });
  });

  await page.goto("/");
  const panel = coveragePanel(page);
  const refresh = panel.getByRole("button", { name: "Refresh recorded coverage", exact: true });
  await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();

  await refresh.click();
  const banner = pageBanner(page, "status", "The recorded GitHub coverage could not be refreshed");
  await expect(banner).toHaveCount(1);
  await expect(page.getByRole("alert").filter({ hasText: /Could not/ })).toHaveCount(0);
  await expect(panel.getByRole("alert")).toHaveCount(0);
  const loadedTime = panel.locator(".oc-region-title-row").first().locator("time[datetime]").last();
  const loadedDatetime = await loadedTime.getAttribute("datetime");
  expect(loadedDatetime).toBeTruthy();
  expect(loadedDatetime).not.toBe(asOf);
  expect(Number.isFinite(Date.parse(loadedDatetime!))).toBe(true);
  await expect(panel.locator(".oc-region-title-row").first()).toContainText(/Loaded .*20\d\d/);
  await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
  await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
  await expect(panel.getByText("Current", { exact: true })).toBeVisible();

  const retry = page.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await retry.click();
  await expect(panel.getByText("2 pull requests captured", { exact: true })).toBeVisible();
  await expect(banner).toHaveCount(0);
  expect(reads).toBe(3);
});

test("disables Refresh recorded coverage during the first-load skeleton, then enables it and keeps coverage visible on manual refresh", async ({ page }) => {
  await workspace(page);
  const firstLoad = deferred();
  const refreshLoad = deferred();
  let reads = 0;
  await page.route(path, async (route) => {
    reads += 1;
    if (reads === 1) {
      await firstLoad.promise;
      return route.fulfill({ json: recorded });
    }
    await refreshLoad.promise;
    return route.fulfill({
      json: { ...recorded, coverage: { checkpoint: horizon, lastWindow: { ...completeWindow, captured: 3 } } },
    });
  });

  await page.goto("/");
  const panel = coveragePanel(page);
  const refresh = panel.getByRole("button", { name: "Refresh recorded coverage", exact: true });
  try {
    await expect(panel.locator('[aria-busy="true"]')).toBeVisible();
    await expect(panel.getByRole("status").filter({ hasText: "Loading recorded GitHub coverage" })).toHaveCount(1);
    await expect(refresh).toBeDisabled();
  } finally {
    firstLoad.release();
  }

  await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
  await expect(refresh).toBeEnabled();

  const secondRead = page.waitForRequest(path);
  try {
    await refresh.click();
    await secondRead;
    await expect(refresh).toBeDisabled();
    await expect(panel.getByText("example/production", { exact: true })).toBeVisible();
    await expect(panel.getByText("0 pull requests captured", { exact: true })).toBeVisible();
    await expect(panel.getByRole("status").filter({ hasText: "Loading recorded GitHub coverage" })).toHaveCount(0);
  } finally {
    refreshLoad.release();
  }

  await expect(panel.getByText("3 pull requests captured", { exact: true })).toBeVisible();
  await expect(refresh).toBeEnabled();
  expect(reads).toBe(2);
});
