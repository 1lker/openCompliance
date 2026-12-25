import type { Page } from "@playwright/test";

type Scope = { workspaceId: string; memberId: string };

/**
 * A schedule, emergency changes and a recorded coverage that say nothing is set up, so the regions that sit on the GitHub page read
 * fine and show nothing. A test of one of them registers its own route after this one.
 */
export async function routeQuietGitHubRegions(page: Page, scope: () => Scope) {
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: { ...scope(), configured: false, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/retrospective-approvals", (route) => route.fulfill({
    json: { open: [], approvals: [] },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      ...scope(), configured: false, repository: null, scopeStatus: "not_configured", lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z", coverage: null, cadence: null, freshness: "unknown",
    },
  }));
}
