import type { Page } from "@playwright/test";
import { reportOf, routeRepositories, settingsTestsPath } from "./githubRepositories";

type Scope = { workspaceId: string; memberId: string };

/**
 * A schedule and a recorded coverage that say nothing is set up, so the two regions that sit on the GitHub page read
 * fine and show nothing. A test of one of them registers its own route after this one.
 */
export async function routeQuietGitHubRegions(page: Page, scope: () => Scope) {
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: { ...scope(), configured: false, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      ...scope(), configured: false, repository: null, scopeStatus: "not_configured", lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z", coverage: null, cadence: null, freshness: "unknown",
    },
  }));
}

/**
 * The GitHub page's own reads, so a test of a region on it fails only on that region's read: a configured connection, no
 * repositories, no settings test results and quiet regions. The connection answers for the scope the test names at the
 * moment of each read, and with a refusal when `allowed` says the member may no longer open the page. Register it after
 * a catch-all that withdraws the reads a test does not name.
 */
export async function routeGitHubPage(page: Page, scope: () => Scope, allowed: () => boolean = () => true) {
  await routeQuietGitHubRegions(page, scope);
  await routeRepositories(page, () => ({ ...reportOf([]), ...scope() }));
  await page.route(settingsTestsPath, (route) => route.fulfill({
    json: { ...scope(), installationId: "2", repositories: [], organization: null, missingPermissions: [], lastRunAt: null },
  }));
  await page.route("**/api/connectors/github", (route) => allowed()
    ? route.fulfill({ json: { ...scope(), configured: true } })
    : route.fulfill({ status: 403, json: { error: "permission_denied" } }));
}
