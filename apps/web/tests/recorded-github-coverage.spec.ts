import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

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
