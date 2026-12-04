import { expect, test } from "@playwright/test";

import type { Overview, WorkspaceAccess } from "../src/api";
import { routeChecks } from "./support/checkRoutes";

const scope = { workspaceId: "northwind", memberId: "priya-shah" };
const observed = "2026-11-25T01:03:04Z";
const evidenceId = "capture-" + "a".repeat(56);
const run = {
  id: "run-2", dueAt: "2026-11-25T01:00:00Z", observedAt: observed,
  windowFrom: "2026-11-24T01:00:00Z", windowUntil: "2026-11-25T01:00:00Z",
  ruleVersion: "github.change-approval@1", result: "failed", complete: true,
  reason: null, checkIds: [evidenceId],
};

function emptyOverview(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    repositoryCount: 0,
    tenantCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
  };
}

test("drops the schedule and its run history when the session role changes while the view is open", async ({ page }) => {
  let role: WorkspaceAccess["role"] = "operator";
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role } }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill(
    role === "operator"
      ? {
        json: {
          ...scope, configured: true, requiresScopeRefresh: false, nextBefore: null,
          schedule: { enabled: true, intervalHours: 6, nextRunAt: "2026-11-26T01:00:00Z" },
          runs: [run],
        },
      }
      : { status: 403, json: { error: "permission_denied" } },
  ));

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  const history = panel.getByRole("region", { name: "Run history" });
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();
  await expect(history.locator(`time[datetime="${observed}"]`)).toBeVisible();

  // The session now belongs to the same person with a different role. The page notices
  // the next time it regains focus.
  role = "reviewer";
  await page.evaluate(() => window.dispatchEvent(new Event("focus")));

  await expect(panel).toHaveCount(0);
  await expect(page.locator(`time[datetime="${observed}"]`)).toHaveCount(0);
  await expect(page.getByRole("link", { name: `Check ${evidenceId}` })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /schedule$/ })).toHaveCount(0);
});
