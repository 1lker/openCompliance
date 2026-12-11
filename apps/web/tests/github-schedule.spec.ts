import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Overview, WorkspaceAccess } from "../src/api";
import { waitForFiniteAnimations } from "./support/animations";
import { routeChecks } from "./support/checkRoutes";

function emptyOverview(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0, repositoryCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
  };
}

async function expectAccountRole(page: Page, role: "Operator" | "Reviewer") {
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  await expect(nav.getByText(role, { exact: true })).toBeVisible();
}

/** Opens the schedule drawer from the section's action and submits it. */
async function enableSchedule(page: Page, panel: Locator) {
  await panel.getByRole("button", { name: "Enable schedule" }).click();
  const drawer = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(drawer).toBeVisible();
  await waitForFiniteAnimations(page);
  await drawer.getByRole("button", { name: "Enable schedule" }).click();
}

const path = "**/api/connectors/github/schedule*";
const scope = { workspaceId: "example", memberId: "operator" };
const observed = "2026-11-25T01:03:04Z";
const nextRun = "2026-11-26T01:00:00Z";
const evidenceId = "capture-" + "a".repeat(56);
const run = {
  id: "run-2", dueAt: "2026-11-25T01:00:00Z", observedAt: observed,
  windowFrom: "2026-11-24T01:00:00Z", windowUntil: "2026-11-25T01:00:00Z",
  ruleVersion: "github.change-approval@1", result: "failed", complete: true,
  reason: null, checkIds: [evidenceId],
};

test.beforeEach(async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
});

test("manages the schedule and pages one UTC run history page at a time", async ({ page }) => {
  let schedule: { enabled: boolean; intervalHours: number; nextRunAt: string | null } | null = null;
  const updates: unknown[] = [];
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, async (route) => {
    const request = route.request();
    const before = new URL(request.url()).searchParams.get("before");
    if (request.method() === "POST") {
      expect(before).toBeNull();
      const update = request.postDataJSON();
      expect(update.workspaceId).toBe(scope.workspaceId);
      expect(update.memberId).toBe(scope.memberId);
      updates.push(update);
      schedule = { enabled: update.enabled, intervalHours: update.intervalHours, nextRunAt: update.enabled ? nextRun : null };
    }
    const runs = before === null ? [run] : [{
      ...run, id: "run-1", result: "insufficient_evidence", complete: false,
      reason: "source_scope_unavailable", checkIds: [],
    }];
    if (before !== null) expect(before).toBe("run-2");
    return route.fulfill({ json: {
      ...scope, configured: true, schedule, runs, requiresScopeRefresh: false, nextBefore: before === null ? "run-2" : null,
    } });
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  const opener = panel.getByRole("button", { name: "Enable schedule" });
  await expect(opener).toBeVisible();
  const enableDrawer = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(enableDrawer).toBeHidden();
  await expect(panel.getByLabel("Interval (hours)")).toBeHidden();
  await opener.click();
  await expect(enableDrawer).toBeVisible();
  const interval = enableDrawer.getByLabel("Interval (hours)");
  const enable = enableDrawer.getByRole("button", { name: "Enable schedule" });
  await interval.fill("169");
  await expect(enable).toBeDisabled();
  await interval.fill("6");
  await enable.click();
  await expect(enableDrawer).toBeHidden();
  await expect(panel.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(panel.locator(`time[datetime="${nextRun}"]`)).toContainText("UTC");
  await panel.getByRole("button", { name: "Edit schedule" }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDrawer).toBeVisible();
  await expect(editDrawer.getByLabel("Interval (hours)")).toHaveValue("6");
  await editDrawer.getByLabel("Interval (hours)").fill("12");
  await editDrawer.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDrawer).toBeHidden();
  await panel.getByRole("button", { name: "Edit schedule" }).click();
  await expect(editDrawer).toBeVisible();
  await expect(editDrawer.getByLabel("Interval (hours)")).toHaveValue("12");
  await editDrawer.getByRole("button", { name: "Cancel" }).click();
  await expect(editDrawer).toBeHidden();
  await expect(panel.getByRole("button", { name: "Edit schedule" })).toBeFocused();

  const history = panel.getByRole("region", { name: "Run history" });
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();
  await expect(history.locator(`time[datetime="${observed}"]`)).toContainText("UTC");
  await expect(history.getByRole("link", { name: `Check ${evidenceId}` }))
    .toHaveAttribute("href", `/evidence?check=${evidenceId}`);

  await history.getByRole("button", { name: "Older runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toHaveCount(0);
  await expect(history.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(history.getByText("GitHub denied a permission needed for collection.")).toBeVisible();
  await history.getByRole("button", { name: "Latest runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();

  await panel.getByRole("button", { name: "Disable schedule" }).click();
  await expect(panel.getByText("Disabled", { exact: true })).toBeVisible();
  expect(updates).toEqual([
    { ...scope, intervalHours: 6, enabled: true },
    { ...scope, intervalHours: 12, enabled: true },
    { ...scope, intervalHours: 12, enabled: false },
  ]);
});

test("keeps the schedule unavailable to reviewers and discards results from a switched workspace", async ({ page }) => {
  let role: "reviewer" | "operator" = "reviewer";
  let active = scope;
  let scheduleRequests = 0;
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...active, role }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...active, role } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...active, role } }));
  await page.route("**/api/my-work", (route) => route.fulfill({
    json: {
      access: { ...active, role },
      asOf: "2026-11-25T09:00:00Z",
      dueSoonDays: 7,
      asked: [],
      groups: {
        overdue: { total: 0, items: [], nextCursor: null },
        dueSoon: { total: 0, items: [], nextCursor: null },
        upcoming: { total: 0, items: [], nextCursor: null },
        waiting: { total: 0, items: [], nextCursor: null },
        noDate: { total: 0, items: [], nextCursor: null },
      },
    },
  }));
  await page.route(path, (route) => {
    scheduleRequests += 1;
    const switched = scheduleRequests === 1;
    if (switched) active = { workspaceId: "replacement", memberId: "other-operator" };
    return route.fulfill({ json: {
      ...active, configured: true, schedule: null,
      requiresScopeRefresh: false,
      runs: switched ? [{ ...run, ruleVersion: "uncommitted-workspace-fixture" }] : [],
      nextBefore: null,
    } });
  });

  await page.goto("/");
  await expect(page).toHaveURL("/my-work");
  await expectAccountRole(page, "Reviewer");
  await expect(page.getByRole("region", { name: "GitHub schedule" })).toHaveCount(0);
  expect(scheduleRequests).toBe(0);

  role = "operator";
  await page.goto("/");
  await expect(page.getByRole("region", { name: "GitHub schedule" })
    .getByText("Scheduled runs will appear here.")).toBeVisible();
  await expectAccountRole(page, "Operator");
  await expect(page.getByText(/uncommitted-workspace-fixture/)).toHaveCount(0);
  expect(scheduleRequests).toBeGreaterThanOrEqual(2);
});

test("backfills an over-limit run only after confirmation and preserves the exact cutoff and checkpoint", async ({ page }) => {
  const backfillRunId = "9000";
  const from = "2026-11-24T01:13:14.123456Z";
  const until = "2026-11-24T09:37:12.765433Z";
  const checkpoint = "2026-11-24T04:04:04.123456Z";
  const cutoff = "2026-11-24T09:37:12.765432Z";
  const captures: unknown[] = [];
  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, (route) => route.fulfill({ json: {
    ...scope, configured: true, requiresScopeRefresh: false, schedule: null,
    runs: [{ ...run, id: backfillRunId, windowFrom: from, windowUntil: until, result: "insufficient_evidence",
      complete: false, reason: "source_window_limit", checkIds: [],
      sourceScope: { installationId: "1", repositoryId: "102" } }],
    nextBefore: null,
  } }));
  await page.route("**/api/connectors/github/window", async (route) => {
    expect(route.request().method()).toBe("POST");
    captures.push(route.request().postDataJSON());
    if (captures.length === 1) {
      await route.fulfill({ status: 409, json: { status: "incomplete", checkpoint,
        reason: "non_contiguous_window", captured: 0 } });
    } else {
      await route.fulfill({ json: { status: "complete", checkpoint: cutoff, captured: 3 } });
    }
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await panel.getByRole("button", { name: "Backfill a shorter window" }).click();
  const form = panel.getByRole("form", { name: "Backfill a shorter window" });
  const field = form.getByLabel("Cutoff (UTC, exclusive)");
  const collect = form.getByRole("button", { name: "Collect backfill window" });
  await expect(form.getByText("This backfill uses the current GitHub connection.")).toBeVisible();
  await expect(form.locator(`time[datetime="${from}"]`)).toHaveText("24 Nov 2026, 01:13 UTC");
  await expect(field).toBeFocused();
  await field.fill(until);
  await expect(collect).toBeDisabled();
  await field.fill(cutoff);
  await expect(collect).toBeEnabled();
  expect(captures).toEqual([]);

  await collect.click();
  await expect(form.getByText("Start the next window at the checkpoint.")).toBeVisible();
  await form.getByRole("button", { name: "Use checkpoint as start" }).click();
  await expect(field).toBeFocused();
  await expect(form.getByText("From checkpoint (UTC, inclusive)")).toBeVisible();
  await collect.click();
  await expect(form.getByText("Collection complete", { exact: true })).toBeVisible();
  expect(captures).toEqual([
    { ...scope, backfillRunId, repositoryId: "102", from, until: cutoff },
    { ...scope, backfillRunId, repositoryId: "102", from: checkpoint, until: cutoff },
  ]);
});

test("revalidates the session after stale operator 401 and 403 schedule or backfill failures so a replacement operator recovers", async ({ page }) => {
  const from = "2026-11-24T01:00:00Z";
  const until = "2026-11-24T09:00:00Z";
  const cutoff = "2026-11-24T05:00:00Z";
  let active = { workspaceId: "example", memberId: "operator-a", role: "operator" as const };
  let nextBackfillStatus: 401 | 403 = 401;
  let sessionChecks = 0;

  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview(active),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: active },
  }));
  await page.route("**/api/session", (route) => {
    sessionChecks += 1;
    return route.fulfill({ json: active });
  });
  await page.route(path, async (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON();
      if (body.workspaceId !== active.workspaceId || body.memberId !== active.memberId) {
        return route.fulfill({ status: 403, json: { error: "permission_denied" } });
      }
    }
    const runs = active.memberId === "operator-d" ? [] : [{
      ...run, id: active.memberId === "operator-c" ? "9005" : "9000",
      windowFrom: from, windowUntil: until, result: "insufficient_evidence", complete: false,
      reason: "source_window_limit", checkIds: [],
    }];
    return route.fulfill({ json: {
      workspaceId: active.workspaceId, memberId: active.memberId,
      configured: true, requiresScopeRefresh: false, schedule: null, runs, nextBefore: null,
    } });
  });
  await page.route("**/api/connectors/github/window", (route) => route.fulfill({
    status: nextBackfillStatus,
    json: { error: nextBackfillStatus === 401 ? "sign_in_required" : "permission_denied" },
  }));

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByRole("button", { name: "Enable schedule" })).toBeVisible();

  // Schedule POST 403 from stale operator A -> replacement operator B recovers Overview.
  active = { workspaceId: "example", memberId: "operator-b", role: "operator" };
  await enableSchedule(page, panel);
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Backfill a shorter window" })).toBeVisible();

  // Backfill POST 401 from stale operator B -> replacement operator C in another workspace recovers Overview.
  await panel.getByRole("button", { name: "Backfill a shorter window" }).click();
  let form = panel.getByRole("form", { name: "Backfill a shorter window" });
  await form.getByLabel("Cutoff (UTC, exclusive)").fill(cutoff);
  active = { workspaceId: "replacement", memberId: "operator-c", role: "operator" };
  nextBackfillStatus = 401;
  await form.getByRole("button", { name: "Collect backfill window" }).click();
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance" })).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Backfill a shorter window" })).toBeVisible();

  // Backfill POST 403 from stale operator C -> replacement operator D recovers Overview.
  await panel.getByRole("button", { name: "Backfill a shorter window" }).click();
  form = panel.getByRole("form", { name: "Backfill a shorter window" });
  await form.getByLabel("Cutoff (UTC, exclusive)").fill(cutoff);
  active = { workspaceId: "final-workspace", memberId: "operator-d", role: "operator" };
  nextBackfillStatus = 403;
  await form.getByRole("button", { name: "Collect backfill window" }).click();
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  await expect(panel.getByText("Scheduled runs will appear here.")).toBeVisible();
  expect(sessionChecks).toBeGreaterThanOrEqual(3);
});

test("shows sign-in or denied without looping when session revalidation confirms 401 or unchanged 403", async ({ page }) => {
  let sessionStatus: 200 | 401 = 200;
  let scheduleGetStatus: 200 | 403 = 200;
  let schedulePostStatus: 200 | 401 = 401;
  let checksGets = 0;
  let overviewGets = 0;
  let scheduleGets = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => {
    overviewGets += 1;
    return route.fulfill({
      json: emptyOverview({ ...scope, role: "operator" }),
    });
  });
  await routeChecks(page, (route) => {
    checksGets += 1;
    return route.fulfill({
      json: { checks: [], access: { ...scope, role: "operator" } },
    });
  });
  await page.route("**/api/session", (route) => sessionStatus === 401
    ? route.fulfill({ status: 401, json: { error: "sign_in_required" } })
    : route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, (route) => {
    if (route.request().method() === "POST") {
      return route.fulfill({ status: schedulePostStatus, json: { error: "sign_in_required" } });
    }
    scheduleGets += 1;
    if (scheduleGetStatus === 403) {
      return route.fulfill({ status: 403, json: { error: "permission_denied" } });
    }
    return route.fulfill({ json: {
      ...scope, configured: true, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null,
    } });
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByRole("button", { name: "Enable schedule" })).toBeVisible();

  sessionStatus = 401;
  schedulePostStatus = 401;
  await enableSchedule(page, panel);
  await expect(page.getByRole("heading", { name: "Sign in to Open Compliance" })).toBeVisible();

  sessionStatus = 200;
  scheduleGetStatus = 403;
  checksGets = 0;
  overviewGets = 0;
  scheduleGets = 0;
  await page.reload();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  expect(checksGets).toBe(0);
  expect(overviewGets).toBeLessThanOrEqual(2);
  expect(scheduleGets).toBeLessThanOrEqual(2);
});
