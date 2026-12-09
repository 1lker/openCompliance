import { expect, test, type Locator, type Page } from "@playwright/test";

import type { Overview, WorkspaceAccess } from "../src/api";
import { waitForFiniteAnimations } from "./support/animations";
import { routeChecks } from "./support/checkRoutes";
import { notifications } from "./support/toast";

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
  const compact = (page.viewportSize()?.width ?? 1440) < 1024;
  if (compact) {
    await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
    await expect(drawer).toBeVisible();
    await waitForFiniteAnimations(page);
    await expect(drawer.getByText(role, { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(drawer).toBeHidden();
    await waitForFiniteAnimations(page);
  } else {
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(nav.getByText(role, { exact: true })).toBeVisible();
  }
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

test("manages the schedule and pages one UTC run history page at a time", { tag: "@matrix" }, async ({ page }) => {
  let configured = true;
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
      ...scope, configured, schedule, runs, requiresScopeRefresh: false, nextBefore: before === null ? "run-2" : null,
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
  // Run coverage is a coverage fact: a complete run is done, an incomplete one asks for attention.
  await expect(history.locator('[data-status-form="done"]').first()).toBeVisible();
  await expect(history.locator(`time[datetime="${observed}"]`)).toContainText("UTC");
  await expect(history.getByRole("link", { name: `Check ${evidenceId}` }))
    .toHaveAttribute("href", `/evidence?check=${evidenceId}`);
  const layout = await page.evaluate(() => ({
    visible: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(layout.content).toBeLessThanOrEqual(layout.visible);

  await history.getByRole("button", { name: "Older runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toHaveCount(0);
  await expect(history.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(history.locator('[data-status-form="attention"]').first()).toBeVisible();
  await expect(history.getByText("GitHub denied a permission needed for collection.")).toBeVisible();
  await history.getByRole("button", { name: "Latest runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();

  configured = false;
  await page.reload();
  await expect(panel.getByText("GitHub connection unavailable")).toBeVisible();
  await expect(panel.getByRole("button", { name: "Edit schedule" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Disable schedule" }).click();
  await expect(panel.getByText("Disabled", { exact: true })).toBeVisible();
  expect(updates).toEqual([
    { ...scope, intervalHours: 6, enabled: true },
    { ...scope, intervalHours: 12, enabled: true },
    { ...scope, intervalHours: 12, enabled: false },
  ]);
});

test("keeps the schedule unavailable to reviewers and discards results from a switched workspace", { tag: "@narrow" }, async ({ page }) => {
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

test("requires saving a stale schedule against the current installation before displaying the next run", async ({ page }) => {
  const oldNextRun = "2026-11-26T03:30:00Z";
  let requiresScopeRefresh = true;
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, async (route) => {
    if (route.request().method() === "POST") {
      expect(route.request().postDataJSON()).toEqual({ ...scope, intervalHours: 12, enabled: true });
      requiresScopeRefresh = false;
    }
    await route.fulfill({ json: {
      ...scope, configured: true, requiresScopeRefresh,
      schedule: { enabled: true, intervalHours: 12, nextRunAt: requiresScopeRefresh ? oldNextRun : nextRun },
      runs: [{ ...run, complete: false, reason: "source_window_limit" }], nextBefore: null,
    } });
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByText("Save the schedule again to use the current GitHub App installation.")).toBeVisible();
  await expect(panel.getByText("Next run", { exact: true })).toHaveCount(0);
  await expect(panel.locator(`time[datetime="${oldNextRun}"]`)).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Backfill a shorter window" })).toHaveCount(0);
  await panel.getByRole("button", { name: "Edit schedule" }).click();
  await page.getByRole("dialog", { name: "Edit schedule" }).getByRole("button", { name: "Save schedule" }).click();
  await expect(panel.locator(`time[datetime="${nextRun}"]`)).toContainText("UTC");
  await expect(panel.getByText("GitHub schedule connection changed")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Backfill a shorter window" })).toBeVisible();
});

test("shows how many selected repositories are complete from the schedule summary", async ({ page }) => {
  let repositories: { complete: number; selected: number; notCovered: number } | null | undefined = {
    complete: 2, selected: 3, notCovered: 1,
  };
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, (route) => route.fulfill({ json: {
    ...scope, configured: true, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null,
    ...(repositories === undefined ? {} : { repositories }),
  } }));

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByText("2 of 3 selected repositories complete")).toBeVisible();

  repositories = undefined;
  await page.reload();
  await expect(panel.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expect(panel.getByText(/selected repositories complete/)).toHaveCount(0);

  repositories = null;
  await page.reload();
  await expect(panel.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expect(panel.getByText(/selected repositories complete/)).toHaveCount(0);
});

test("backfills an over-limit run only after confirmation and preserves the exact cutoff and checkpoint", { tag: "@matrix" }, async ({ page }) => {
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

  const width = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(width.content).toBeLessThanOrEqual(width.available);
});

test("sends the selected run id and reports 409 backfill_scope_changed separately from checkpoint conflicts", { tag: "@narrow" }, async ({ page }) => {
  const firstFrom = "2026-11-24T01:00:00Z";
  const firstUntil = "2026-11-24T05:00:00Z";
  const secondFrom = "2026-11-24T05:00:00Z";
  const secondUntil = "2026-11-24T09:00:00Z";
  const secondCutoff = "2026-11-24T07:30:00Z";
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
    runs: [
      { ...run, id: "9001", dueAt: firstUntil, windowFrom: firstFrom, windowUntil: firstUntil,
        result: "insufficient_evidence", complete: false, reason: "source_window_limit", checkIds: [] },
      { ...run, id: "9002", dueAt: secondUntil, windowFrom: secondFrom, windowUntil: secondUntil,
        result: "insufficient_evidence", complete: false, reason: "source_window_limit", checkIds: [] },
    ],
    nextBefore: null,
  } }));
  await page.route("**/api/connectors/github/window", async (route) => {
    expect(route.request().method()).toBe("POST");
    captures.push(route.request().postDataJSON());
    await route.fulfill({ status: 409, json: { error: "backfill_scope_changed" } });
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await panel.getByRole("button", { name: "Backfill a shorter window" }).nth(1).click();
  const form = panel.getByRole("form", { name: "Backfill a shorter window" });
  const field = form.getByLabel("Cutoff (UTC, exclusive)");
  await expect(field).toBeFocused();
  await field.fill(secondCutoff);
  await field.press("Enter");

  await expect(form.getByRole("alert")).toHaveText(
    "The GitHub connection changed since this run. This run cannot be backfilled with the current connection.",
  );
  expect(captures).toEqual([
    { ...scope, backfillRunId: "9002", from: secondFrom, until: secondCutoff },
  ]);
  await expect(field).toBeFocused();
  await expect(form.getByText("Start the next window at the checkpoint.")).toHaveCount(0);
  await expect(form.getByRole("button", { name: "Use checkpoint as start" })).toHaveCount(0);
  await expect(form.getByText("Could not collect this window. Try again.")).toHaveCount(0);

  const width = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(width.content).toBeLessThanOrEqual(width.available);
});

test("revalidates the session after stale operator 401 and 403 schedule or backfill failures so a replacement operator recovers", { tag: "@narrow" }, async ({ page }) => {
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

test("keeps overview mounted and shows panel alerts when schedule or backfill POST 403 confirms the same operator", { tag: ["@narrow", "@webkit"] }, async ({ page }) => {
  const from = "2026-11-24T01:00:00Z";
  const until = "2026-11-24T09:00:00Z";
  const cutoff = "2026-11-24T05:00:00Z";
  let checksGets = 0;
  let overviewGets = 0;
  let sessionGets = 0;

  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => {
    overviewGets += 1;
    return route.fulfill({ json: emptyOverview({ ...scope, role: "operator" }) });
  });
  await routeChecks(page, (route) => {
    checksGets += 1;
    return route.fulfill({ json: { checks: [], access: { ...scope, role: "operator" } } });
  });
  await page.route("**/api/session", (route) => {
    sessionGets += 1;
    return route.fulfill({ json: { ...scope, role: "operator" } });
  });
  await page.route(path, (route) => {
    if (route.request().method() === "POST") {
      return route.fulfill({ status: 403, json: { error: "permission_denied" } });
    }
    return route.fulfill({ json: {
      ...scope, configured: true, requiresScopeRefresh: false, schedule: null,
      runs: [{ ...run, id: "9010", windowFrom: from, windowUntil: until, result: "insufficient_evidence",
        complete: false, reason: "source_window_limit", checkIds: [] }],
      nextBefore: null,
    } });
  });
  await page.route("**/api/connectors/github/window", (route) => route.fulfill({
    status: 403,
    json: { error: "permission_denied" },
  }));

  const initialOverview = page.waitForResponse("**/api/overview");
  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  await expect(panel.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await initialOverview;
  const initialOverviews = overviewGets;
  expect(initialOverviews).toBeGreaterThanOrEqual(1);
  expect(checksGets).toBe(0);

  await enableSchedule(page, panel);
  const drawer = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(drawer.getByRole("alert").filter({ hasText: "Could not update the schedule. Try again." })).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(drawer).toBeHidden();
  await waitForFiniteAnimations(page);
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  expect(checksGets).toBe(0);
  expect(overviewGets).toBe(initialOverviews);
  expect(sessionGets).toBeGreaterThanOrEqual(1);

  const sessionBeforeBackfill = sessionGets;
  await panel.getByRole("button", { name: "Backfill a shorter window" }).click();
  const form = panel.getByRole("form", { name: "Backfill a shorter window" });
  const field = form.getByLabel("Cutoff (UTC, exclusive)");
  await expect(field).toBeFocused();
  await field.fill(cutoff);
  await expect(form.getByRole("button", { name: "Collect backfill window" })).toBeEnabled();
  await field.press("Enter");

  await expect(form.getByRole("alert")).toHaveText("Could not collect this window. Try again.");
  await expect(field).toBeFocused();
  await expectAccountRole(page, "Operator");
  await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  expect(checksGets).toBe(0);
  expect(overviewGets).toBe(initialOverviews);
  expect(sessionGets).toBeGreaterThan(sessionBeforeBackfill);
});

test("shows a first-load skeleton, reports a failed first read in Home's one banner, and recovers on Retry", async ({ page }) => {
  let releaseFirstLoad!: () => void;
  const firstLoad = new Promise<void>((resolve) => { releaseFirstLoad = resolve; });
  let reads = 0;

  // Every read the test does not name is withdrawn, so only the schedule read can fail the page.
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, async (route) => {
    if (route.request().method() === "POST") {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    reads += 1;
    if (reads === 1) {
      await firstLoad;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        ...scope,
        configured: false,
        requiresScopeRefresh: true,
        schedule: { enabled: true, intervalHours: 12, nextRunAt: null },
        runs: [],
        nextBefore: null,
      },
    });
  });

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  try {
    await expect(panel.getByRole("heading", { name: "GitHub schedule", level: 2, exact: true })).toBeVisible();
    await expect(panel.locator('[aria-busy="true"]')).toBeVisible();
    await expect(panel.getByRole("status").filter({ hasText: /loading/i })).toHaveCount(1);
    await expect(panel.getByRole("progressbar")).toHaveCount(0);
  } finally {
    releaseFirstLoad();
  }

  const loadBanner = page.getByRole("alert").filter({ hasText: "Could not load the GitHub schedule" });
  await expect(loadBanner).toHaveCount(1);
  await expect(panel.getByRole("alert")).toHaveCount(0);
  await expect(panel.getByText("Not available", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Retry", exact: true }).click();

  await expect(panel.getByRole("heading", { level: 3, name: "GitHub connection unavailable", exact: true })).toBeVisible();
  await expect(panel.getByRole("heading", { level: 3, name: "GitHub schedule connection changed", exact: true })).toBeVisible();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);

  // A failed disable has no form open, so it is a toast with Retry and no banner in the section or on the page.
  await panel.getByRole("button", { name: "Disable schedule", exact: true }).click();
  await expect(notifications(page).getByText("Could not update the schedule. Try again.", { exact: true })).toBeVisible();
  await expect(notifications(page).getByRole("button", { name: "Retry", exact: true })).toBeVisible();
  await expect(panel.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
});

test("shows the explanation, check links, and backfill flow for a populated incomplete run", { tag: "@webkit" }, async ({ page }) => {
  const secondEvidenceId = "capture-" + "b".repeat(56);
  const from = "2026-11-24T01:00:00Z";
  const until = "2026-11-24T09:00:00Z";
  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: emptyOverview({ ...scope, role: "operator" }),
  }));
  await routeChecks(page, (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, (route) => route.fulfill({
    json: {
      ...scope,
      configured: true,
      requiresScopeRefresh: false,
      schedule: { enabled: true, intervalHours: 12, nextRunAt: nextRun },
      runs: [{
        ...run,
        id: "9100",
        windowFrom: from,
        windowUntil: until,
        result: "insufficient_evidence",
        complete: false,
        reason: "source_window_limit",
        checkIds: [evidenceId, secondEvidenceId],
      }],
      nextBefore: null,
    },
  }));

  await page.goto("/");
  const panel = page.getByRole("region", { name: "GitHub schedule" });
  const history = panel.getByRole("region", { name: "Run history" });
  await expect(history.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(history.getByText("Partly covered", { exact: true })).toBeVisible();
  await expect(history.getByText("The window exceeded the pull request limit.", { exact: true })).toBeVisible();
  await expect(history.getByRole("link", { name: `Check ${evidenceId}`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${evidenceId}`);
  await expect(history.getByRole("link", { name: `Check ${secondEvidenceId}`, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${secondEvidenceId}`);

  const backfill = history.getByRole("button", { name: "Backfill a shorter window", exact: true });
  await expect(backfill).toBeVisible();
  await backfill.click();
  const form = panel.getByRole("form", { name: "Backfill a shorter window" });
  await expect(form).toBeVisible();
  await expect(form.getByLabel("Cutoff (UTC, exclusive)")).toBeFocused();
  await panel.getByRole("button", { name: "Close backfill", exact: true }).click();
  await expect(form).toHaveCount(0);
});
