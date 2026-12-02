import { expect, test } from "@playwright/test";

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

test("manages the schedule and pages one UTC run history page at a time", async ({ page }) => {
  let configured = true;
  let schedule: { enabled: boolean; intervalHours: number; nextRunAt: string | null } | null = null;
  const updates: unknown[] = [];
  await page.route("**/api/checks", (route) => route.fulfill({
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
  const interval = panel.getByLabel("Interval (hours)");
  const enable = panel.getByRole("button", { name: "Enable schedule" });
  await interval.fill("169");
  await expect(enable).toBeDisabled();
  await interval.fill("6");
  await enable.click();
  await expect(panel.getByText("Enabled", { exact: true })).toBeVisible();
  await expect(panel.locator(`time[datetime="${nextRun}"]`)).toContainText("UTC");
  await interval.fill("12");
  await panel.getByRole("button", { name: "Update schedule" }).click();
  await expect(interval).toHaveValue("12");

  const history = panel.getByRole("region", { name: "Run history" });
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();
  await expect(history.getByText("Complete", { exact: true })).toBeVisible();
  await expect(history.locator(`time[datetime="${observed}"]`)).toContainText("UTC");
  await expect(history.getByRole("link", { name: `Check ${evidenceId}` }))
    .toHaveAttribute("href", `/?view=evidence&check=${evidenceId}`);
  const layout = await page.evaluate(() => ({
    visible: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(layout.content).toBeLessThanOrEqual(layout.visible);

  await history.getByRole("button", { name: "Older runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toHaveCount(0);
  await expect(history.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(history.getByText("Incomplete", { exact: true })).toBeVisible();
  await expect(history.getByText("GitHub denied a permission needed for collection.")).toBeVisible();
  await history.getByRole("button", { name: "Latest runs" }).click();
  await expect(history.getByText("Failed", { exact: true })).toBeVisible();

  configured = false;
  await page.reload();
  await expect(panel.getByText("GitHub connection unavailable")).toBeVisible();
  await expect(interval).toHaveCount(0);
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
  await page.route("**/api/checks", (route) => route.fulfill({
    json: { checks: [], access: { ...active, role } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...active, role } }));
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
  await expect(page.getByText("Workspace example · Reviewer")).toBeVisible();
  await expect(page.getByRole("region", { name: "GitHub schedule" })).toHaveCount(0);
  expect(scheduleRequests).toBe(0);

  role = "operator";
  await page.reload();
  await expect(page.getByText("Workspace replacement · Operator")).toBeVisible();
  await expect(page.getByRole("region", { name: "GitHub schedule" })
    .getByText("Scheduled runs will appear here.")).toBeVisible();
  await expect(page.getByText(/uncommitted-workspace-fixture/)).toHaveCount(0);
  expect(scheduleRequests).toBeGreaterThanOrEqual(2);
});

test("requires saving a stale schedule against the current installation before displaying the next run", async ({ page }) => {
  const oldNextRun = "2026-11-26T03:30:00Z";
  let requiresScopeRefresh = true;
  await page.route("**/api/checks", (route) => route.fulfill({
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
  await panel.getByRole("button", { name: "Update schedule" }).click();
  await expect(panel.locator(`time[datetime="${nextRun}"]`)).toContainText("UTC");
  await expect(panel.getByText("GitHub schedule connection changed")).toHaveCount(0);
  await expect(panel.getByRole("button", { name: "Backfill a shorter window" })).toBeVisible();
});

test("backfills an over-limit run only after confirmation and preserves the exact cutoff and checkpoint", async ({ page }) => {
  const from = "2026-11-24T01:13:14.123456Z";
  const until = "2026-11-24T09:37:12.765433Z";
  const checkpoint = "2026-11-24T04:04:04.123456Z";
  const cutoff = "2026-11-24T09:37:12.765432Z";
  const captures: unknown[] = [];
  await page.clock.setFixedTime(new Date("2026-12-02T12:00:00Z"));
  await page.route("**/api/checks", (route) => route.fulfill({
    json: { checks: [], access: { ...scope, role: "operator" } },
  }));
  await page.route("**/api/session", (route) => route.fulfill({ json: { ...scope, role: "operator" } }));
  await page.route(path, (route) => route.fulfill({ json: {
    ...scope, configured: true, requiresScopeRefresh: false, schedule: null,
    runs: [{ ...run, windowFrom: from, windowUntil: until, result: "insufficient_evidence", complete: false,
      reason: "source_window_limit", checkIds: [] }],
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
  await expect(form.locator(`time[datetime="${from}"]`)).toHaveText(from);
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
    { ...scope, from, until: cutoff },
    { ...scope, from: checkpoint, until: cutoff },
  ]);

  const width = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    content: document.documentElement.scrollWidth,
  }));
  expect(width.content).toBeLessThanOrEqual(width.available);
});
