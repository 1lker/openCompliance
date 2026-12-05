import { expect, test } from "@playwright/test";
import { reportOf, routeRepositories } from "./support/githubRepositories";

const connectionPath = "**/api/connectors/github";
const windowPath = `${connectionPath}/window`;
const connection = {
  workspaceId: "example",
  memberId: "operator",
  configured: true,
  repository: "example/dispatch",
};
const fromDay = "2026-11-24";
const untilDay = "2026-11-25";
const from = `${fromDay}T00:00:00Z`;
const until = `${untilDay}T00:00:00Z`;
const today = new Date("2026-12-02T12:00:00Z");

// These specs cover the window form; the repositories have their own spec.
test.beforeEach(async ({ page }) => {
  await routeRepositories(page, () => reportOf([]));
  await page.route("**/api/connectors/inventory", (route) => route.fulfill({ status: 404 }));
  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
});

test("collects a scoped UTC window and distinguishes source coverage from check outcomes", { tag: "@matrix" }, async ({ page }) => {
  await page.clock.setFixedTime(today);
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  let complete = false;
  let reason = "source_window_limit";
  let errorStatus: 429 | 502 | undefined;
  await page.route(windowPath, async (route) => {
    expect(route.request().method()).toBe("POST");
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", memberId: "operator", from, until });
    if (errorStatus) {
      await route.fulfill({ status: errorStatus, json: { error: "source_unavailable" } });
      return;
    }
    await route.fulfill({ json: complete
      ? { status: "complete", checkpoint: until, captured: 3 }
      : { status: "incomplete", checkpoint: from, captured: 2, reason } });
  });

  await page.goto("/?view=github");
  await expect(page.getByRole("button", { name: "Record pull request" })).toBeVisible();
  const start = page.getByLabel("From date (UTC, inclusive)");
  const end = page.getByLabel("Until date (UTC, exclusive)");
  const collect = page.getByRole("button", { name: "Collect date window" });
  await start.fill(untilDay);
  await end.fill(fromDay);
  await expect(collect).toBeDisabled();
  await start.fill(fromDay);
  await end.fill(untilDay);

  await collect.click();
  await expect(page.getByText("Collection incomplete", { exact: true })).toBeVisible();
  await expect(page.getByText("2 pull requests captured.", { exact: true })).toBeVisible();
  await expect(page.getByText("Checkpoint stays at 24 Nov 2026, 00:00 UTC.", { exact: true })).toBeVisible();
  await expect(page.getByText("Collection status describes source coverage. Check outcomes are evaluated separately.")).toBeVisible();
  await expect(page.getByText("This window exceeded the pull request limit. Choose a shorter period.")).toBeVisible();

  reason = "source_page_limit";
  await collect.click();
  await expect(page.getByText("GitHub comparison pagination reached its limit.")).toBeVisible();

  complete = true;
  await collect.click();
  await expect(page.getByText("Collection complete", { exact: true })).toBeVisible();
  await expect(page.getByText("3 pull requests captured.", { exact: true })).toBeVisible();
  await expect(page.getByText("Checkpoint is at 25 Nov 2026, 00:00 UTC.", { exact: true })).toBeVisible();
  const width = await page.evaluate(() => ({
    rendered: document.documentElement.scrollWidth,
    available: document.documentElement.clientWidth,
  }));
  expect(width.rendered).toBeLessThanOrEqual(width.available);

  errorStatus = 429;
  await collect.click();
  await expect(page.getByRole("alert").filter({ hasText: "GitHub rate limited collection. Try again later." })).toBeVisible();
  errorStatus = 502;
  await collect.click();
  await expect(page.getByRole("alert").filter({ hasText: "GitHub is unavailable. Try again later." })).toBeVisible();
});

test("uses the exact checkpoint reported by a conflict on a fresh page", { tag: "@matrix" }, async ({ page }) => {
  await page.clock.setFixedTime(today);
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  const checkpoint = "2026-11-24T08:20:14.123456Z";
  let requests = 0;
  await page.route(windowPath, async (route) => {
    requests += 1;
    expect(route.request().postDataJSON()).toEqual({
      workspaceId: "example",
      memberId: "operator",
      from: requests === 1 ? from : checkpoint,
      until,
    });
    if (requests === 1) {
      await route.fulfill({ status: 409, json: {
        status: "incomplete", checkpoint, captured: 0, reason: "non_contiguous_window",
      } });
    } else {
      await route.fulfill({ json: { status: "complete", checkpoint: until, captured: 1 } });
    }
  });

  await page.goto("/?view=github");
  await page.getByLabel("From date (UTC, inclusive)").fill(fromDay);
  await page.getByLabel("Until date (UTC, exclusive)").fill(untilDay);
  const collect = page.getByRole("button", { name: "Collect date window" });
  await collect.click();
  await expect(page.getByText("Start the next window at the checkpoint.", { exact: true })).toBeVisible();
  await expect(page.locator(`time[datetime="${checkpoint}"]`)).toHaveText("24 Nov 2026, 08:20 UTC");
  await page.getByRole("button", { name: "Use checkpoint as start" }).click();
  await expect(page.getByText("From checkpoint (UTC, inclusive)")).toBeVisible();
  await expect(page.getByLabel("Until date (UTC, exclusive)")).toBeFocused();
  await collect.click();
  await expect(page.getByText("1 pull request captured.", { exact: true })).toBeVisible();
  expect(requests).toBe(2);
});

test("clears both forms and cancels a pending window when the active operator changes", async ({ page }) => {
  await page.clock.setFixedTime(today);
  let activeMember = connection.memberId;
  let releaseWindow!: () => void;
  let windowSettled!: () => void;
  const hold = new Promise<void>((resolve) => { releaseWindow = resolve; });
  const completed = new Promise<void>((resolve) => { windowSettled = resolve; });
  await page.route(connectionPath, (route) => route.fulfill({
    json: { ...connection, memberId: activeMember },
  }));
  await page.route(windowPath, async (route) => {
    await hold;
    try {
      await route.fulfill({ json: { status: "complete", checkpoint: until, captured: 3 } });
    } finally {
      windowSettled();
    }
  });

  try {
    await page.goto("/?view=github");
    const pullRequest = page.getByLabel("Pull request number");
    const start = page.getByLabel("From date (UTC, inclusive)");
    const end = page.getByLabel("Until date (UTC, exclusive)");
    await pullRequest.fill("42");
    await start.fill(fromDay);
    await end.fill(untilDay);

    const started = page.waitForRequest(windowPath);
    await page.getByRole("button", { name: "Collect date window" }).click();
    await started;
    const canceled = page.waitForEvent("requestfailed", (request) => request.url().endsWith("/window"));
    activeMember = "replacement-operator";
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await canceled;
    await expect(pullRequest).toHaveValue("");
    await expect(start).toHaveValue("");
    await expect(end).toHaveValue("");

    releaseWindow();
    await completed;
    await expect(page.getByText("Collection complete", { exact: true })).toHaveCount(0);
  } finally {
    releaseWindow();
  }
});

test("omits backfillRunId on manual windows and keeps non-checkpoint 409 errors out of checkpoint recovery UI", async ({ page }) => {
  await page.clock.setFixedTime(today);
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  const payloads: Record<string, unknown>[] = [];
  await page.route(windowPath, async (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    payloads.push(body);
    await route.fulfill({ status: 409, json: { error: "backfill_scope_changed" } });
  });

  await page.goto("/?view=github");
  await page.getByLabel("From date (UTC, inclusive)").fill(fromDay);
  await page.getByLabel("Until date (UTC, exclusive)").fill(untilDay);
  await page.getByRole("button", { name: "Collect date window" }).click();

  await expect(page.getByRole("alert").filter({ hasText: "Could not collect this window. Try again." })).toBeVisible();
  expect(payloads).toEqual([{ workspaceId: "example", memberId: "operator", from, until }]);
  expect(payloads[0]).not.toHaveProperty("backfillRunId");
  await expect(page.getByText("Start the next window at the checkpoint.")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Use checkpoint as start" })).toHaveCount(0);
});

test("explains each refusal to collect a window instead of the generic failure", async ({ page }) => {
  await page.clock.install({ time: today });
  await page.clock.pauseAt(today);
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  const cases = [
    {
      response: { status: 409, json: { error: "connector_disconnected" } },
      message: "This connector is disconnected. Reconnect it on Connectors to collect.",
    },
    {
      response: { status: 409, json: { error: "connector_repository_not_selected" } },
      message: "This repository is not selected for collection. Select it under Repositories, or on Connectors.",
    },
    {
      response: { status: 500, json: { error: "source_unavailable" } },
      message: "Could not collect this window. Try again.",
    },
  ] as const;
  let nextResponse: (typeof cases)[number]["response"] = cases[0].response;
  let requests = 0;
  await page.route(windowPath, (route) => {
    requests += 1;
    return route.fulfill(nextResponse);
  });
  await page.goto("/?view=github");
  // The paused clock stops the page's timers, and the settings test results render on one. Whether that
  // section leaves its skeleton depends on which read lands first, and nothing below reads it, so the
  // form is the only thing to wait for.
  const form = page.getByRole("form", { name: "Date-window collection" });
  await form.getByLabel("From date (UTC, inclusive)").fill(fromDay);
  await form.getByLabel("Until date (UTC, exclusive)").fill(untilDay);
  const collect = form.getByRole("button", { name: "Collect date window" });
  await expect(collect).toBeEnabled();
  const alert = form.getByRole("alert").filter({ hasText: /\S/ });
  for (const [index, { response, message }] of cases.entries()) {
    nextResponse = response;
    await collect.click();
    await expect(alert).toHaveText(message);
    await expect(alert).toHaveCount(1);
    expect(requests).toBe(index + 1);
  }
});
