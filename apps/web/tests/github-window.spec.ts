import { expect, test } from "@playwright/test";
import { reportOf, routeOperatorSession, routeRepositories } from "./support/githubRepositories";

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
  await routeOperatorSession(page);
});

test("collects a scoped UTC window and distinguishes source coverage from check outcomes", async ({ page }) => {
  await page.clock.setFixedTime(today);
  await page.route(connectionPath, (route) => route.fulfill({ json: connection }));
  const checkpoint = "2026-11-24T08:20:14.123456Z";
  let mode: "window" | "conflict" = "window";
  let complete = false;
  let reason = "source_window_limit";
  let conflictRequests = 0;
  await page.route(windowPath, async (route) => {
    expect(route.request().method()).toBe("POST");
    if (mode === "conflict") {
      conflictRequests += 1;
      expect(route.request().postDataJSON()).toEqual({
        workspaceId: "example",
        memberId: "operator",
        from: conflictRequests === 1 ? from : checkpoint,
        until,
      });
      if (conflictRequests === 1) {
        await route.fulfill({ status: 409, json: {
          status: "incomplete", checkpoint, captured: 0, reason: "non_contiguous_window",
        } });
      } else {
        await route.fulfill({ json: { status: "complete", checkpoint: until, captured: 1 } });
      }
      return;
    }
    expect(route.request().postDataJSON()).toEqual({ workspaceId: "example", memberId: "operator", from, until });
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

  // Conflict recovery uses the exact microsecond checkpoint reported by 409 on a fresh page.
  mode = "conflict";
  await page.goto("/?view=github");
  await page.getByLabel("From date (UTC, inclusive)").fill(fromDay);
  await page.getByLabel("Until date (UTC, exclusive)").fill(untilDay);
  await page.getByRole("button", { name: "Collect date window" }).click();
  await expect(page.getByText("Start the next window at the checkpoint.", { exact: true })).toBeVisible();
  await expect(page.locator(`time[datetime="${checkpoint}"]`)).toHaveText("24 Nov 2026, 08:20 UTC");
  await page.getByRole("button", { name: "Use checkpoint as start" }).click();
  await expect(page.getByText("From checkpoint (UTC, inclusive)")).toBeVisible();
  await expect(page.getByLabel("Until date (UTC, exclusive)")).toBeFocused();
  await page.getByRole("button", { name: "Collect date window" }).click();
  await expect(page.getByText("1 pull request captured.", { exact: true })).toBeVisible();
  expect(conflictRequests).toBe(2);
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
