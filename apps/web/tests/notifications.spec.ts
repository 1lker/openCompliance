import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockNotificationChoices } from "./support/notificationChoices";
import { expectNotSetUp } from "./support/notSetUp";

type Notifications = components["schemas"]["Notifications"];
type Delivery = components["schemas"]["Delivery"];
type ChannelHealth = components["schemas"]["ChannelHealth"];

const notificationsPath = /\/api\/notifications(?:\?|$)/;
const testPath = /\/api\/notifications\/test$/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const settings: NonNullable<Notifications["settings"]> = {
  email: true,
  webhook: true,
  dueSoonDays: 3,
  digestHourUtc: 7,
  maxAttempts: 3,
  retrySeconds: 300,
};

const deliveries: Delivery[] = [
  {
    id: 14, event: "work_digest", channel: "email", recipientMemberId: "daniel-okafor", recipientName: "Daniel Okafor",
    status: "pending", attempts: 1, failure: "unreachable", createdAt: "2026-12-03T07:00:04Z",
    nextAttemptAt: "2026-12-03T07:05:04Z", finishedAt: null,
  },
  {
    id: 13, event: "collection_incomplete", channel: "webhook", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "sent", attempts: 1, failure: null, createdAt: "2026-12-03T06:30:00Z", nextAttemptAt: null,
    finishedAt: "2026-12-03T06:30:01Z",
  },
  {
    id: 12, event: "work_digest", channel: "email", recipientMemberId: "amara-osei", recipientName: "Amara Osei",
    status: "suppressed", attempts: 0, failure: "no_contact_address", createdAt: "2026-12-03T07:00:02Z",
    nextAttemptAt: null, finishedAt: "2026-12-03T07:00:02Z",
  },
  {
    id: 11, event: "work_digest", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "failed", attempts: 3, failure: "timeout", createdAt: "2026-12-02T07:00:01Z", nextAttemptAt: null,
    finishedAt: "2026-12-02T07:15:01Z",
  },
];

const webhookDelivery: Delivery = {
  id: 21, event: "collection_incomplete", channel: "webhook", recipientMemberId: null, recipientName: null,
  status: "sent", attempts: 1, failure: null, createdAt: "2026-12-03T08:00:00Z", nextAttemptAt: null,
  finishedAt: "2026-12-03T08:00:01Z",
};

// The server judges each channel from its whole log; the email digest above is still retrying.
const channels: ChannelHealth[] = [
  { channel: "email", health: "needs_attention", lastStatus: "pending", lastFailure: "unreachable", lastAttemptAt: "2026-12-03T07:00:04Z" },
  { channel: "webhook", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-03T06:30:01Z" },
];

const notSetUp: ChannelHealth[] = channels.map(({ channel }) => (
  { channel, health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null }
));

function log(overrides: Partial<Notifications> = {}, access: WorkspaceAccess = operator): Notifications {
  return { access, settings, channels, deliveries, nextAfter: null, ...overrides };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

test("shows an operator the channels, reminder settings and every delivery by person and status", async ({ page }) => {
  await mockSession(page, operator);
  let currentRetrySeconds = settings.retrySeconds;
  await page.route(notificationsPath, (route) => route.fulfill({
    json: log({ settings: { ...settings, retrySeconds: currentRetrySeconds } }),
  }));
  await page.goto("/?view=notifications");

  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
  const channelList = page.getByRole("list", { name: "Notification channels" });
  await expect(channelList.getByRole("listitem").filter({ hasText: "Email" }).locator('[data-status-tone="warning"]')).toBeVisible();
  await expect(channelList.getByRole("listitem").filter({ hasText: "Webhook" }).locator('[data-status-form="done"]')).toBeVisible();
  await expect(page.getByText("Within 3 days")).toBeVisible();
  await expect(page.getByText(/first retry after 5 minutes/)).toBeVisible();
  await expect(page.getByText(/300 s/)).toHaveCount(0);
  // Channels and reminders have no edit control: the muted line under each heading says the server sets them.
  for (const name of ["Channels", "Reminders"]) {
    await expect(page.getByRole("region", { name, exact: true }).getByText("Set by your server administrator.", { exact: true })).toBeVisible();
  }

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();
  const retrying = table.getByRole("row").filter({ hasText: "Daniel Okafor" });
  const sent = table.getByRole("row").filter({ hasText: "Scheduled collection incomplete" });
  const failed = table.getByRole("row").filter({ hasText: "No answer in time" });
  await expect(retrying).toContainText("Retrying");
  await expect(retrying).toContainText("Server unreachable");
  await expect(retrying.locator("time").first()).toBeVisible();
  await expect(retrying.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(sent.locator('[data-status-form="done"]')).toHaveCount(1);
  await expect(failed.locator('[data-status-form="failure"]')).toHaveCount(1);
  await expect(table.locator('[data-status-form="progress"]')).toHaveCount(0);
  await expect(sent.getByText(/\bYou\b/)).toBeVisible();
  await expect(retrying.getByText(/\bYou\b/)).toHaveCount(0);
  await expect(table.getByRole("row").filter({ hasText: "Amara Osei" })).toContainText("No contact email");
  await expect(table).not.toContainText("daniel-okafor");
  await expect(page.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
  await expect(page.getByText(/%/)).toHaveCount(0);

  for (const [seconds, expected] of [
    [45, "45 seconds"],
    [60, "1 minute"],
    [90, "1 minute 30 seconds"],
    [3600, "1 hour"],
  ] as const) {
    currentRetrySeconds = seconds;
    await page.getByRole("button", { name: "Refresh" }).click();
    await expect(page.getByText(new RegExp(`first retry after ${expected}`))).toBeVisible();
  }
});

test("sends a test message from the header and shows it in the log", async ({ page }) => {
  await mockSession(page, operator);
  let posted = 0;
  await page.route(testPath, async (route) => {
    posted += 1;
    expect(route.request().method()).toBe("POST");
    const queued: Delivery = {
      id: 15, event: "test", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
      status: "pending", attempts: 0, failure: null, createdAt: "2026-12-03T09:30:00Z",
      nextAttemptAt: "2026-12-03T09:30:00Z", finishedAt: null,
    };
    await route.fulfill({ status: 202, json: log({ deliveries: [queued, ...deliveries] }) });
  });
  await page.route(notificationsPath, (route) => route.fulfill({ json: log() }));
  await page.goto("/?view=notifications");

  await page.getByRole("button", { name: "Send test" }).click();
  await expect(page.getByRole("table", { name: "Delivery log" }).getByRole("row").filter({ hasText: "Test message" })).toContainText("Queued");
  expect(posted).toBe(1);
});

test("explains that nothing is sent until the server has a channel, and offers no test", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(notificationsPath, (route) => route.fulfill({ json: log({ settings: null, channels: notSetUp, deliveries: [] }) }));
  await page.goto("/?view=notifications");

  await expect(page.getByRole("button", { name: "Refresh" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Send test" })).toHaveCount(0);
  await expectNotSetUp(page.getByRole("group", { name: "Email and webhook notifications" }), { isOperator: true, inSetupCheck: false });
  await expect(page.locator('[data-status-form="plain"]')).toHaveCount(1);
  await expect(page.getByRole("link", { name: /Open Workspace settings|Open Setup check/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/notifications\.md$/);
  await expect(page.getByRole("region", { name: "How to turn it on" }).getByRole("list", { name: "Steps to turn on email and webhook notifications" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Delivery log" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No messages yet" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Reminders" })).toHaveCount(0);
});

test("filters the delivery log by status on the server and offers the way back to every message", async ({ page }) => {
  await mockSession(page, operator);
  const statuses: (string | null)[] = [];
  await page.route(notificationsPath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    statuses.push(status);
    const shown = status ? deliveries.filter((delivery) => delivery.status === status) : deliveries;
    return route.fulfill({ json: log({ deliveries: shown }) });
  });
  await page.goto("/?view=notifications");
  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=failed$/);
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByRole("row").filter({ hasText: "Priya Shah" }).locator('[data-status-form="failure"]')).toHaveCount(1);
  // Channel health does not follow the filter.
  await expect(page.getByRole("list", { name: "Notification channels" }).locator('[data-status-form="done"]')).toBeVisible();

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Sent", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=sent$/);
  await expect(table.getByRole("row").filter({ hasText: "Scheduled collection incomplete" })).toBeVisible();
  // A filter that matches nothing offers the way back to the whole log.
  await page.route(notificationsPath, (route) => {
    const filtered = new URL(route.request().url()).searchParams.has("status");
    return route.fulfill({ json: log({ deliveries: filtered ? [] : deliveries }) });
  });
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Queued or retrying" }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=pending$/);
  await page.getByRole("button", { name: "Show all" }).click();
  await expect(page).toHaveURL(/\/settings\/notifications$/);
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("All messages");
  expect(statuses).toEqual([null, "failed", "sent"]);
});

test("shows reviewers only their own notification choices, never the workspace channels or delivery log", async ({ page }) => {
  await mockSession(page, reviewer);
  await mockNotificationChoices(page, () => reviewer);
  let reads = 0;
  await page.route(notificationsPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "operator_required" } });
  });
  await page.goto("/?view=notifications");

  await expect(page.getByRole("heading", { name: "Your notifications", exact: true })).toBeVisible();
  await expect(page.getByRole("combobox", { name: "Auditor follow-ups: how it reaches you" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Defaults for members", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Send test" })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Delivery log" })).toHaveCount(0);
  expect(reads).toBe(0);
});

test("shows NotSetUp without a Setup check link for an unconfigured channel while keeping a configured channel and stored history readable", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(notificationsPath, (route) => route.fulfill({
    json: log({
      settings: { ...settings, email: true, webhook: false },
      channels: [
        { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-03T06:30:01Z" },
        { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
      ],
      deliveries: [webhookDelivery],
    }),
  }));
  await page.goto("/notifications");

  await expect(page.getByRole("button", { name: "Send test" })).toBeEnabled();
  const channelList = page.getByRole("list", { name: "Notification channels" });
  await expect(channelList.getByRole("listitem")).toHaveCount(1);
  await expect(channelList.getByRole("listitem").filter({ hasText: "Email" }).locator('[data-status-form="done"]')).toBeVisible();
  const unconfigured = page.getByRole("group", { name: "Webhook" });
  await expectNotSetUp(unconfigured, { isOperator: true, inSetupCheck: false });
  await expect(unconfigured.getByRole("link", { name: /Open Workspace settings|Open Setup check/ })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Delivery log" }).getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();

  // When neither channel is configured, stored historical deliveries still stay readable.
  await page.unroute(notificationsPath);
  await page.route(notificationsPath, (route) => route.fulfill({
    json: log({ settings: null, channels: notSetUp, deliveries: [webhookDelivery] }),
  }));
  await page.goto("/notifications");

  await expect(page.getByRole("button", { name: "Send test" })).toHaveCount(0);
  await expectNotSetUp(page.getByRole("group", { name: "Email and webhook notifications" }), { isOperator: true, inSetupCheck: false });
  await expect(page.getByRole("link", { name: /Open Workspace settings|Open Setup check/ })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Delivery log" }).getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
});

test("keeps the delivery log status filter in the URL across reload and ignores unknown values", async ({ page }) => {
  await mockSession(page, operator);
  const requested: { status: string | null; after: string | null }[] = [];
  await page.route(notificationsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status");
    const after = params.get("after");
    requested.push({ status, after });
    const shown = status ? deliveries.filter((delivery) => delivery.status === status) : deliveries;
    return route.fulfill({ json: log({ deliveries: shown }) });
  });

  await page.goto("/notifications?status=failed");
  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(page).toHaveURL(/\/settings\/notifications\?status=failed$/);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("Failed");
  await expect(table.getByRole("row")).toHaveCount(2);

  await page.reload();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=failed$/);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("Failed");
  await expect(table.getByRole("row")).toHaveCount(2);
  expect(requested).toEqual([{ status: "failed", after: null }, { status: "failed", after: null }]);

  await page.goto("/notifications?status=unknown&after=not-a-number");
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);
  expect(requested.at(-1)).toEqual({ status: null, after: null });
});

test("pages the delivery log with Pagination kept in the URL instead of Show older", async ({ page }) => {
  await mockSession(page, operator);
  const pageOne: Delivery = {
    id: 30, event: "work_digest", channel: "email", recipientMemberId: "daniel-okafor", recipientName: "Daniel Okafor",
    status: "failed", attempts: 3, failure: "timeout", createdAt: "2026-12-03T09:00:00Z", nextAttemptAt: null, finishedAt: null,
  };
  const pageTwo: Delivery = {
    id: 20, event: "collection_incomplete", channel: "webhook", recipientMemberId: null, recipientName: null,
    status: "sent", attempts: 1, failure: null, createdAt: "2026-12-02T09:00:00Z", nextAttemptAt: null, finishedAt: null,
  };
  const pageThree: Delivery = {
    id: 10, event: "work_digest", channel: "email", recipientMemberId: "amara-osei", recipientName: "Amara Osei",
    status: "sent", attempts: 1, failure: null, createdAt: "2026-12-01T09:00:00Z", nextAttemptAt: null, finishedAt: null,
  };
  const queries: { status: string | null; after: string | null }[] = [];
  await page.route(notificationsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const status = params.get("status");
    const after = params.get("after");
    queries.push({ status, after });
    if (after === "999") return route.fulfill({ json: log({ deliveries: [], nextAfter: null }) });
    if (status === "failed") {
      return route.fulfill({ json: log({ deliveries: [pageOne], nextAfter: after ? null : "30" }) });
    }
    if (after === "30") return route.fulfill({ json: log({ deliveries: [pageTwo], nextAfter: "20" }) });
    if (after === "20") return route.fulfill({ json: log({ deliveries: [pageThree], nextAfter: null }) });
    return route.fulfill({ json: log({ deliveries: [pageOne], nextAfter: "30" }) });
  });

  await page.goto("/notifications");
  const table = page.getByRole("table", { name: "Delivery log" });
  const pages = page.getByRole("navigation", { name: "Delivery log pages" });
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Show older" })).toHaveCount(0);
  await expect(pages.locator("input")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: /previous/i })).toBeDisabled();
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=30");

  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=30$/);
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toHaveCount(0);
  await expect(pages.getByRole("link", { name: /previous/i })).toHaveAttribute("href", "/settings/notifications");
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=20");

  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=20$/);
  await expect(table.getByRole("row").filter({ hasText: "Amara Osei" })).toBeVisible();
  await expect(pages.getByRole("button", { name: /next/i })).toBeDisabled();
  await expect(pages.getByRole("link", { name: /previous/i })).toHaveAttribute("href", "/settings/notifications?after=30");

  await pages.getByRole("link", { name: /previous/i }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=30$/);
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();

  // Reloading keeps the cursor in the URL and loads the same page.
  await page.reload();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=30$/);
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
  await expect(pages.getByRole("link", { name: /previous/i })).toHaveAttribute("href", "/settings/notifications");

  // Changing status resets the page cursor and keeps the status on Pagination links.
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=failed$/);
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?status=failed&after=30");

  // An empty later page leads back to the first page while keeping Pagination.
  await page.goto("/notifications?after=999");
  await expect(page.getByRole("link", { name: "Go to the first page", exact: true })).toHaveAttribute("href", "/settings/notifications");
  await expect(pages).toBeVisible();
  expect(queries).toContainEqual({ status: null, after: "30" });
  expect(queries).toContainEqual({ status: null, after: "20" });
  expect(queries).toContainEqual({ status: "failed", after: null });
});

test("keeps loaded deliveries under the warning banner when a page refresh fails and recovers with Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failSecondPage = true;
  await page.route(notificationsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "14") {
      if (failSecondPage) {
        failSecondPage = false;
        return route.fulfill({ status: 500, json: { error: "unavailable" } });
      }
      return route.fulfill({ json: log({ deliveries: [webhookDelivery], nextAfter: null }) });
    }
    return route.fulfill({ json: log({ deliveries: [deliveries[0]!], nextAfter: "14" }) });
  });

  await page.goto("/notifications");
  const table = page.getByRole("table", { name: "Delivery log" });
  const pages = page.getByRole("navigation", { name: "Delivery log pages" });
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();

  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=14$/);
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  // The previous page stays visible under the refresh-failure banner.
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();

  await page.getByRole("button", { name: "Retry" }).click();
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
});

test("clears the status filter and keeps pagination in sync when a retried test send settles after the filter changed", async ({ page }) => {
  await mockSession(page, operator);
  const queued: Delivery = {
    id: 40, event: "test", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "pending", attempts: 0, failure: null, createdAt: "2026-12-03T09:30:00Z",
    nextAttemptAt: "2026-12-03T09:30:00Z", finishedAt: null,
  };
  let posted = 0;
  let queuedTest = false;
  let markRetryStarted = () => {};
  const retryStarted = new Promise<void>((resolve) => { markRetryStarted = resolve; });
  let releaseRetry = () => {};
  const retryReleased = new Promise<void>((resolve) => { releaseRetry = resolve; });

  await page.route(testPath, async (route) => {
    posted += 1;
    if (posted === 1) {
      await route.fulfill({ status: 500, json: { error: "unavailable" } });
      return;
    }
    markRetryStarted();
    await retryReleased;
    queuedTest = true;
    await route.fulfill({ status: 202, json: log({ deliveries: [queued, ...deliveries], nextAfter: "30" }) });
  });
  await page.route(notificationsPath, (route) => {
    const status = new URL(route.request().url()).searchParams.get("status");
    const all = queuedTest ? [queued, ...deliveries] : deliveries;
    const shown = status ? all.filter((delivery) => delivery.status === status) : all;
    return route.fulfill({ json: log({ deliveries: shown, nextAfter: status ? null : "30" }) });
  });

  await page.goto("/notifications");
  const table = page.getByRole("table", { name: "Delivery log" });
  const pages = page.getByRole("navigation", { name: "Delivery log pages" });
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=30");

  await page.getByRole("button", { name: "Send test" }).click();
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();

  await retry.click();
  await retryStarted;

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Failed", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?status=failed$/);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("Failed");
  await expect(table.getByRole("row")).toHaveCount(2);

  releaseRetry();
  await expect(page).toHaveURL(/\/settings\/notifications$/);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("All messages");
  await expect(table.getByRole("row").filter({ hasText: "Test message" })).toContainText("Queued");
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=30");
  expect(posted).toBe(2);
});

test("clears the page cursor and keeps pagination in sync when an in-flight test send settles after paging", async ({ page }) => {
  await mockSession(page, operator);
  const queued: Delivery = {
    id: 40, event: "test", channel: "email", recipientMemberId: "priya-shah", recipientName: "Priya Shah",
    status: "pending", attempts: 0, failure: null, createdAt: "2026-12-03T09:30:00Z",
    nextAttemptAt: "2026-12-03T09:30:00Z", finishedAt: null,
  };
  let queuedTest = false;
  let markSendStarted = () => {};
  const sendStarted = new Promise<void>((resolve) => { markSendStarted = resolve; });
  let releaseSend = () => {};
  const sendReleased = new Promise<void>((resolve) => { releaseSend = resolve; });

  await page.route(testPath, async (route) => {
    markSendStarted();
    await sendReleased;
    queuedTest = true;
    await route.fulfill({ status: 202, json: log({ deliveries: [queued, deliveries[0]!], nextAfter: "30" }) });
  });
  await page.route(notificationsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "30") {
      return route.fulfill({ json: log({ deliveries: [webhookDelivery], nextAfter: "20" }) });
    }
    const pageOne = queuedTest ? [queued, deliveries[0]!] : [deliveries[0]!];
    return route.fulfill({ json: log({ deliveries: pageOne, nextAfter: "30" }) });
  });

  await page.goto("/notifications");
  const table = page.getByRole("table", { name: "Delivery log" });
  const pages = page.getByRole("navigation", { name: "Delivery log pages" });
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=30");

  await page.getByRole("button", { name: "Send test" }).click();
  await sendStarted;

  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/\/settings\/notifications\?after=30$/);
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toHaveCount(0);

  releaseSend();
  await expect(page).toHaveURL(/\/settings\/notifications$/);
  await expect(table.getByRole("row").filter({ hasText: "Test message" })).toContainText("Queued");
  await expect(table.getByRole("row").filter({ hasText: "Daniel Okafor" })).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toHaveCount(0);
  await expect(pages.getByRole("link", { name: /next/i })).toHaveAttribute("href", "/settings/notifications?after=30");
});

test("falls back to page 1 when the URL after cursor exceeds i64 max while allowing the largest valid cursor", async ({ page }) => {
  await mockSession(page, operator);
  const maxCursor = "9223372036854775807";
  const requested: (string | null)[] = [];
  await page.route(notificationsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    requested.push(after);
    if (after !== null && (!/^[1-9][0-9]*$/.test(after) || BigInt(after) > BigInt(maxCursor))) {
      return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    }
    if (after === maxCursor) {
      return route.fulfill({ json: log({ deliveries: [webhookDelivery], nextAfter: null }) });
    }
    return route.fulfill({ json: log({ deliveries, nextAfter: "30" }) });
  });

  const table = page.getByRole("table", { name: "Delivery log" });

  await page.goto("/notifications?after=99999999999999999999");
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);
  await expect(page.getByRole("heading", { name: "Could not load notifications" })).toHaveCount(0);

  await page.goto("/notifications?after=9223372036854775808");
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);
  await expect(page.getByRole("heading", { name: "Could not load notifications" })).toHaveCount(0);

  await page.goto(`/notifications?after=${maxCursor}`);
  await expect(table.getByRole("row").filter({ hasText: "Webhook endpoint" })).toBeVisible();
  expect(requested).toEqual([null, null, maxCursor]);
});

test("shows the retrying delivery's failure reason and next attempt time within reach at every width", async ({ page }) => {
  await mockSession(page, operator);
  const retryingDelivery: Delivery = {
    id: 14,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "amara-osei",
    recipientName: "Amara Osei",
    status: "pending",
    attempts: 1,
    failure: "rejected",
    createdAt: "2026-12-03T07:00:04Z",
    nextAttemptAt: "2026-12-03T07:05:04Z",
    finishedAt: null,
  };
  await page.route(notificationsPath, (route) => route.fulfill({ json: log({ deliveries: [retryingDelivery, deliveries[1]!, webhookDelivery] }) }));
  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();
  const row = table.getByRole("row").filter({ hasText: "Amara Osei" });
  const selfRow = table.getByRole("row").filter({ hasText: "Priya Shah" });
  const withinReach = async () => {
    await table.scrollIntoViewIfNeeded();
    await expect(row.getByText("Retrying")).toBeInViewport({ ratio: 1 });
    await expect(row.getByText(/Refused by the receiving server.*1 attempt/)).toBeInViewport({ ratio: 1 });
    await expect(row.getByText(/Next attempt/)).toBeInViewport({ ratio: 1 });
    await expect(row.getByText("3 Dec 2026, 07:05 UTC")).toBeInViewport({ ratio: 1 });
    await expect(selfRow.getByText(/\bYou\b/)).toBeVisible();
    await expect(row.getByText(/\bYou\b/)).toHaveCount(0);
    for (const header of await table.getByRole("columnheader").all()) {
      await expect(header).toBeInViewport({ ratio: 1 });
    }
  };
  await withinReach();
  // Below 640 px the log folds its columns into one Message column.
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(table.getByRole("columnheader")).toHaveCount(1);
  await withinReach();
});
