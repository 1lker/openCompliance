import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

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

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

test("shows an operator the channels, reminder settings and every delivery by person and status", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(notificationsPath, (route) => route.fulfill({ json: log() }));
  await page.goto("/?view=notifications");

  await expect(page.getByRole("heading", { name: "Notifications", level: 1 })).toBeVisible();
  const channels = page.getByRole("list", { name: "Notification channels" });
  await expect(channels.getByRole("listitem").filter({ hasText: "Email" }).locator('[data-status-form="attention"]')).toBeVisible();
  await expect(channels.getByRole("listitem").filter({ hasText: "Webhook" }).locator('[data-status-form="on"]')).toBeVisible();
  await expect(page.getByText("Within 3 days")).toBeVisible();

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();
  const retrying = table.getByRole("row").filter({ hasText: "Daniel Okafor" });
  await expect(retrying).toContainText("Retrying");
  await expect(retrying).toContainText("Server unreachable");
  await expect(retrying.locator("time").first()).toBeVisible();
  await expect(table.getByRole("row").filter({ hasText: "Amara Osei" })).toContainText("No contact email");
  await expect(table).not.toContainText("daniel-okafor");
  await expect(page.getByText(/\d{4}-\d{2}-\d{2}/)).toHaveCount(0);
  await expect(page.getByText(/%/)).toHaveCount(0);
  await expectAccessible(page);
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

test("explains that nothing is sent until the server has a channel, and offers no test", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(notificationsPath, (route) => route.fulfill({ json: log({ settings: null, channels: notSetUp, deliveries: [] }) }));
  await page.goto("/?view=notifications");

  await expect(page.getByRole("button", { name: "Send test" })).toBeDisabled();
  const channels = page.getByRole("list", { name: "Notification channels" });
  await expect(channels.locator('[data-status-form="plain"]')).toHaveCount(2);
  await expect(page.getByRole("heading", { name: "No messages yet" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Reminders" })).toHaveCount(0);
  await expectAccessible(page);
});

test("filters the delivery log by status on the server and offers the way back to every message", { tag: "@matrix" }, async ({ page }) => {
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
  await expect(table.getByRole("row")).toHaveCount(2);
  await expect(table.getByRole("row").filter({ hasText: "Priya Shah" }).locator('[data-status-form="failure"]')).toHaveCount(1);
  // Channel health does not follow the filter.
  await expect(page.getByRole("list", { name: "Notification channels" }).locator('[data-status-form="on"]')).toBeVisible();

  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Sent", exact: true }).click();
  // A filter that matches nothing offers the way back to the whole log.
  await page.route(notificationsPath, (route) => {
    const filtered = new URL(route.request().url()).searchParams.has("status");
    return route.fulfill({ json: log({ deliveries: filtered ? [] : deliveries }) });
  });
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Queued or retrying" }).click();
  await page.getByRole("button", { name: "Show all" }).click();
  await expect(table.getByRole("row")).toHaveCount(deliveries.length + 1);
  await expect(page.getByRole("combobox", { name: "Status" })).toContainText("All messages");
  expect(statuses).toEqual([null, "failed", "sent"]);
  await expectAccessible(page);
});

test("keeps notifications away from reviewers", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(notificationsPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "operator_required" } });
  });
  await page.goto("/?view=notifications");

  await expect(page.getByRole("link", { name: "Notifications" })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Delivery log" })).toHaveCount(0);
  expect(reads).toBe(0);
});
