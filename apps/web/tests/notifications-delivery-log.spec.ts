import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockNotificationChoices } from "./support/notificationChoices";

type Notifications = components["schemas"]["Notifications"];
type Delivery = components["schemas"]["Delivery"];
type ChannelHealth = components["schemas"]["ChannelHealth"];

const notificationsPath = /\/api\/notifications(?:\?|$)/;
const testPath = /\/api\/notifications\/test$/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const settings: NonNullable<Notifications["settings"]> = {
  email: true,
  webhook: true,
  dueSoonDays: 7,
  digestHourUtc: 8,
  maxAttempts: 3,
  retrySeconds: 300,
};

const channels: ChannelHealth[] = [
  { channel: "email", health: "connected", lastStatus: "sent", lastFailure: null, lastAttemptAt: "2026-12-09T08:00:00Z" },
  { channel: "webhook", health: "needs_attention", lastStatus: "pending", lastFailure: "timeout", lastAttemptAt: "2026-12-09T07:30:00Z" },
];

const populatedDeliveries: Delivery[] = [
  {
    id: 50,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "priya-shah",
    recipientName: "Priya Shah",
    status: "sent",
    attempts: 1,
    failure: null,
    createdAt: "2026-12-09T08:00:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-09T08:00:01Z",
  },
  {
    id: 49,
    event: "collection_incomplete",
    channel: "webhook",
    recipientMemberId: null,
    recipientName: null,
    status: "pending",
    attempts: 2,
    failure: "timeout",
    createdAt: "2026-12-09T07:30:00Z",
    nextAttemptAt: "2026-12-09T07:35:00Z",
    finishedAt: null,
  },
  {
    id: 48,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "devon-brooks",
    recipientName: "Devon Brooks (Engineering)",
    status: "failed",
    attempts: 3,
    failure: "unreachable",
    createdAt: "2026-12-08T08:00:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-08T08:15:00Z",
  },
  {
    id: 47,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "alex-rivera",
    recipientName: "Alex Rivera",
    status: "suppressed",
    attempts: 0,
    failure: "no_contact_address",
    createdAt: "2026-12-08T08:00:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-08T08:00:00Z",
  },
  {
    id: 46,
    event: "collection_incomplete",
    channel: "webhook",
    recipientMemberId: null,
    recipientName: null,
    status: "sent",
    attempts: 1,
    failure: null,
    createdAt: "2026-12-07T14:22:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-07T14:22:01Z",
  },
  {
    id: 45,
    event: "test",
    channel: "email",
    recipientMemberId: "priya-shah",
    recipientName: "Priya Shah",
    status: "sent",
    attempts: 1,
    failure: null,
    createdAt: "2026-12-06T11:10:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-06T11:10:01Z",
  },
  {
    id: 44,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "daniel-okafor",
    recipientName: "Daniel Okafor",
    status: "sent",
    attempts: 1,
    failure: null,
    createdAt: "2026-12-05T08:00:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-05T08:00:01Z",
  },
  {
    id: 43,
    event: "work_digest",
    channel: "email",
    recipientMemberId: "amara-osei",
    recipientName: "Amara Osei",
    status: "sent",
    attempts: 1,
    failure: null,
    createdAt: "2026-12-04T08:00:00Z",
    nextAttemptAt: null,
    finishedAt: "2026-12-04T08:00:01Z",
  },
];

function makeLog(overrides: Partial<Notifications> = {}): Notifications {
  return {
    access: operator,
    settings,
    channels,
    deliveries: populatedDeliveries,
    nextAfter: null,
    ...overrides,
  };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockNotificationChoices(page, () => operator);
}

test("shows only the failure banner's Retry button on initial load and refresh errors", async ({ page }) => {
  await mockSession(page);
  let calls = 0;
  await page.route(notificationsPath, (route) => {
    calls += 1;
    if (calls === 1 || calls === 3) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({ json: makeLog() });
  });
  await page.goto("/notifications");

  // Initial load error: only the error banner's Retry is shown, never a duplicate Refresh button.
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toHaveCount(1);
  await expect(retry).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh" })).toHaveCount(0);

  await retry.click();
  await expect(page.getByRole("table", { name: "Delivery log" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh" })).toHaveCount(1);

  // Refresh error: again only the failure's Retry is shown while in error.
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(retry).toHaveCount(1);
  await expect(retry).toBeVisible();
  await expect(page.getByRole("button", { name: "Refresh" })).toHaveCount(0);

  await retry.click();
  await expect(retry).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Refresh" })).toHaveCount(1);
});

test("clears Send test feedback on refresh, navigation, and workspace switch, keeps sent recipients, and blocks dismissing error Retry", async ({ page }) => {
  const secondWorkspace: WorkspaceAccess = { workspaceId: "southwind", memberId: "sam-patel", role: "operator" };
  const emailOnlySettings: NonNullable<Notifications["settings"]> = { ...settings, email: true, webhook: false };
  const webhookOnlySettings: NonNullable<Notifications["settings"]> = { ...settings, email: false, webhook: true };
  const emailOnlyChannels: ChannelHealth[] = [
    channels[0]!,
    { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
  ];
  const webhookOnlyChannels: ChannelHealth[] = [
    { channel: "email", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
    channels[1]!,
  ];
  const queued: Delivery = {
    id: 99,
    event: "test",
    channel: "email",
    recipientMemberId: "priya-shah",
    recipientName: "Priya Shah",
    status: "pending",
    attempts: 0,
    failure: null,
    createdAt: "2026-12-09T20:55:00Z",
    nextAttemptAt: "2026-12-09T20:55:00Z",
    finishedAt: null,
  };

  let currentAccess: WorkspaceAccess | null = operator;
  let failSendTest = false;

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockNotificationChoices(page, () => currentAccess);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => {
    const method = route.request().method();
    if (method === "DELETE") {
      currentAccess = null;
      return route.fulfill({ status: 204 });
    }
    if (method === "POST") {
      currentAccess = secondWorkspace;
      return route.fulfill({ status: 204 });
    }
    return route.fulfill(
      currentAccess
        ? { json: currentAccess }
        : { status: 401, json: { error: "sign_in_required" } },
    );
  });
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess ?? operator, controls: [], nextBefore: null, hasMore: false, owners: [] } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: currentAccess ?? operator, packs: [], nextBefore: null } }));
  await page.route(notificationsPath, (route) => {
    if (!currentAccess) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    const status = new URL(route.request().url()).searchParams.get("status");
    if (currentAccess.workspaceId === secondWorkspace.workspaceId) {
      return route.fulfill({
        json: makeLog({
          access: secondWorkspace,
          settings: webhookOnlySettings,
          channels: webhookOnlyChannels,
          deliveries: [],
        }),
      });
    }
    // Filtering by status returns updated server settings to verify the queued banner keeps the sent recipients.
    const activeSettings = status === "sent" ? webhookOnlySettings : emailOnlySettings;
    const activeChannels = status === "sent" ? webhookOnlyChannels : emailOnlyChannels;
    return route.fulfill({
      json: makeLog({
        access: currentAccess,
        settings: activeSettings,
        channels: activeChannels,
      }),
    });
  });
  await page.route(testPath, (route) => {
    if (failSendTest) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({
      status: 202,
      json: makeLog({
        access: currentAccess ?? operator,
        settings: emailOnlySettings,
        channels: emailOnlyChannels,
        deliveries: [queued, ...populatedDeliveries],
      }),
    });
  });

  await page.goto("/notifications");
  const main = page.getByRole("main");
  const statusBanner = main.locator('[role="status"]').filter({ hasText: /test/i });
  const errorAlert = main.getByRole("alert").filter({ hasText: /\S/ });
  const dismissButton = main.getByRole("button", { name: /dismiss/i });

  // 1. Queued banner names the recipients of the send that was made and stays dismissable.
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(statusBanner).toHaveCount(1);
  await expect(statusBanner).toContainText(/email/i);
  await expect(statusBanner).not.toContainText(/webhook/i);
  await expect(dismissButton).toHaveCount(1);

  // Even if newer reads show changed settings, the queued banner keeps the sent recipients.
  await page.getByRole("combobox", { name: "Status" }).click();
  await page.getByRole("option", { name: "Sent", exact: true }).click();
  await expect(page).toHaveURL(/status=sent/);
  await expect(statusBanner).toContainText(/email/i);
  await expect(statusBanner).not.toContainText(/webhook/i);

  // 2. Refresh clears the queued banner.
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(statusBanner).toHaveCount(0);

  // 3. Leaving Notifications and coming back in-app clears the banner.
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(statusBanner).toHaveCount(1);
  const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  const closeSettings = page.getByRole("button", { name: "Close settings", exact: true });
  await closeSettings.click();
  await nav.getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await page
    .getByRole("navigation", { name: "Settings sections", exact: true })
    .getByRole("link", { name: "Notifications", exact: true })
    .click();
  await expect(page.getByRole("table", { name: "Delivery log" })).toBeVisible();
  await expect(statusBanner).toHaveCount(0);

  // 4. Switching workspace clears any undismissed Send test banner instead of leaking it across workspaces.
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(statusBanner).toHaveCount(1);
  await closeSettings.click();
  await nav.getByRole("button", { name: "Operator" }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
  await page.getByLabel("Sign-in link or code").fill("southwind-code");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Controls", exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Settings", exact: true }).click();
  await page
    .getByRole("navigation", { name: "Settings sections", exact: true })
    .getByRole("link", { name: "Notifications", exact: true })
    .click();
  await expect(page.getByRole("heading", { level: 1, name: "Notifications", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Delivery log" })).toContainText(/webhook/i);
  await expect(statusBanner).toHaveCount(0);

  // 5. Failed Send test shows an error banner with Retry that is NOT dismissable, Retry recovers with queued status, and Refresh clears errors.
  failSendTest = true;
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(errorAlert).toHaveCount(1);
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(dismissButton).toHaveCount(0);

  failSendTest = false;
  await retry.click();
  await expect(errorAlert).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Delivery log" }).getByRole("row").filter({ hasText: "Queued" })).toBeVisible();
  await expect(statusBanner).toHaveCount(1);

  failSendTest = true;
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(errorAlert).toHaveCount(1);
  await page.getByRole("button", { name: "Refresh" }).click();
  await expect(errorAlert).toHaveCount(0);
});

test("names the Send test recipients for email-only, webhook-only, and combined settings", async ({ page }) => {
  await mockSession(page);
  const cases = [
    { label: "email only", email: true, webhook: false, expectEmail: true, expectWebhook: false },
    { label: "webhook only", email: false, webhook: true, expectEmail: false, expectWebhook: true },
    { label: "both channels", email: true, webhook: true, expectEmail: true, expectWebhook: true },
  ] as const;

  let activeSettings: NonNullable<Notifications["settings"]> = settings;
  let activeChannels: ChannelHealth[] = channels;
  let queued: Delivery = populatedDeliveries[0]!;
  await page.route(notificationsPath, (route) =>
    route.fulfill({ json: makeLog({ settings: activeSettings, channels: activeChannels, deliveries: [] }) }));
  await page.route(testPath, (route) =>
    route.fulfill({ status: 202, json: makeLog({ settings: activeSettings, channels: activeChannels, deliveries: [queued] }) }));

  for (const [index, config] of cases.entries()) {
    activeSettings = {
      ...settings,
      email: config.email,
      webhook: config.webhook,
    };
    activeChannels = [
      config.email
        ? channels[0]!
        : { channel: "email", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
      config.webhook
        ? channels[1]!
        : { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
    ];
    queued = {
      id: 101 + index,
      event: "test",
      channel: config.email ? "email" : "webhook",
      recipientMemberId: config.email ? "priya-shah" : null,
      recipientName: config.email ? "Priya Shah" : null,
      status: "pending",
      attempts: 0,
      failure: null,
      createdAt: "2026-12-09T20:55:00Z",
      nextAttemptAt: "2026-12-09T20:55:00Z",
      finishedAt: null,
    };

    if (index === 0) {
      await page.goto("/notifications");
    } else {
      await page.getByRole("button", { name: "Refresh" }).click();
    }
    const logRegion = page.getByRole("region", { name: "Delivery log" });
    await expect(logRegion).toBeVisible();

    // Before sending, the Delivery log intro cue names only the active channels.
    if (config.expectEmail) {
      await expect(logRegion).toContainText(/email/i);
    } else {
      await expect(logRegion).not.toContainText(/email/i);
    }
    if (config.expectWebhook) {
      await expect(logRegion).toContainText(/webhook/i);
    } else {
      await expect(logRegion).not.toContainText(/webhook/i);
    }

    // After sending, the queued status banner names the same active recipients and can be dismissed.
    await page.getByRole("button", { name: "Send test" }).click();
    const banner = page.getByRole("main").locator('[role="status"]').filter({ hasText: /test/i }).first();
    await expect(banner).toBeVisible();
    if (config.expectEmail) {
      await expect(banner).toContainText(/email/i);
    } else {
      await expect(banner).not.toContainText(/email/i);
    }
    if (config.expectWebhook) {
      await expect(banner).toContainText(/webhook/i);
    } else {
      await expect(banner).not.toContainText(/webhook/i);
    }
    const dismiss = page.getByRole("main").getByRole("button", { name: /dismiss/i });
    await expect(dismiss).toHaveCount(1);
    await dismiss.click();
    await expect(banner).toHaveCount(0);
  }
});

test("decodes policy acknowledgement reminders and unknown delivery kinds without breaking the log", async ({ page }) => {
  await mockSession(page);
  const deliveriesWithReminderAndUnknown: Delivery[] = [
    {
      id: 62,
      event: "policy_acknowledgement_reminder",
      channel: "email",
      recipientMemberId: "amara-osei",
      recipientName: "Amara Osei",
      status: "sent",
      attempts: 1,
      failure: null,
      createdAt: "2026-12-11T09:15:00Z",
      nextAttemptAt: null,
      finishedAt: "2026-12-11T09:15:02Z",
    },
    {
      id: 61,
      event: "future_notification_event",
      channel: "webhook",
      recipientMemberId: "daniel-okafor",
      recipientName: "Daniel Okafor",
      status: "sent",
      attempts: 1,
      failure: null,
      createdAt: "2026-12-11T09:10:00Z",
      nextAttemptAt: null,
      finishedAt: "2026-12-11T09:10:01Z",
    },
    populatedDeliveries[0]!,
  ];
  await page.route(notificationsPath, (route) =>
    route.fulfill({ json: makeLog({ deliveries: deliveriesWithReminderAndUnknown }) }));

  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();
  await expect(page.getByRole("heading", { name: "Could not load notifications" })).toHaveCount(0);
  await expect(table.getByRole("row")).toHaveCount(deliveriesWithReminderAndUnknown.length + 1);

  const reminderRow = table.getByRole("row").filter({ hasText: "Amara Osei" });
  await expect(reminderRow).toContainText("Policy acknowledgement reminder");
  await expect(reminderRow).not.toContainText("policy_acknowledgement_reminder");

  const unknownRow = table.getByRole("row").filter({ hasText: "Daniel Okafor" });
  await expect(unknownRow).toBeVisible();
  await expect(unknownRow.getByRole("cell").first()).toContainText(/\S/);
  await expect(unknownRow).not.toContainText("future_notification_event");

  await expect(table.getByRole("row").filter({ hasText: "Priya Shah" })).toContainText("Digest");
});

test("the delivery log shows every column whole at laptop and tablet widths, the time each message was created included", { tag: "@tablet" }, async ({ page }) => {
  await mockSession(page);
  await page.route(notificationsPath, (route) => route.fulfill({ json: makeLog() }));
  // Chromium at 1440 checks the laptop width the log once cut at, the tablet project its own width.
  const width = page.viewportSize()!.width >= 1024 ? 1024 : page.viewportSize()!.width;
  await page.setViewportSize({ width, height: 900 });
  await page.goto("/notifications");
  const log = page.getByRole("table", { name: "Delivery log", exact: true });
  await expect(log.getByRole("row")).toHaveCount(populatedDeliveries.length + 1);

  // Nothing the log draws reaches past the edge of the box that shows it: a column the box cuts off is lost,
  // because the box clips instead of scrolling. A column name kept only for screen readers (a stacked list's header)
  // is clipped to one pixel and draws nothing, so it is not counted.
  const cut = await log.evaluate((table) => {
    let box: Element = table;
    while (box.parentElement && getComputedStyle(box.parentElement).overflowX === "visible") box = box.parentElement;
    const shown = (box.parentElement ?? box).getBoundingClientRect();
    return [...table.querySelectorAll("th, td, th *, td *")]
      .filter((element) => element.childElementCount === 0 && element.textContent?.trim())
      .map((element) => ({ text: element.textContent!.trim(), box: element.getBoundingClientRect() }))
      .filter(({ box: drawn }) => drawn.width > 1 || drawn.height > 1)
      .filter(({ box: drawn }) => drawn.right > shown.right + 1 || drawn.left < shown.left - 1)
      .map(({ text, box: drawn }) => `${text} at ${Math.round(drawn.left)}–${Math.round(drawn.right)} px, shown ${Math.round(shown.left)}–${Math.round(shown.right)} px`);
  });
  expect(cut, `cut off at ${width} px`).toEqual([]);
  expect(await page.evaluate(() => document.documentElement.scrollWidth), "the page does not scroll sideways").toBeLessThanOrEqual(width);
  const first = log.getByRole("row").nth(1);
  await expect(first.locator("time")).toHaveAttribute("datetime", /^2026-12-09/);
  await expect(first.locator("time")).toBeVisible();
});
