import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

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
}

async function boxesOverlap(a: Locator, b: Locator): Promise<boolean> {
  const [boxA, boxB] = await Promise.all([a.boundingBox(), b.boundingBox()]);
  expect(boxA).not.toBeNull();
  expect(boxB).not.toBeNull();
  if (!boxA || !boxB) return true;
  return (
    boxA.x < boxB.x + boxB.width
    && boxA.x + boxA.width > boxB.x
    && boxA.y < boxB.y + boxB.height
    && boxA.y + boxA.height > boxB.y
  );
}

test("sizes delivery log columns to content, keeps narrow rows compact, and aligns delivery status forms with Channels", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
  await page.route(notificationsPath, (route) => route.fulfill({ json: makeLog() }));
  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();

  const viewportWidth = page.viewportSize()?.width ?? 1440;
  if (viewportWidth >= 640) {
    const widths = await table.evaluate((el) => {
      const headers = Array.from(el.querySelectorAll("thead th"));
      const map: Record<string, number> = {};
      for (const th of headers) {
        map[(th.textContent ?? "").trim()] = th.getBoundingClientRect().width;
      }
      const collectionRow = Array.from(el.querySelectorAll("tbody tr"))
        .find((tr) => tr.textContent?.includes("Scheduled collection incomplete"));
      const msgCell = collectionRow?.querySelector("td");
      const msgText = msgCell?.firstElementChild ?? msgCell;
      let messageLines = 0;
      if (msgText) {
        const range = document.createRange();
        range.selectNodeContents(msgText);
        const lineTops = new Set(
          Array.from(range.getClientRects())
            .filter((rect) => rect.width > 0 && rect.height > 0)
            .map((rect) => Math.round(rect.top / 4)),
        );
        messageLines = lineTops.size;
      }
      const scroller = el.parentElement;
      return {
        map,
        totalWidth: el.getBoundingClientRect().width,
        messageLines,
        overflow: el.scrollWidth - (scroller ? scroller.clientWidth : el.clientWidth),
      };
    });
    expect(widths.map.Status).toBeGreaterThan(widths.map.Channel!);
    expect(widths.map.Status).toBeGreaterThan(widths.map.Created!);
    expect(widths.map.Message).toBeGreaterThan(widths.map.Channel!);
    expect(widths.map.Message).toBeGreaterThan(widths.map.Created!);
    expect(widths.map.Status! + widths.map.Message!).toBeGreaterThan(widths.totalWidth / 2);
    expect(widths.messageLines).toBeGreaterThan(0);
    expect(widths.messageLines).toBeLessThanOrEqual(2);
    expect(widths.overflow).toBeLessThanOrEqual(1);
  } else {
    const narrowAudit = await table.evaluate((el) => {
      const cells = Array.from(el.querySelectorAll("tbody tr td"));
      const maxLayers = Math.max(
        ...cells.map((td) => {
          const itemLines = td.firstElementChild;
          return itemLines ? itemLines.children.length : 0;
        }),
      );
      return {
        maxLayers,
        pageOverflow: document.documentElement.scrollWidth - window.innerWidth,
      };
    });
    expect(narrowAudit.maxLayers).toBeLessThanOrEqual(3);
    expect(narrowAudit.pageOverflow).toBeLessThanOrEqual(1);
  }

  // Delivery statuses share Channels' icon-based tone family (no status dots).
  const sentRow = table.getByRole("row").filter({ hasText: "Daniel Okafor" });
  const retryingRow = table.getByRole("row").filter({ hasText: "No answer in time" });
  const failedRow = table.getByRole("row").filter({ hasText: "Devon Brooks" });
  await expect(sentRow.locator('[data-status-form="on"]')).toHaveCount(1);
  await expect(retryingRow.locator('[data-status-form="attention"]')).toHaveCount(1);
  await expect(failedRow.locator('[data-status-form="failure"]')).toHaveCount(1);
  await expect(table.locator('[data-status-form="done"], [data-status-form="progress"]')).toHaveCount(0);

  const axe = await scanAccessibility(page, (builder) => builder.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(axe.violations.map(({ id }) => id)).toEqual([]);
});

test("marks the signed-in member as You in the delivery log", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await page.route(notificationsPath, (route) => route.fulfill({ json: makeLog() }));
  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();

  const selfRow = table.getByRole("row").filter({ hasText: "Priya Shah" }).first();
  const otherRow = table.getByRole("row").filter({ hasText: "Daniel Okafor" });
  await expect(selfRow.getByText(/\bYou\b/)).toBeVisible();
  await expect(otherRow.getByText(/\bYou\b/)).toHaveCount(0);
});

test("shows labelled pagination that moves between delivery log pages", async ({ page }) => {
  await mockSession(page);
  await page.route(notificationsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (after === "48") {
      return route.fulfill({ json: makeLog({ deliveries: populatedDeliveries.slice(3, 6), nextAfter: null }) });
    }
    return route.fulfill({ json: makeLog({ deliveries: populatedDeliveries.slice(0, 3), nextAfter: "48" }) });
  });
  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  const pages = page.getByRole("navigation", { name: "Delivery log pages" });
  await expect(pages).toBeVisible();

  // Shared cursor pagination exposes Previous and Next labels without a page-number input box.
  await expect(pages.locator("input")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: /previous/i })).toBeDisabled();
  const nextLink = pages.getByRole("link", { name: /next/i });
  await expect(nextLink).toBeVisible();

  await nextLink.click();
  await expect(page).toHaveURL(/after=48/);
  await expect(table.getByRole("row").filter({ hasText: "Alex Rivera" })).toBeVisible();
  await expect(pages.getByRole("button", { name: /next/i })).toBeDisabled();
  const previousLink = pages.getByRole("link", { name: /previous/i });
  await expect(previousLink).toBeVisible();

  await previousLink.click();
  await expect(table.getByRole("row").filter({ hasText: "Devon Brooks" })).toBeVisible();
  await expect(pages.getByRole("button", { name: /previous/i })).toBeDisabled();
});

test("shows test-send feedback without overlapping the delivery log table", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page);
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
  let attempts = 0;
  await page.route(notificationsPath, (route) => route.fulfill({ json: makeLog() }));
  await page.route(testPath, (route) => {
    attempts += 1;
    if (attempts === 1) {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    return route.fulfill({ status: 202, json: makeLog({ deliveries: [queued, ...populatedDeliveries] }) });
  });
  await page.goto("/notifications");

  const main = page.getByRole("main");
  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();

  // Failed Send test renders inline with Retry, no dismiss button, and never covers the log.
  await page.getByRole("button", { name: "Send test" }).click();
  const errorAlert = main.getByRole("alert").filter({ hasText: /\S/ }).first();
  await expect(errorAlert).toBeVisible();
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(main.getByRole("button", { name: /dismiss/i })).toHaveCount(0);
  await table.scrollIntoViewIfNeeded();
  expect(await boxesOverlap(errorAlert, table)).toBe(false);
  expect(await boxesOverlap(retry, table)).toBe(false);

  // Retrying succeeds and renders the queued status banner without covering the log.
  await retry.click();
  await expect(errorAlert).toHaveCount(0);
  await expect(table.getByRole("row").filter({ hasText: "Queued" })).toBeVisible();

  // Check whichever feedback surface rendered (inline status banner in main or floating toast).
  const inlineFeedback = main.locator('[role="status"]').filter({ hasText: /test/i }).first();
  const floatingToast = page.locator("[data-toast-id]").first();
  const feedback = inlineFeedback.or(floatingToast).first();
  await expect(feedback).toBeVisible();
  await table.scrollIntoViewIfNeeded();
  expect(await boxesOverlap(feedback, table)).toBe(false);
});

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
  await nav.getByRole("button", { name: "Operator", exact: true }).click();
  await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
  await expect(page.getByLabel("Access code")).toBeVisible();
  await page.getByLabel("Access code").fill("southwind-code");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Notifications", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Delivery log" })).toContainText(/webhook/i);
  await expect(statusBanner).toHaveCount(0);

  // 5. Failed Send test shows an error banner with Retry that is NOT dismissable, and Refresh clears it.
  failSendTest = true;
  await page.getByRole("button", { name: "Send test" }).click();
  await expect(errorAlert).toHaveCount(1);
  await expect(main.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(dismissButton).toHaveCount(0);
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

  for (const config of cases) {
    const activeSettings: NonNullable<Notifications["settings"]> = {
      ...settings,
      email: config.email,
      webhook: config.webhook,
    };
    const activeChannels: ChannelHealth[] = [
      config.email
        ? channels[0]!
        : { channel: "email", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
      config.webhook
        ? channels[1]!
        : { channel: "webhook", health: "not_set_up", lastStatus: null, lastFailure: null, lastAttemptAt: null },
    ];
    const queued: Delivery = {
      id: 101,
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

    await page.unroute(notificationsPath);
    await page.unroute(testPath);
    await page.route(notificationsPath, (route) =>
      route.fulfill({ json: makeLog({ settings: activeSettings, channels: activeChannels, deliveries: [] }) }));
    await page.route(testPath, (route) =>
      route.fulfill({ status: 202, json: makeLog({ settings: activeSettings, channels: activeChannels, deliveries: [queued] }) }));

    await page.goto("/notifications");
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
