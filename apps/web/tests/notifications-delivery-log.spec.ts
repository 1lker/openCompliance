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
      const scroller = el.parentElement;
      return {
        map,
        overflow: el.scrollWidth - (scroller ? scroller.clientWidth : el.clientWidth),
      };
    });
    expect(widths.map.Status).toBeGreaterThan(widths.map.Channel!);
    expect(widths.map.Message).toBeGreaterThan(widths.map.Channel!);
    expect(widths.map.Status).toBeGreaterThan(widths.map.Message!);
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

test("marks the signed-in member as You in the delivery log", { tag: "@matrix" }, async ({ page }) => {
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

test("shows labelled pagination that moves between delivery log pages", { tag: "@matrix" }, async ({ page }) => {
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

  // Labelled pagination displays visible text and the active page number rather than bare chevrons.
  const initialText = (await pages.innerText()).trim();
  expect(initialText.length).toBeGreaterThan(0);
  const pageIndicator = pages.locator("input");
  await expect(pageIndicator).toHaveValue("1");

  await pages.getByRole("link", { name: /next/i }).click();
  await expect(page).toHaveURL(/after=48/);
  await expect(table.getByRole("row").filter({ hasText: "Alex Rivera" })).toBeVisible();
  await expect(pageIndicator).toHaveValue("2");

  await pages.getByRole("link", { name: /previous/i }).click();
  await expect(table.getByRole("row").filter({ hasText: "Devon Brooks" })).toBeVisible();
  await expect(pageIndicator).toHaveValue("1");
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
  await page.route(notificationsPath, (route) => route.fulfill({ json: makeLog() }));
  await page.route(testPath, (route) =>
    route.fulfill({ status: 202, json: makeLog({ deliveries: [queued, ...populatedDeliveries] }) }));
  await page.goto("/notifications");

  const table = page.getByRole("table", { name: "Delivery log" });
  await expect(table).toBeVisible();

  await page.getByRole("button", { name: "Send test" }).click();
  await expect(table.getByRole("row").filter({ hasText: "Queued" })).toBeVisible();

  // Check whichever feedback surface rendered (inline status banner in main or floating toast).
  const inlineFeedback = page.getByRole("main").locator('[role="status"]').filter({ hasText: /test/i }).first();
  const floatingToast = page.locator("[data-toast-id]").first();
  const feedback = inlineFeedback.or(floatingToast).first();
  await expect(feedback).toBeVisible();
  await table.scrollIntoViewIfNeeded();
  expect(await boxesOverlap(feedback, table)).toBe(false);
});

test("shows only the failure banner's Retry button on initial load and refresh errors", { tag: "@matrix" }, async ({ page }) => {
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
