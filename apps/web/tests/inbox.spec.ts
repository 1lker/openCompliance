import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { InboxItem } from "../src/inbox/transport";
import { notifications } from "./support/toast";

const member = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

// The browser's clock in every test: noon UTC on 16 Dec 2026, so "today" and "yesterday" stay put.
const NOW = "2026-12-16T12:00:00Z";

// The days below are UTC days unless a test sets its own time zone.
test.use({ timezoneId: "UTC" });

function item(id: number, title: string, category: string, readAt: string | null, linkPath = "/my-work", createdAt = "2026-12-16T09:00:00Z"): InboxItem {
  return { id, category, event: "assignment", title, linkPath, createdAt, readAt };
}

async function mockInbox(page: Page, items: InboxItem[], options: { older?: InboxItem[] } = {}) {
  const state = { items: [...items], older: [...(options.older ?? [])], reads: [] as unknown[] };
  const unread = () => [...state.items, ...state.older].filter((entry) => entry.readAt === null).length;
  await page.clock.setFixedTime(new Date(NOW));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: member }));
  await page.route(/\/api\/me\/inbox\/unread(?:\?|$)/, (route) => route.fulfill({ json: { access: member, unread: unread() } }));
  await page.route(/\/api\/me\/inbox\/read(?:\?|$)/, (route) => {
    const body = route.request().postDataJSON() as { ids?: number[]; all?: boolean };
    state.reads.push(body);
    for (const entry of [...state.items, ...state.older]) {
      if (body.all || body.ids?.includes(entry.id)) entry.readAt ??= "2026-12-16T11:00:00Z";
    }
    return route.fulfill({ json: { access: member, unread: unread() } });
  });
  await page.route(/\/api\/me\/inbox(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    const page1 = before === null;
    return route.fulfill({
      json: {
        access: member,
        items: page1 ? state.items : state.older,
        unread: unread(),
        nextBefore: page1 && state.older.length > 0 ? state.items.at(-1)!.id : null,
      },
    });
  });
  return state;
}

/** Every section's trigger, in the order the page draws them. */
function sectionTriggers(page: Page) {
  return page.getByRole("button", { name: /^(New|Earlier today|Yesterday|Older) \d+$/ });
}

function sectionTrigger(page: Page, label: string) {
  return page.getByRole("button", { name: new RegExp(`^${label} \\d+$`) });
}

function sectionRows(page: Page, label: string) {
  return page.getByRole("list", { name: label, exact: true }).getByRole("listitem");
}

test("unread events open under New, read ones fold under their day, and the rail counts what is unread", async ({ page }) => {
  await mockInbox(page, [
    item(9, "Evidence request assigned to you: Access review Q4", "assignments", null),
    item(8, "Approval asked: Change CR-12", "approvals", null, "/changes", "2026-12-15T09:00:00Z"),
    item(7, "A check failed: MFA enforced for administrators", "failed_checks", "2026-12-16T10:00:00Z", "/my-work", "2026-12-16T08:00:00Z"),
    item(6, "Okta needs attention", "connector_health", "2026-12-16T10:00:00Z", "/my-work", "2026-12-15T08:00:00Z"),
    item(5, "You were given access to the SOC 2 audit", "engagement_access", "2026-12-16T10:00:00Z", "/my-work", "2026-12-10T08:00:00Z"),
  ], { older: [item(3, "Approval asked: Change CR-9", "approvals", null, "/changes", "2026-12-09T08:00:00Z")] });

  await page.goto("/inbox");
  await expect(page.getByRole("heading", { name: "Inbox", exact: true })).toBeVisible();
  // New counts every unread event, the one on the next page too, as the rail does.
  await expect(sectionTriggers(page)).toHaveText(["New 3", "Earlier today 1", "Yesterday 1", "Older 1"]);
  await expect(sectionTrigger(page, "New")).toHaveAttribute("aria-expanded", "true");
  for (const label of ["Earlier today", "Yesterday", "Older"]) {
    await expect(sectionTrigger(page, label)).toHaveAttribute("aria-expanded", "false");
    await expect(sectionRows(page, label)).toHaveCount(0);
  }
  await expect(page.getByRole("link", { name: /^Inbox.*3 unread/ }).first()).toBeVisible();

  const fresh = sectionRows(page, "New");
  await expect(fresh).toHaveCount(2);
  await expect(fresh.nth(0)).toContainText("New");
  await expect(fresh.nth(0)).toContainText("Assigned to me");
  await expect(fresh.nth(1)).toContainText("Approval asked: Change CR-12");

  await sectionTrigger(page, "Yesterday").click();
  await expect(sectionRows(page, "Yesterday")).toHaveCount(1);
  await expect(sectionRows(page, "Yesterday").first()).toContainText("Okta needs attention");
  await expect(sectionRows(page, "Yesterday").first()).not.toContainText("New");
  await expect(sectionRows(page, "Yesterday").first().locator("time")).toHaveAttribute("datetime", "2026-12-15T08:00:00Z");
});

test.describe("in the viewer's own time zone", () => {
  test.use({ timezoneId: "Asia/Tokyo" });

  test("read events go by the viewer's day, and with nothing unread the newest day opens", async ({ page }) => {
    // Noon UTC on 16 Dec is 21:00 on 16 Dec in Tokyo.
    await mockInbox(page, [
      item(4, "Okta needs attention", "connector_health", "2026-12-16T11:00:00Z", "/my-work", "2026-12-15T16:00:00Z"),
      item(3, "A check failed: MFA enforced for administrators", "failed_checks", "2026-12-16T11:00:00Z", "/my-work", "2026-12-15T10:00:00Z"),
      item(2, "A check failed: Backups encrypted", "failed_checks", "2026-12-16T11:00:00Z", "/my-work", "2026-12-14T16:00:00Z"),
      item(1, "You were given access to the SOC 2 audit", "engagement_access", "2026-12-16T11:00:00Z", "/my-work", "2026-12-14T09:00:00Z"),
    ]);
    await page.goto("/inbox");
    // 01:00 on 16 Dec in Tokyo is today there; 19:00 and 01:00 on 15 Dec are yesterday.
    await expect(sectionTriggers(page)).toHaveText(["Earlier today 1", "Yesterday 2", "Older 1"]);
    await expect(sectionTrigger(page, "Earlier today")).toHaveAttribute("aria-expanded", "true");
    await expect(sectionRows(page, "Earlier today")).toHaveCount(1);
    await expect(sectionRows(page, "Earlier today").first()).toContainText("Okta needs attention");
    await expect(sectionTrigger(page, "Yesterday")).toHaveAttribute("aria-expanded", "false");
    await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "false");
  });
});

test("opening an unread event marks it read and goes to its record", { tag: "@narrow" }, async ({ page }) => {
  const state = await mockInbox(page, [item(5, "Approval asked: Change CR-12", "approvals", null, "/changes")]);
  await page.route("**/api/**/changes*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/inbox");
  await page.getByRole("link", { name: "Approval asked: Change CR-12" }).click();
  await expect(page).toHaveURL(/\/changes/);
  await expect.poll(() => state.reads).toContainEqual({ ids: [5] });
});

test("Tab from a section reaches its first row's link, which names the event, and Enter opens it", async ({ page }) => {
  const state = await mockInbox(page, [item(6, "Approval asked: Change CR-12", "approvals", null, "/changes/12")]);
  await page.route("**/api/changes/12", (route) => route.fulfill({ status: 404, json: {} }));
  await page.goto("/inbox");
  await sectionTrigger(page, "New").focus();
  await page.keyboard.press("Tab");
  const link = sectionRows(page, "New").first().getByRole("link");
  await expect(link).toBeFocused();
  await expect(link).toHaveAccessibleName(/^Approval asked: Change CR-12/);
  await expect(link).toHaveAttribute("href", "/changes/12");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/changes\/12$/);
  await expect.poll(() => state.reads).toEqual([{ ids: [6] }]);
});

test("Mark all as read empties New and opens the newest day with the events that were new", async ({ page }) => {
  const state = await mockInbox(page, [
    item(9, "Evidence request assigned to you: Access review Q4", "assignments", null),
    item(8, "Approval asked: Change CR-12", "approvals", null),
    item(7, "A check failed: MFA enforced for administrators", "failed_checks", "2026-12-16T10:00:00Z", "/my-work", "2026-12-16T08:00:00Z"),
  ]);
  await page.goto("/inbox");
  await expect(sectionTrigger(page, "Earlier today")).toHaveAttribute("aria-expanded", "false");

  await page.getByRole("button", { name: "Mark all as read" }).click();
  await expect(notifications(page)).toContainText("Inbox marked as read");
  expect(state.reads).toContainEqual({ all: true });
  await expect(page.getByRole("button", { name: "Mark all as read" })).toHaveCount(0);
  await expect(page.getByRole("link", { name: /unread/ })).toHaveCount(0);
  await expect(sectionTriggers(page)).toHaveText(["Earlier today 3"]);
  await expect(sectionTrigger(page, "Earlier today")).toHaveAttribute("aria-expanded", "true");
  await expect(sectionRows(page, "Earlier today")).toHaveCount(3);
  await expect(sectionRows(page, "Earlier today").filter({ hasText: "New" })).toHaveCount(0);
});

test("Show older adds the older events to their section and opens it", async ({ page }) => {
  await mockInbox(page, [
    item(9, "Evidence request assigned to you: Access review Q4", "assignments", null),
    item(8, "You were given access to the SOC 2 audit", "engagement_access", "2026-12-16T10:00:00Z", "/my-work", "2026-12-12T08:00:00Z"),
  ], { older: [item(3, "A check failed: Backups encrypted", "failed_checks", "2026-12-16T10:00:00Z", "/my-work", "2026-12-10T08:00:00Z")] });
  await page.goto("/inbox");
  await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "false");

  await page.getByRole("button", { name: "Show older" }).click();
  await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "true");
  await expect(sectionRows(page, "Older")).toHaveCount(2);
  await expect(sectionRows(page, "Older").nth(1)).toContainText("A check failed: Backups encrypted");
  await expect(sectionTrigger(page, "New")).toHaveAttribute("aria-expanded", "true");
  await expect(page.getByRole("button", { name: "Show older" })).toHaveCount(0);
});

test("an empty inbox says what shows here and links to notification settings", { tag: "@narrow" }, async ({ page }) => {
  await mockInbox(page, []);
  await page.goto("/inbox");
  await expect(page.getByText("Nothing here yet. Events you chose to see in the app will show here.")).toBeVisible();
  await expect(page.getByRole("link", { name: "notification settings" })).toHaveAttribute("href", "/settings/notifications");
});

test("a row opens an approval notification at its record without making a decision", { tag: "@matrix" }, async ({ page }) => {
  const state = await mockInbox(page, [
    { ...item(2, "Check access", "approvals", null, "/changes/2"), event: "approval_requested" },
    { ...item(1, "Review policy", "approvals", null, "/policies/49"), event: "policy_approval_requested" },
  ]);
  await page.route("**/api/changes/2", (route) => route.fulfill({ status: 404, json: {} }));
  const rows = sectionRows(page, "New");
  await page.goto("/inbox");
  await expect(rows.getByRole("link")).toHaveCount(2);
  await expect(rows.getByRole("button")).toHaveCount(0);
  await rows.getByRole("link", { name: "Check access" }).press("Enter");
  await expect(page).toHaveURL(/\/changes\/2$/);
  await expect.poll(() => state.reads).toEqual([{ ids: [2] }]);
});

/** One failed check of a collection run; the checks of one run are recorded in the same minute. */
function failedCheck(id: number, title: string, readAt: string | null, createdAt: string): InboxItem {
  return { ...item(id, `A check failed: ${title}`, "failed_checks", readAt, `/evidence?check=${id}`, createdAt), event: "check_failed" };
}

test("the failed checks of one run are one row in New that opens the failed results and marks each of them read", { tag: "@narrow" }, async ({ page }) => {
  const state = await mockInbox(page, [
    failedCheck(6, "MFA enforced for administrators", null, "2026-12-15T23:12:06Z"),
    { ...failedCheck(5, "", null, "2026-12-15T23:12:05Z"), title: "4 checks failed in GitHub", linkPath: "/evidence?result=failed" },
    { ...item(4, "Snowflake needs attention", "connector_health", null, "/connectors"), createdAt: "2026-12-15T23:12:04Z" },
    failedCheck(3, "Backups are encrypted", "2026-12-15T23:30:00Z", "2026-12-15T23:12:03Z"),
    failedCheck(2, "Disks are encrypted", null, "2026-12-14T23:12:02Z"),
  ]);
  await page.route("**/api/evidence*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/inbox");

  // A run with an unread check is New whatever day it is from, and counts its checks once, as the rail does.
  await expect(sectionTriggers(page)).toHaveText(["New 4"]);
  const rows = sectionRows(page, "New");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("6 checks failed");
  await expect(rows.nth(0)).toContainText("New");
  await expect(rows.nth(1)).toContainText("Snowflake needs attention");
  await expect(rows.nth(2)).toContainText("A check failed: Disks are encrypted");

  await rows.nth(0).getByRole("button", { name: "Show checks" }).click();
  await expect(rows).toHaveCount(6);
  await expect(rows.nth(1)).toContainText("A check failed: MFA enforced for administrators");
  await expect(rows.nth(3)).toContainText("A check failed: Backups are encrypted");
  await expect(rows.nth(3)).not.toContainText("New");
  await expect(page.getByRole("link", { name: "4 checks failed in GitHub" })).toHaveAttribute("href", "/evidence?result=failed");
  await expect(page.getByRole("link", { name: "A check failed: Backups are encrypted" })).toHaveAttribute("href", "/evidence?check=3");
  await rows.nth(0).getByRole("button", { name: "Hide checks" }).click();
  await expect(rows).toHaveCount(3);

  await page.getByRole("link", { name: "6 checks failed" }).click();
  await expect(page).toHaveURL(/\/evidence\?result=failed$/);
  await expect.poll(() => state.reads).toEqual([{ ids: [6, 5] }]);
});

test("a run whose checks are all read folds under the day it happened on and opens without marking anything read", async ({ page }) => {
  const state = await mockInbox(page, [
    item(9, "Snowflake needs attention", "connector_health", null, "/connectors"),
    failedCheck(8, "Backups are encrypted", "2026-12-14T09:00:00Z", "2026-12-14T08:05:08Z"),
    failedCheck(7, "Disks are encrypted", "2026-12-14T09:00:00Z", "2026-12-14T08:05:07Z"),
  ]);
  await page.route("**/api/evidence*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/inbox");

  await expect(sectionTriggers(page)).toHaveText(["New 1", "Older 1"]);
  await expect(sectionRows(page, "New")).toHaveCount(1);
  await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "false");
  await sectionTrigger(page, "Older").click();
  const rows = sectionRows(page, "Older");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("2 checks failed");
  await expect(rows.first()).not.toContainText("New");

  await rows.first().getByRole("button", { name: "Show checks" }).click();
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(1)).toContainText("A check failed: Backups are encrypted");
  await expect(rows.nth(2)).toContainText("A check failed: Disks are encrypted");

  await page.getByRole("link", { name: "2 checks failed" }).click();
  await expect(page).toHaveURL(/\/evidence\?result=failed$/);
  expect(state.reads).toEqual([]);
});

test("Show older opens the section of a run that grows with the older checks", async ({ page }) => {
  await mockInbox(page, [
    item(9, "Snowflake needs attention", "connector_health", null, "/connectors"),
    failedCheck(8, "Backups are encrypted", "2026-12-10T09:00:00Z", "2026-12-10T08:05:08Z"),
  ], { older: [failedCheck(3, "Disks are encrypted", "2026-12-10T09:00:00Z", "2026-12-10T08:05:03Z")] });
  await page.goto("/inbox");
  await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "false");

  await page.getByRole("button", { name: "Show older" }).click();
  await expect(sectionTrigger(page, "Older")).toHaveAttribute("aria-expanded", "true");
  await expect(sectionRows(page, "Older")).toHaveCount(1);
  await expect(sectionRows(page, "Older").first()).toContainText("2 checks failed");
});

test("with text at 200%, a row's time wraps between its parts and stays inside the screen", { tag: "@narrow" }, async ({ page }) => {
  await mockInbox(page, [item(5, "Approval asked: Change CR-12", "approvals", null, "/changes")]);
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto("/inbox");
  await page.addStyleTag({ content: "html { font-size: 200%; }" });
  const time = sectionRows(page, "New").first().locator("time");
  await expect(time).toContainText("(3 h ago)");
  const box = (await time.boundingBox())!;
  expect(box.x + box.width).toBeLessThanOrEqual(320);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
});
